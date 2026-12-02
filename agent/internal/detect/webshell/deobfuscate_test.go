package webshell

import (
	"bytes"
	"compress/flate"
	"encoding/base64"
	"fmt"
	"strings"
	"testing"
)

// rawDeflate returns the raw-deflate (gzinflate-compatible) encoding of data.
func rawDeflate(t *testing.T, data []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	w, err := flate.NewWriter(&buf, flate.DefaultCompression)
	if err != nil {
		t.Fatalf("flate.NewWriter: %v", err)
	}
	if _, err := w.Write(data); err != nil {
		t.Fatalf("flate write: %v", err)
	}
	if err := w.Close(); err != nil {
		t.Fatalf("flate close: %v", err)
	}
	return buf.Bytes()
}

// percentEncode percent-encodes every byte of s as %xx (lowercase hex).
func percentEncode(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		fmt.Fprintf(&b, "%%%02x", s[i])
	}
	return b.String()
}

// containsToken reports whether any decoded layer contains the marker.
func containsToken(layers [][]byte, marker string) bool {
	for _, l := range layers {
		if bytes.Contains(l, []byte(marker)) {
			return true
		}
	}
	return false
}

func TestDecodeLayersSingleBase64(t *testing.T) {
	// Payload must be >= ~30 bytes so its base64 clears the 40-char blob floor.
	php := []byte("<?php eval($_POST['x']); echo 'shell'; ?>")
	enc := base64.StdEncoding.EncodeToString(php)
	content := []byte("<?php eval(base64_decode('" + enc + "')); ?>")

	layers := decodeLayers(content, 3)
	if len(layers) == 0 {
		t.Fatalf("expected at least one decoded layer")
	}
	if !containsToken(layers, "eval($_POST") {
		t.Fatalf("decoded layers did not reveal eval($_POST: %q", layers)
	}
}

func TestDecodeLayersBase64Deflate(t *testing.T) {
	php := []byte("<?php @eval($_POST['pass']); system('id'); ?>")
	deflated := rawDeflate(t, php)
	enc := base64.StdEncoding.EncodeToString(deflated)
	content := []byte("<?php eval(gzinflate(base64_decode('" + enc + "'))); ?>")

	layers := decodeLayers(content, 3)
	if len(layers) < 2 {
		t.Fatalf("expected >=2 layers (base64 then deflate), got %d", len(layers))
	}
	if !containsToken(layers, "eval($_POST") {
		t.Fatalf("nested payload not revealed across layers")
	}
}

func TestDecodeLayersRot13(t *testing.T) {
	php := []byte("<?php eval($_POST['x']); echo 'ok'; ?>")
	content := rot13Bytes(php) // the on-disk form is rot13 of the real code

	layers := decodeLayers(content, 3)
	if !containsToken(layers, "eval($_POST") {
		t.Fatalf("rot13 layer not decoded back to recognizable tokens: %q", layers)
	}
}

func TestDecodeLayersMaxLayersHonored(t *testing.T) {
	php := []byte("<?php eval($_POST['x']); echo 'longer payload here'; ?>")
	enc := base64.StdEncoding.EncodeToString(rawDeflate(t, php))
	content := []byte(enc) // a 2-layer payload (base64 over deflate)

	layers := decodeLayers(content, 1)
	if len(layers) > 1 {
		t.Fatalf("maxLayers=1 must cap layers, got %d", len(layers))
	}
}

func TestDecodeLayersZeroMaxLayers(t *testing.T) {
	php := []byte("<?php eval($_POST['x']); echo 'payload'; ?>")
	content := []byte(base64.StdEncoding.EncodeToString(php))
	if l := decodeLayers(content, 0); l != nil {
		t.Fatalf("maxLayers=0 must return nil, got %v", l)
	}
	if l := decodeLayers(content, -1); l != nil {
		t.Fatalf("maxLayers<0 must return nil, got %v", l)
	}
}

func TestDecodeLayersURLDecode(t *testing.T) {
	php := "<?php eval($_POST['x']); echo 'urlshell'; ?>"
	content := []byte(percentEncode(php))

	layers := decodeLayers(content, 3)
	if !containsToken(layers, "eval($_POST") {
		t.Fatalf("url-encoded payload not decoded: %q", layers)
	}
}

func TestDecodeLayersGarbageNoPanic(t *testing.T) {
	// Deterministic pseudo-binary noise plus a truncated base64/deflate tail.
	garbage := make([]byte, 512)
	for i := range garbage {
		garbage[i] = byte(i*131 + 7)
	}
	garbage = append(garbage, []byte("AAAABBBBCCCC====")...) // malformed tail

	layers := decodeLayers(garbage, 4)
	if len(layers) > 4 {
		t.Fatalf("unbounded decode on garbage: %d layers", len(layers))
	}
	// Empty and nil inputs must also be safe.
	_ = decodeLayers(nil, 3)
	_ = decodeLayers([]byte{}, 3)
}

func TestObfuscationHeuristicsNormalPHP(t *testing.T) {
	score, obf := obfuscationHeuristics([]byte(`<?php echo "hi";`))
	if obf {
		t.Fatalf("normal PHP flagged as obfuscated (score=%d)", score)
	}
	if score >= 15 {
		t.Fatalf("normal PHP score too high: %d", score)
	}
}

func TestObfuscationHeuristicsHighEntropy(t *testing.T) {
	// Uniform histogram over all byte values -> entropy 8.0.
	buf := make([]byte, 2048)
	for i := range buf {
		buf[i] = byte(i)
	}
	score, obf := obfuscationHeuristics(buf)
	if !obf || score < 15 {
		t.Fatalf("high-entropy blob not flagged: score=%d obf=%v", score, obf)
	}
}

func TestObfuscationHeuristicsLongBase64(t *testing.T) {
	src := make([]byte, 300)
	for i := range src {
		src[i] = byte(i*7 + 13) // varied so the base64 text keeps high entropy
	}
	blob := base64.StdEncoding.EncodeToString(src) // ~400 base64 chars
	score, obf := obfuscationHeuristics([]byte(blob))
	if !obf || score < 15 {
		t.Fatalf("long base64 run not flagged: score=%d obf=%v", score, obf)
	}
}

func TestObfuscationHeuristicsScoreBounds(t *testing.T) {
	// Pile on every signal; score must still clamp to [0,40].
	var b bytes.Buffer
	b.WriteString("<?php ")
	b.WriteString(strings.Repeat("chr(0x41).", 50))
	b.WriteString(strings.Repeat("\x00\xff", 400))  // non-printable, high entropy
	b.WriteString(strings.Repeat("QWxhZGRpbg", 40)) // long base64-ish run
	score, _ := obfuscationHeuristics(b.Bytes())
	if score < 0 || score > 40 {
		t.Fatalf("score out of [0,40]: %d", score)
	}
}

func TestShannonEntropyExtremes(t *testing.T) {
	same := bytes.Repeat([]byte{0x41}, 1000)
	if e := shannonEntropy(same); e > 0.001 {
		t.Fatalf("all-same entropy should be ~0, got %f", e)
	}
	if e := shannonEntropy(nil); e != 0 {
		t.Fatalf("empty entropy should be 0, got %f", e)
	}
	uniform := make([]byte, 256)
	for i := range uniform {
		uniform[i] = byte(i)
	}
	if e := shannonEntropy(uniform); e < 7.99 {
		t.Fatalf("uniform entropy should be ~8, got %f", e)
	}
}

func TestDecompressionBombGuard(t *testing.T) {
	// A tiny deflate stream that inflates to more than the cap must return a
	// result bounded by maxInflateBytes, quickly and without hanging.
	huge := make([]byte, 16<<20) // 16 MiB of zeros -> compresses tiny, inflates past the cap
	stream := rawDeflate(t, huge)
	if len(stream) >= maxInflateBytes {
		t.Fatalf("test bomb stream unexpectedly large: %d bytes", len(stream))
	}

	layers := decodeLayers(stream, 2)
	if len(layers) == 0 {
		t.Fatalf("expected an inflated layer")
	}
	if len(layers[0]) > maxInflateBytes {
		t.Fatalf("inflate exceeded cap: %d > %d", len(layers[0]), maxInflateBytes)
	}
}
