package webshell

import (
	"bytes"
	"compress/flate"
	"compress/gzip"
	"compress/zlib"
	"encoding/base64"
	"io"
	"math"
	"regexp"
	"strings"
)

// Bounds keep the decoders and heuristics safe on pathological input: an
// inflated layer is capped so a decompression bomb cannot exhaust memory, and
// the heuristics only ever inspect a leading window of a huge file.
const (
	// maxInflateBytes caps a single inflate result (raw-deflate / zlib / gzip).
	maxInflateBytes = 8 << 20 // 8 MiB
	// obfMaxAnalyze caps how many leading bytes obfuscationHeuristics inspects.
	obfMaxAnalyze = 1 << 20 // 1 MiB
)

// Precompiled patterns. Names are prefixed so they never collide with the
// signature catalog defined in rules.go.
var (
	// deobB64Re matches a base64-looking blob long enough to be a payload.
	deobB64Re = regexp.MustCompile(`[A-Za-z0-9+/]{40,}={0,2}`)
	// deobPercentRe matches a single percent-encoded byte (%xx).
	deobPercentRe = regexp.MustCompile(`%[0-9A-Fa-f]{2}`)
	// obfLongB64Re matches a very long base64/hex run typical of packed code.
	obfLongB64Re = regexp.MustCompile(`[A-Za-z0-9+/]{200,}`)
	// obfHexEscRe matches a \xHH byte escape.
	obfHexEscRe = regexp.MustCompile(`\\x[0-9A-Fa-f]{2}`)
	// obfChrRe matches a chr( construction call.
	obfChrRe = regexp.MustCompile(`chr\s*\(`)
)

// deobPHPTokens are the substrings whose appearance signals recovered PHP. They
// drive the str_rot13 heuristic (rot13 is only kept when it surfaces more of
// these) and are matched case-insensitively.
var deobPHPTokens = []string{
	"eval", "assert", "base64", "system", "gzinflate", "gzuncompress",
	"str_rot13", "preg_replace", "shell_exec", "passthru", "<?php",
	"$_post", "$_get", "$_request", "$_server", "$_cookie", "$_files",
}

// decodeLayers peels up to maxLayers nested obfuscation encodings (base64 /
// zlib / gzip / raw-deflate / rot13 / url) out of content, returning each
// successfully decoded payload in order (outermost first). It is best-effort,
// deterministic and bounded: a layer that no longer decodes to a plausible or
// further-decodable payload stops the chain. The raw content is NOT included —
// the caller scans layer 0 separately.
func decodeLayers(content []byte, maxLayers int) (layers [][]byte) {
	if maxLayers <= 0 {
		return nil
	}
	// Belt and suspenders: stdlib decoders return errors rather than panicking,
	// but guarantee we never propagate a panic on adversarial input regardless.
	defer func() { _ = recover() }()

	buf := content
	for i := 0; i < maxLayers; i++ {
		dec, ok := decodeOnce(buf)
		if !ok || len(dec) == 0 || bytes.Equal(dec, buf) {
			break
		}
		layers = append(layers, dec)
		buf = dec
	}
	return layers
}

// decodeOnce extracts and decodes exactly one obfuscation layer from buf,
// trying strategies in a fixed order and returning the first that succeeds.
func decodeOnce(buf []byte) ([]byte, bool) {
	if len(buf) == 0 {
		return nil, false
	}
	// 1. base64: decode the longest blob, requiring printable or further-
	//    decodable output (e.g. base64 wrapping a gzinflate stream).
	if blob := longestBase64(buf); len(blob) >= 40 {
		if dec, ok := b64decode(blob); ok {
			if isPrintableEnough(dec) || looksDecodable(dec) {
				return dec, true
			}
		}
	}
	// 2. inflate: zlib (gzuncompress), gzip, then raw deflate (gzinflate).
	if dec, ok := tryInflate(buf); ok {
		return dec, true
	}
	// 3. str_rot13: only when it reveals more PHP tokens than it hides.
	if dec, ok := tryRot13(buf); ok {
		return dec, true
	}
	// 4. url-decode: only when the buffer is dense with %xx escapes.
	if dec, ok := tryURLDecode(buf); ok {
		return dec, true
	}
	return nil, false
}

// longestBase64 returns the longest base64-looking run in b, or nil.
func longestBase64(b []byte) []byte {
	var best []byte
	for _, m := range deobB64Re.FindAll(b, -1) {
		if len(m) > len(best) {
			best = m
		}
	}
	return best
}

// b64decode decodes a base64 blob, preferring standard padded encoding and
// falling back to the raw (unpadded) alphabet.
func b64decode(blob []byte) ([]byte, bool) {
	s := string(blob)
	if d, err := base64.StdEncoding.DecodeString(s); err == nil && len(d) > 0 {
		return d, true
	}
	if d, err := base64.RawStdEncoding.DecodeString(strings.TrimRight(s, "=")); err == nil && len(d) > 0 {
		return d, true
	}
	return nil, false
}

// looksDecodable reports whether b is not printable text yet still looks like it
// hides a further layer (a compressed stream or another long base64 blob). It is
// what lets a base64 wrapper around a deflate stream be accepted as a layer.
func looksDecodable(b []byte) bool {
	if _, ok := tryInflate(b); ok {
		return true
	}
	return len(longestBase64(b)) >= 40
}

// tryInflate attempts to inflate b as zlib, gzip, then raw deflate, returning
// the first non-empty result. Output is capped at maxInflateBytes so a
// decompression bomb cannot exhaust memory or hang the scan.
func tryInflate(b []byte) ([]byte, bool) {
	if len(b) == 0 {
		return nil, false
	}
	// zlib (PHP gzcompress / gzuncompress).
	if out, ok := inflateWith(b, zlib.NewReader); ok {
		return out, true
	}
	// gzip.
	if out, ok := inflateWith(b, func(r io.Reader) (io.ReadCloser, error) {
		zr, err := gzip.NewReader(r)
		if err != nil {
			return nil, err
		}
		return zr, nil
	}); ok {
		return out, true
	}
	// raw deflate (PHP gzdeflate / gzinflate).
	if out, ok := inflateWith(b, func(r io.Reader) (io.ReadCloser, error) {
		return flate.NewReader(r), nil
	}); ok {
		return out, true
	}
	return nil, false
}

// inflateWith runs one decompressor factory over b under a hard size cap. A
// factory or read error, or an empty result, is reported as "no decode".
func inflateWith(b []byte, mk func(io.Reader) (io.ReadCloser, error)) ([]byte, bool) {
	r, err := mk(bytes.NewReader(b))
	if err != nil || r == nil {
		return nil, false
	}
	defer func() { _ = r.Close() }()
	out, err := io.ReadAll(io.LimitReader(r, maxInflateBytes))
	if err != nil || len(out) == 0 {
		return nil, false
	}
	return out, true
}

// tryRot13 applies ROT13 when the buffer is largely alphabetic text and the
// transform surfaces more PHP tokens than the original.
func tryRot13(b []byte) ([]byte, bool) {
	if printableRatio(b) < 0.85 || alphaRatio(b) < 0.3 {
		return nil, false
	}
	rot := rot13Bytes(b)
	if phpTokenScore(rot) > phpTokenScore(b) {
		return rot, true
	}
	return nil, false
}

// rot13Bytes returns b with every ASCII letter rotated by 13; other bytes pass
// through unchanged.
func rot13Bytes(b []byte) []byte {
	out := make([]byte, len(b))
	for i, c := range b {
		switch {
		case c >= 'a' && c <= 'z':
			out[i] = 'a' + (c-'a'+13)%26
		case c >= 'A' && c <= 'Z':
			out[i] = 'A' + (c-'A'+13)%26
		default:
			out[i] = c
		}
	}
	return out
}

// phpTokenScore counts how many known PHP indicator substrings appear in b
// (case-insensitive).
func phpTokenScore(b []byte) int {
	s := strings.ToLower(string(b))
	n := 0
	for _, t := range deobPHPTokens {
		n += strings.Count(s, t)
	}
	return n
}

// tryURLDecode percent-decodes the buffer once when it carries several %xx
// escapes. Decoding is manual and lenient: only valid %xx triples are folded,
// everything else (including '+') passes through unchanged.
func tryURLDecode(b []byte) ([]byte, bool) {
	if len(deobPercentRe.FindAll(b, 4)) < 3 {
		return nil, false
	}
	out := percentDecode(b)
	if len(out) == 0 || bytes.Equal(out, b) {
		return nil, false
	}
	return out, true
}

// percentDecode folds %xx escapes into their byte values, leaving all other
// bytes untouched.
func percentDecode(b []byte) []byte {
	out := make([]byte, 0, len(b))
	for i := 0; i < len(b); i++ {
		if b[i] == '%' && i+2 < len(b) && isHexDigit(b[i+1]) && isHexDigit(b[i+2]) {
			out = append(out, hexVal(b[i+1])<<4|hexVal(b[i+2]))
			i += 2
			continue
		}
		out = append(out, b[i])
	}
	return out
}

// isHexDigit reports whether c is an ASCII hex digit.
func isHexDigit(c byte) bool {
	return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')
}

// hexVal returns the numeric value of an ASCII hex digit (0 for non-digits).
func hexVal(c byte) byte {
	switch {
	case c >= '0' && c <= '9':
		return c - '0'
	case c >= 'a' && c <= 'f':
		return c - 'a' + 10
	case c >= 'A' && c <= 'F':
		return c - 'A' + 10
	}
	return 0
}

// printableRatio is the fraction of bytes that are printable ASCII or common
// whitespace.
func printableRatio(b []byte) float64 {
	if len(b) == 0 {
		return 0
	}
	p := 0
	for _, c := range b {
		if c == '\n' || c == '\r' || c == '\t' || (c >= 0x20 && c <= 0x7e) {
			p++
		}
	}
	return float64(p) / float64(len(b))
}

// alphaRatio is the fraction of bytes that are ASCII letters.
func alphaRatio(b []byte) float64 {
	if len(b) == 0 {
		return 0
	}
	a := 0
	for _, c := range b {
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') {
			a++
		}
	}
	return float64(a) / float64(len(b))
}

// isPrintableEnough reports whether b reads as printable script text.
func isPrintableEnough(b []byte) bool {
	return printableRatio(b) >= 0.85
}

// obfuscationHeuristics scores structural obfuscation of the raw file into
// [0,40] and reports whether it looks obfuscated. It combines Shannon entropy,
// long base64/hex blobs, low printable ratio in a PHP file, and heavy
// chr()/concatenation construction. Analysis is bounded to obfMaxAnalyze bytes.
func obfuscationHeuristics(content []byte) (score int, obfuscated bool) {
	if len(content) == 0 {
		return 0, false
	}
	if len(content) > obfMaxAnalyze {
		content = content[:obfMaxAnalyze]
	}
	n := len(content)

	// Signal 1 — Shannon entropy (up to 15). Only scored on a sizable file so a
	// tiny snippet cannot spike the estimate.
	if n >= 256 {
		switch ent := shannonEntropy(content); {
		case ent >= 7.5:
			score += 15
		case ent >= 6.5:
			score += 12
		case ent >= 5.8:
			score += 9
		case ent >= 5.2:
			score += 5
		}
	}

	// Signal 2 — a very long base64 blob or a dense run of \xHH escapes (12).
	if obfLongB64Re.Match(content) {
		score += 12
	} else if len(obfHexEscRe.FindAll(content, 24)) >= 20 {
		score += 12
	}

	// Signal 3 — a PHP file that is largely non-printable (8). Legitimate PHP
	// source is overwhelmingly printable.
	if bytes.Contains(content, []byte("<?")) && printableRatio(content) < 0.75 {
		score += 8
	}

	// Signal 4 — heavy chr()/'.' construction density (up to 8).
	concat := 0
	if float64(bytes.Count(content, []byte(".")))/float64(n) > 0.02 {
		concat += 4
	}
	if len(obfChrRe.FindAll(content, 16)) >= 8 {
		concat += 4
	}
	score += concat

	score = clampObf(score)
	return score, score >= 15
}

// shannonEntropy returns the byte-wise Shannon entropy of b in bits/byte,
// computed from a 256-bucket histogram. Uniform data approaches 8.0; a single
// repeated byte yields 0.
func shannonEntropy(b []byte) float64 {
	if len(b) == 0 {
		return 0
	}
	var hist [256]int
	for _, c := range b {
		hist[c]++
	}
	total := float64(len(b))
	ent := 0.0
	for _, c := range hist {
		if c == 0 {
			continue
		}
		p := float64(c) / total
		ent -= p * math.Log2(p)
	}
	return ent
}

// clampObf bounds an obfuscation score into [0,40]. It is named distinctly from
// webshell.go's clamp (which targets [0,100]).
func clampObf(n int) int {
	if n < 0 {
		return 0
	}
	if n > 40 {
		return 40
	}
	return n
}
