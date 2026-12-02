// Package agentinstaller builds the one-shot Linux package behind an isolated
// Unix-socket boundary. The renderer has no database, network or application
// secrets; the enrollment token exists only in the request and returned .run.
package agentinstaller

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

const (
	MediaType       = "application/vnd.sentineledr.agent-installer"
	MaxPackageBytes = 64 << 20
	maxRequestBytes = 4 << 10
	renderPath      = "/render"
	archiveMarker   = "__SENTINELEDR_ARCHIVE_BELOW__"
)

var (
	ErrInvalidRequest = errors.New("invalid agent installer request")
	ErrInvalidAssets  = errors.New("invalid agent installer assets")
	ErrRenderFailed   = errors.New("agent installer render failed")
	ErrUnavailable    = errors.New("agent installer renderer unavailable")
	ErrBusy           = errors.New("agent installer renderer busy")
)

type Request struct {
	Hostname     string `json:"hostname"`
	Architecture string `json:"architecture"`
	Endpoint     string `json:"endpoint"`
	Token        string `json:"token"`
}

type Result struct {
	Package []byte
	SHA256  string
}

func ValidateRequest(req Request) error {
	if !validHostname(req.Hostname) || req.Hostname != strings.ToLower(req.Hostname) ||
		(req.Architecture != "amd64" && req.Architecture != "arm64") ||
		!validEndpoint(req.Endpoint) || !validToken(req.Token) {
		return ErrInvalidRequest
	}
	return nil
}

func validHostname(value string) bool {
	if value == "" || len(value) > 253 || strings.TrimSpace(value) != value ||
		strings.HasSuffix(value, ".") || !utf8.ValidString(value) {
		return false
	}
	for _, label := range strings.Split(value, ".") {
		if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for i := range len(label) {
			c := label[i]
			if (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '-' {
				return false
			}
		}
	}
	return true
}

func validEndpoint(value string) bool {
	if value == "" || len(value) > 2048 || strings.TrimSpace(value) != value || !utf8.ValidString(value) {
		return false
	}
	u, err := url.Parse(value)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.Opaque != "" ||
		u.RawQuery != "" || u.Fragment != "" || (u.Path != "" && u.Path != "/") ||
		u.RawPath != "" || strings.ContainsAny(u.Host, "\x00\r\n\\\"@") {
		return false
	}
	if port := u.Port(); port != "" {
		n, err := strconv.Atoi(port)
		if err != nil || n < 1 || n > 65535 || strconv.Itoa(n) != port {
			return false
		}
	}
	return u.Hostname() != ""
}

func validToken(value string) bool {
	if len(value) != 43 || strings.TrimSpace(value) != value {
		return false
	}
	for i := range len(value) {
		c := value[i]
		if (c < 'a' || c > 'z') && (c < 'A' || c > 'Z') &&
			(c < '0' || c > '9') && c != '-' && c != '_' {
			return false
		}
	}
	decoded, err := base64.RawURLEncoding.DecodeString(value)
	return err == nil && len(decoded) == 32
}

type Builder struct {
	root string
}

func NewBuilder(root string) (*Builder, error) {
	if root == "" || strings.TrimSpace(root) != root || !filepath.IsAbs(root) || len(root) > 4096 {
		return nil, ErrInvalidAssets
	}
	resolved, err := filepath.EvalSymlinks(root)
	if err != nil || !filepath.IsAbs(resolved) {
		return nil, ErrInvalidAssets
	}
	info, err := os.Stat(resolved)
	if err != nil || !info.IsDir() {
		return nil, ErrInvalidAssets
	}
	return &Builder{root: resolved}, nil
}

func (b *Builder) Build(ctx context.Context, req Request) (Result, error) {
	if b == nil || ctx == nil || ValidateRequest(req) != nil {
		return Result{}, ErrInvalidRequest
	}
	select {
	case <-ctx.Done():
		return Result{}, ErrRenderFailed
	default:
	}
	launcher, err := b.read("launcher.sh", 64<<10, 0o111)
	if err != nil || countArchiveMarkerLines(launcher) != 1 {
		return Result{}, ErrInvalidAssets
	}
	install, err := b.read("install.sh", 256<<10, 0)
	if err != nil {
		return Result{}, ErrInvalidAssets
	}
	config, err := b.read("agent.yaml", 1<<20, 0)
	if err != nil {
		return Result{}, ErrInvalidAssets
	}
	config, err = freezeConfig(config, req.Endpoint, req.Token)
	if err != nil {
		return Result{}, err
	}
	payload := map[string][]byte{
		"security-agent":                  nil,
		"security-agent-updater":          nil,
		"security-agent-retentionctl":     nil,
		"security-agent-quarantinekeyctl": nil,
		"agent.yaml":                      config,
		"ca.crt":                          nil,
		"release-signing.pub":             nil,
		"config-signing.pub":              nil,
		"security-agent.service":          nil,
		"expected-hostname":               []byte(req.Hostname + "\n"),
	}
	payload["security-agent"], err = b.read(filepath.Join(req.Architecture, "security-agent"), 48<<20, 0o111)
	if err != nil {
		return Result{}, ErrInvalidAssets
	}
	payload["security-agent-updater"], err = b.read(filepath.Join(req.Architecture, "security-agent-updater"), 16<<20, 0o111)
	if err != nil {
		return Result{}, ErrInvalidAssets
	}
	payload["security-agent-retentionctl"], err = b.read(filepath.Join(req.Architecture, "security-agent-retentionctl"), 16<<20, 0o111)
	if err != nil {
		return Result{}, ErrInvalidAssets
	}
	payload["security-agent-quarantinekeyctl"], err = b.read(filepath.Join(req.Architecture, "security-agent-quarantinekeyctl"), 16<<20, 0o111)
	if err != nil {
		return Result{}, ErrInvalidAssets
	}
	for name, max := range map[string]int64{
		"ca.crt": 1 << 20, "release-signing.pub": 4096, "config-signing.pub": 4096,
		"security-agent.service": 64 << 10,
	} {
		payload[name], err = b.read(name, max, 0)
		if err != nil {
			return Result{}, ErrInvalidAssets
		}
	}
	checksums := checksumManifest(payload)
	payload["checksums.sha256"] = checksums
	archive, err := buildArchive(install, payload)
	if err != nil {
		return Result{}, err
	}
	var out bytes.Buffer
	if len(launcher)+base64.StdEncoding.EncodedLen(len(archive))+2 > MaxPackageBytes {
		return Result{}, ErrRenderFailed
	}
	out.Grow(len(launcher) + base64.StdEncoding.EncodedLen(len(archive)) + 2)
	out.Write(bytes.TrimRight(launcher, "\r\n"))
	out.WriteByte('\n')
	writeWrappedBase64(&out, archive)
	if out.Len() < 1 || out.Len() > MaxPackageBytes {
		return Result{}, ErrRenderFailed
	}
	result := bytes.Clone(out.Bytes())
	sum := sha256.Sum256(result)
	return Result{Package: result, SHA256: hex.EncodeToString(sum[:])}, nil
}

func countArchiveMarkerLines(launcher []byte) int {
	count := 0
	for _, line := range strings.Split(strings.ReplaceAll(string(launcher), "\r\n", "\n"), "\n") {
		if line == archiveMarker {
			count++
		}
	}
	return count
}

func (b *Builder) read(relative string, max int64, requiredMode os.FileMode) ([]byte, error) {
	if filepath.IsAbs(relative) || relative == "." || relative == ".." || strings.Contains(relative, ".."+string(filepath.Separator)) {
		return nil, ErrInvalidAssets
	}
	path := filepath.Join(b.root, relative)
	clean := filepath.Clean(path)
	if clean != b.root && !strings.HasPrefix(clean, b.root+string(filepath.Separator)) {
		return nil, ErrInvalidAssets
	}
	info, err := os.Lstat(clean)
	if err != nil || !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 ||
		info.Size() < 1 || info.Size() > max || requiredMode != 0 && info.Mode().Perm()&requiredMode == 0 {
		return nil, ErrInvalidAssets
	}
	f, err := os.Open(clean)
	if err != nil {
		return nil, ErrInvalidAssets
	}
	defer func() { _ = f.Close() }()
	raw, err := io.ReadAll(io.LimitReader(f, max+1))
	if err != nil || int64(len(raw)) != info.Size() || int64(len(raw)) > max {
		return nil, ErrInvalidAssets
	}
	return raw, nil
}

func freezeConfig(raw []byte, endpoint, token string) ([]byte, error) {
	if !utf8.Valid(raw) || len(raw) == 0 || len(raw) > 1<<20 {
		return nil, ErrInvalidAssets
	}
	lines := strings.Split(strings.ReplaceAll(string(raw), "\r\n", "\n"), "\n")
	endpointCount, tokenCount := 0, 0
	for i, line := range lines {
		switch {
		case strings.HasPrefix(line, "  endpoint:"):
			endpointCount++
			lines[i] = `  endpoint: "` + endpoint + `"`
		case strings.HasPrefix(line, "  enroll_token:"):
			tokenCount++
			lines[i] = `  enroll_token: "` + token + `"`
		}
	}
	if endpointCount != 1 || tokenCount != 1 {
		return nil, ErrInvalidAssets
	}
	return []byte(strings.Join(lines, "\n")), nil
}

func checksumManifest(payload map[string][]byte) []byte {
	names := make([]string, 0, len(payload))
	for name := range payload {
		names = append(names, name)
	}
	sort.Strings(names)
	var out strings.Builder
	for _, name := range names {
		sum := sha256.Sum256(payload[name])
		fmt.Fprintf(&out, "%s  payload/%s\n", hex.EncodeToString(sum[:]), name)
	}
	return []byte(out.String())
}

func buildArchive(install []byte, payload map[string][]byte) ([]byte, error) {
	var buf bytes.Buffer
	gz, err := gzip.NewWriterLevel(&buf, gzip.BestCompression)
	if err != nil {
		return nil, ErrRenderFailed
	}
	gz.ModTime = time.Unix(0, 0).UTC()
	gz.OS = 3
	tw := tar.NewWriter(gz)
	write := func(name string, mode int64, body []byte) error {
		h := &tar.Header{Name: name, Mode: mode, Size: int64(len(body)), ModTime: time.Unix(0, 0).UTC(),
			Uid: 0, Gid: 0, Uname: "root", Gname: "root", Typeflag: tar.TypeReg, Format: tar.FormatPAX}
		if err := tw.WriteHeader(h); err != nil {
			return err
		}
		_, err := tw.Write(body)
		return err
	}
	if err := write("sentineledr-agent/install.sh", 0o700, install); err != nil {
		return nil, ErrRenderFailed
	}
	names := make([]string, 0, len(payload))
	for name := range payload {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		mode := int64(0o600)
		if name == "security-agent" || name == "security-agent-updater" ||
			name == "security-agent-retentionctl" || name == "security-agent-quarantinekeyctl" {
			mode = 0o700
		} else if name != "agent.yaml" {
			mode = 0o644
		}
		if err := write("sentineledr-agent/payload/"+name, mode, payload[name]); err != nil {
			return nil, ErrRenderFailed
		}
	}
	if tw.Close() != nil || gz.Close() != nil || buf.Len() < 1 || buf.Len() > 48<<20 {
		return nil, ErrRenderFailed
	}
	return bytes.Clone(buf.Bytes()), nil
}

func writeWrappedBase64(out *bytes.Buffer, raw []byte) {
	encoded := make([]byte, base64.StdEncoding.EncodedLen(len(raw)))
	base64.StdEncoding.Encode(encoded, raw)
	for len(encoded) > 0 {
		n := min(76, len(encoded))
		out.Write(encoded[:n])
		out.WriteByte('\n')
		encoded = encoded[n:]
	}
}

type renderFunc func(context.Context, Request) (Result, error)

func NewHTTPHandler(render renderFunc) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != renderPath {
			http.NotFound(w, r)
			return
		}
		if r.Header.Get("Content-Type") != "application/json" || r.Header.Get("Accept") != MediaType {
			w.WriteHeader(http.StatusUnsupportedMediaType)
			return
		}
		raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxRequestBytes))
		request, ok := decodeRequest(raw)
		if err != nil || !ok {
			w.WriteHeader(http.StatusUnprocessableEntity)
			return
		}
		var result Result
		func() {
			defer func() {
				if recover() != nil {
					err = ErrRenderFailed
					result = Result{}
				}
			}()
			result, err = render(r.Context(), request)
		}()
		switch {
		case errors.Is(err, ErrBusy):
			w.WriteHeader(http.StatusTooManyRequests)
		case err != nil || ValidateResult(result) != nil:
			w.WriteHeader(http.StatusInternalServerError)
		default:
			w.Header().Set("Content-Type", MediaType)
			w.Header().Set("Content-Length", strconv.Itoa(len(result.Package)))
			w.Header().Set("X-SentinelEDR-SHA256", result.SHA256)
			w.Header().Set("Cache-Control", "no-store")
			w.Header().Set("X-Content-Type-Options", "nosniff")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(result.Package)
		}
	})
}

func decodeRequest(raw []byte) (Request, bool) {
	if len(raw) == 0 || len(raw) > maxRequestBytes || !utf8.Valid(raw) {
		return Request{}, false
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	tok, err := dec.Token()
	if err != nil || tok != json.Delim('{') {
		return Request{}, false
	}
	values := map[string]string{}
	for dec.More() {
		keyToken, err := dec.Token()
		key, keyOK := keyToken.(string)
		if err != nil || !keyOK || len(values) == 4 {
			return Request{}, false
		}
		if _, exists := values[key]; exists {
			return Request{}, false
		}
		var value string
		if dec.Decode(&value) != nil {
			return Request{}, false
		}
		values[key] = value
	}
	end, err := dec.Token()
	if err != nil || end != json.Delim('}') || dec.Decode(&struct{}{}) != io.EOF || len(values) != 4 {
		return Request{}, false
	}
	for _, key := range []string{"hostname", "architecture", "endpoint", "token"} {
		if _, exists := values[key]; !exists {
			return Request{}, false
		}
	}
	req := Request{Hostname: values["hostname"], Architecture: values["architecture"], Endpoint: values["endpoint"], Token: values["token"]}
	return req, ValidateRequest(req) == nil
}

// ValidateResult lets both sides of the socket distrust a syntactically
// successful response and independently prove its size and digest.
func ValidateResult(result Result) error {
	if len(result.Package) == 0 || len(result.Package) > MaxPackageBytes || len(result.SHA256) != 64 {
		return ErrRenderFailed
	}
	sum := sha256.Sum256(result.Package)
	if hex.EncodeToString(sum[:]) != result.SHA256 {
		return ErrRenderFailed
	}
	return nil
}

type Client struct{ http *http.Client }

func NewUnixClient(socketPath string) (*Client, error) {
	if socketPath == "" || strings.TrimSpace(socketPath) != socketPath || len(socketPath) > 104 || strings.IndexByte(socketPath, 0) >= 0 {
		return nil, ErrUnavailable
	}
	dialer := &net.Dialer{Timeout: 3 * time.Second, KeepAlive: 30 * time.Second}
	transport := &http.Transport{DisableCompression: true, DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return dialer.DialContext(ctx, "unix", socketPath)
	}, MaxIdleConns: 2, MaxIdleConnsPerHost: 2, IdleConnTimeout: 30 * time.Second}
	return &Client{http: &http.Client{Transport: transport}}, nil
}

func (c *Client) Render(ctx context.Context, req Request) (Result, error) {
	if c == nil || c.http == nil || ctx == nil || ValidateRequest(req) != nil {
		return Result{}, ErrInvalidRequest
	}
	body, err := json.Marshal(req)
	if err != nil {
		return Result{}, ErrInvalidRequest
	}
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, "http://agent-installer"+renderPath, bytes.NewReader(body))
	if err != nil {
		return Result{}, ErrUnavailable
	}
	httpReq.Header.Set("Content-Type", "application/json")
	httpReq.Header.Set("Accept", MediaType)
	resp, err := c.http.Do(httpReq)
	if err != nil {
		return Result{}, ErrUnavailable
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode == http.StatusTooManyRequests {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		return Result{}, ErrBusy
	}
	if resp.StatusCode != http.StatusOK || resp.Header.Get("Content-Type") != MediaType {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		return Result{}, ErrRenderFailed
	}
	packageBytes, err := io.ReadAll(io.LimitReader(resp.Body, MaxPackageBytes+1))
	result := Result{Package: packageBytes, SHA256: resp.Header.Get("X-SentinelEDR-SHA256")}
	if err != nil || ValidateResult(result) != nil {
		return Result{}, ErrRenderFailed
	}
	return Result{Package: bytes.Clone(result.Package), SHA256: result.SHA256}, nil
}

type Gate struct{ slots chan struct{} }

func NewGate(maxConcurrent int) *Gate {
	if maxConcurrent < 1 {
		maxConcurrent = 1
	}
	return &Gate{slots: make(chan struct{}, maxConcurrent)}
}

func (g *Gate) Run(ctx context.Context, render renderFunc, req Request) (Result, error) {
	if g == nil || render == nil || ctx == nil {
		return Result{}, ErrRenderFailed
	}
	select {
	case g.slots <- struct{}{}:
		defer func() { <-g.slots }()
	default:
		return Result{}, ErrBusy
	}
	renderCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	return render(renderCtx, req)
}
