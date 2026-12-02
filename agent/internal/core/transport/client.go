// Package transport ships events to the center over an mTLS channel. The wire is
// mTLS-authenticated REST (POST /api/v1/enroll, POST /api/v1/events:batch) — the
// same certificates and endpoints the architecture sanctions as the gRPC
// fallback. gRPC streaming is a P2 performance optimization; the Transport
// interface hides the choice from the pipeline either way.
package transport

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/sentineledr/agent/internal/model"
)

const maxResponseBytes = 1 << 20
const maxBatchRequestBytes = 8 << 20
const maxEndpointBytes = 2_048
const maxCABytes = 1 << 20
const maxPrivateKeyBytes = 64 << 10
const maxClientCertBytes = 1 << 20

var (
	errTransportConfig     = errors.New("transport configuration failed")
	errEnrollmentFailed    = errors.New("transport enrollment failed")
	errBatchFailed         = errors.New("transport batch failed")
	errBatchRejected       = errors.New("transport batch rejected")
	errHeartbeatFailed     = errors.New("transport heartbeat failed")
	errInvalidResponse     = errors.New("transport response invalid")
	errTrustMaterial       = errors.New("transport trust material invalid")
	errTrustMaterialAbsent = errors.New("transport trust material absent")
	canonicalAgentIDRegexp = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`)
)

// Config configures the transport client.
type Config struct {
	Endpoint    string // https://center:8443
	EnrollToken string // one-time enrollment token (consumed on first enroll)
	CAPath      string // center CA cert, provisioned out-of-band at install
	CertPath    string // client cert, written after enroll
	KeyPath     string // client private key, generated locally, never leaves host
	Hostname    string // reported at enroll for operator visibility
	Version     string
	Timeout     time.Duration // per-request timeout
	MaxRetries  int           // transient-failure retries per Send
	MinBackoff  time.Duration
	MaxBackoff  time.Duration
}

func (c *Config) withDefaults() {
	if c.Timeout <= 0 {
		c.Timeout = 15 * time.Second
	}
	if c.MaxRetries < 0 {
		c.MaxRetries = 0
	}
	if c.MinBackoff <= 0 {
		c.MinBackoff = 500 * time.Millisecond
	}
	if c.MaxBackoff <= 0 {
		c.MaxBackoff = 10 * time.Second
	}
}

// NormalizeEndpoint accepts only a credential-free HTTPS origin. Transport
// appends fixed API paths itself, so caller-controlled paths, queries, fragments,
// and userinfo must never participate in request construction.
func NormalizeEndpoint(value string) (string, bool) {
	if value == "" || len(value) > maxEndpointBytes {
		return "", false
	}
	parsed, err := url.Parse(value)
	if err != nil || parsed.Scheme != "https" || parsed.Opaque != "" || parsed.Host == "" ||
		parsed.Hostname() == "" || parsed.User != nil || parsed.Path != "" && parsed.Path != "/" ||
		parsed.RawPath != "" || parsed.ForceQuery || parsed.RawQuery != "" || parsed.Fragment != "" ||
		strings.HasSuffix(parsed.Host, ":") {
		return "", false
	}
	canonical := "https://" + parsed.Host
	if value != canonical && value != canonical+"/" {
		return "", false
	}
	if port := parsed.Port(); port != "" {
		value, err := strconv.ParseUint(port, 10, 16)
		if err != nil || value == 0 {
			return "", false
		}
	}
	return canonical, true
}

// Client implements Transport over mTLS REST. It enrolls lazily on the first
// Send so agent startup never blocks on center reachability: events accumulate
// durably in the offline buffer until enrollment succeeds.
type Client struct {
	cfg    Config
	caPool *x509.CertPool
	key    *ecdsa.PrivateKey
	log    *slog.Logger

	mu       sync.Mutex
	hc       *http.Client // mTLS client; nil until enrolled
	agentID  string
	notAfter time.Time
}

// New loads local trust material (CA pool + agent key, generating the key on
// first run) and, if a still-valid client cert is already on disk, activates the
// mTLS client immediately. It performs no network I/O; enrollment is deferred to
// the first Send. It errors only on unrecoverable local misconfiguration.
func New(cfg Config, log *slog.Logger) (*Client, error) {
	cfg.withDefaults()
	if log == nil {
		log = slog.Default()
	}
	endpoint, ok := NormalizeEndpoint(cfg.Endpoint)
	if !ok || !validClientMetadata(cfg) {
		return nil, errTransportConfig
	}
	cfg.Endpoint = endpoint
	pool, err := loadCAPool(cfg.CAPath)
	if err != nil {
		return nil, errTransportConfig
	}
	key, err := loadOrCreateKey(cfg.KeyPath)
	if err != nil {
		return nil, errTransportConfig
	}
	c := &Client{cfg: cfg, caPool: pool, key: key, log: log}
	if certPEM, ok := readValidCert(cfg.CertPath, key); ok {
		if err := c.activate(certPEM); err != nil {
			// A cert on disk we can't use isn't fatal: re-enroll on first Send.
			log.Warn("existing client cert unusable; will re-enroll")
		} else {
			log.Info("transport ready from cached cert", "agent", c.agentID, "not_after", c.notAfter)
		}
	}
	return c, nil
}

// Send delivers a batch over mTLS, enrolling first if necessary. Transient
// failures (network / 5xx) are retried with capped exponential backoff; on
// permanent rejection or exhausted retries it returns an error and the caller
// keeps the batch buffered for a later attempt.
func (c *Client) Send(ctx context.Context, events []model.Event) error {
	if len(events) == 0 {
		return nil
	}
	maxSeq, valid := validOutboundBatch(events)
	if !valid {
		return errBatchFailed
	}
	body, valid := marshalBatchRequest(events)
	if !valid {
		return errBatchFailed
	}
	hc, err := c.ensureEnrolled(ctx)
	if err != nil {
		return errEnrollmentFailed
	}

	backoff := c.cfg.MinBackoff
	for attempt := 0; attempt <= c.cfg.MaxRetries; attempt++ {
		if attempt > 0 {
			if err := sleep(ctx, backoff); err != nil {
				return err
			}
			if backoff *= 2; backoff > c.cfg.MaxBackoff {
				backoff = c.cfg.MaxBackoff
			}
		}
		retryable, err := c.postBatch(ctx, hc, body, len(events), maxSeq)
		if err == nil {
			return nil
		}
		if !retryable {
			return err
		}
		c.log.Warn("batch send failed; retrying", "attempt", attempt+1)
	}
	return errBatchFailed
}

func marshalBatchRequest(events []model.Event) (body []byte, valid bool) {
	defer func() {
		if recover() != nil {
			body = nil
			valid = false
		}
	}()
	var err error
	body, err = json.Marshal(batchRequest{Events: events})
	if err != nil || len(body) > maxBatchRequestBytes {
		return nil, false
	}
	return body, true
}

// postBatch performs one POST. The bool reports whether the error is transient
// and worth retrying (network error or 5xx) versus permanent (4xx).
func (c *Client) postBatch(ctx context.Context, hc *http.Client, body []byte, eventCount int, maxSeq uint64) (retryable bool, err error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost,
		c.cfg.Endpoint+"/api/v1/events:batch", bytes.NewReader(body))
	if err != nil {
		return false, errBatchFailed
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := hc.Do(req)
	if err != nil {
		return true, errBatchFailed // connection refused / TLS / timeout — retry
	}
	defer drain(resp.Body)

	switch {
	case resp.StatusCode == http.StatusOK:
		var br batchResponse
		if err := decodeLimitedJSON(resp.Body, maxResponseBytes, &br); err != nil {
			return true, errInvalidResponse
		}
		if br.Accepted < 0 || br.Accepted > eventCount || br.AckedSeq < maxSeq {
			return true, errInvalidResponse
		}
		c.log.Debug("batch accepted", "accepted", br.Accepted, "acked_seq", br.AckedSeq)
		return false, nil
	case resp.StatusCode >= 500:
		return true, errBatchFailed
	default:
		return false, errBatchRejected
	}
}

// Heartbeat reports agent liveness to the center over mTLS, enrolling first if
// necessary (so an idle host with no events still becomes visible as online),
// and drives the M2.6 command channel. acks carries the outcomes of commands
// delivered on prior heartbeats (echoed so the center can retire them); the
// returned slice is the center's newly-pending commands for this agent to
// execute before the next beat.
//
// Unlike Send it does not retry: heartbeats are periodic, so the caller's next
// tick supersedes a transient failure — retrying here would only stack requests
// during an outage. A non-2xx or transport error is returned for the caller to
// log; it is never fatal to the agent. On any error the command slice is nil, so
// a failed beat never surfaces stale or partial commands.
func (c *Client) Heartbeat(ctx context.Context, acks []CommandAck) ([]Command, error) {
	commands, _, err := c.HeartbeatUpgrade(ctx, acks, nil)
	return commands, err
}

func (c *Client) HeartbeatUpgrade(ctx context.Context, acks []CommandAck, upgradeAcks []UpgradeAck) ([]Command, *UpgradeCommand, error) {
	commands, updateCommand, _, err := c.HeartbeatControls(ctx, acks, upgradeAcks, nil)
	return commands, updateCommand, err
}

// HeartbeatControls exchanges all three bounded control channels. Binary and
// configuration transactions are mutually exclusive in one response so a
// single systemd restart can never ambiguously prepare two pending swaps.
func (c *Client) HeartbeatControls(ctx context.Context, acks []CommandAck, upgradeAcks []UpgradeAck,
	configAcks []ConfigAck) ([]Command, *UpgradeCommand, *ConfigCommand, error) {
	commands, upgrade, config, _, _, err := c.heartbeatAllControls(
		ctx, acks, upgradeAcks, configAcks, nil, nil, false, false,
	)
	return commands, upgrade, config, err
}

// HeartbeatHostResponseControls exchanges the independently approved host
// response channel in addition to the legacy bounded control channels. Callers
// must persist and replay a HostResponseAck until this method returns success.
func (c *Client) HeartbeatHostResponseControls(ctx context.Context, acks []CommandAck, upgradeAcks []UpgradeAck,
	configAcks []ConfigAck, hostResponseAcks []HostResponseAck) ([]Command, *UpgradeCommand,
	*ConfigCommand, *HostResponseCommand, error) {
	commands, upgrade, config, host, _, err := c.heartbeatAllControls(
		ctx, acks, upgradeAcks, configAcks, nil, hostResponseAcks, true, false)
	return commands, upgrade, config, host, err
}

func (c *Client) HeartbeatAllControls(ctx context.Context, acks []CommandAck, upgradeAcks []UpgradeAck,
	configAcks []ConfigAck, maintenanceAcks []MaintenanceUpgradeAck,
	hostResponseAcks []HostResponseAck) ([]Command, *UpgradeCommand, *ConfigCommand,
	*HostResponseCommand, *MaintenanceUpgradeCommand, error) {
	return c.heartbeatAllControls(ctx, acks, upgradeAcks, configAcks, maintenanceAcks,
		hostResponseAcks, true, true)
}

func (c *Client) heartbeatAllControls(ctx context.Context, acks []CommandAck, upgradeAcks []UpgradeAck,
	configAcks []ConfigAck, maintenanceAcks []MaintenanceUpgradeAck,
	hostResponseAcks []HostResponseAck, acceptHostResponse, acceptMaintenance bool) ([]Command,
	*UpgradeCommand, *ConfigCommand, *HostResponseCommand, *MaintenanceUpgradeCommand, error) {
	body, valid := marshalHeartbeatAllRequest(c.cfg, acks, upgradeAcks, configAcks, maintenanceAcks, hostResponseAcks)
	if !valid {
		return nil, nil, nil, nil, nil, errHeartbeatFailed
	}
	hc, err := c.ensureEnrolled(ctx)
	if err != nil {
		return nil, nil, nil, nil, nil, errEnrollmentFailed
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost,
		c.cfg.Endpoint+"/api/v1/heartbeat", bytes.NewReader(body))
	if err != nil {
		return nil, nil, nil, nil, nil, errHeartbeatFailed
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := hc.Do(req)
	if err != nil {
		return nil, nil, nil, nil, nil, errHeartbeatFailed
	}
	defer drain(resp.Body)
	if resp.StatusCode != http.StatusOK {
		return nil, nil, nil, nil, nil, errHeartbeatFailed
	}
	// Commands are bounded server-side (maxCommandsPerBeat); allow a generous
	// body so a full batch of instructions decodes without truncation.
	var hb heartbeatResponse
	if err := decodeLimitedJSON(resp.Body, maxResponseBytes, &hb); err != nil {
		return nil, nil, nil, nil, nil, errInvalidResponse
	}
	if !hb.OK || boolCount(hb.Upgrade != nil, hb.Config != nil, hb.Maintenance != nil) > 1 ||
		(hb.Upgrade != nil && !ValidUpgradeCommand(*hb.Upgrade)) ||
		(hb.Config != nil && !ValidConfigCommand(*hb.Config)) ||
		(hb.HostResponse != nil && (len(hb.Commands) != 0 || hb.Upgrade != nil || hb.Config != nil || hb.Maintenance != nil)) ||
		(hb.Maintenance != nil && (len(hb.Commands) != 0 || hb.HostResponse != nil ||
			!acceptMaintenance || !ValidMaintenanceUpgradeCommand(*hb.Maintenance))) ||
		(hb.HostResponse != nil && (!acceptHostResponse || !ValidHostResponseCommand(*hb.HostResponse))) {
		return nil, nil, nil, nil, nil, errHeartbeatFailed
	}
	c.log.Debug("heartbeat ok", "agent", c.AgentID(), "commands", len(hb.Commands), "acks_sent", len(acks))
	return hb.Commands, hb.Upgrade, hb.Config, hb.HostResponse, hb.Maintenance, nil
}

// FetchRelease streams one digest-addressed artifact from the same mTLS Center
// authority used by heartbeat. Redirects are disabled on the client, and the
// caller's consume boundary performs the signed size/hash/ELF verification.
func (c *Client) FetchRelease(ctx context.Context, digest string, size int64, consume func(io.Reader) error) error {
	if ctx == nil || consume == nil || len(digest) != 64 || digest != strings.ToLower(digest) || size <= 0 || size > 128<<20 {
		return errInvalidResponse
	}
	if _, err := hex.DecodeString(digest); err != nil {
		return errInvalidResponse
	}
	hc, err := c.ensureEnrolled(ctx)
	if err != nil {
		return errEnrollmentFailed
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.cfg.Endpoint+"/api/v1/agent-releases/"+digest, nil)
	if err != nil {
		return errInvalidResponse
	}
	resp, err := hc.Do(req)
	if err != nil {
		return errHeartbeatFailed
	}
	defer drain(resp.Body)
	if resp.StatusCode != http.StatusOK || (resp.ContentLength >= 0 && resp.ContentLength != size) {
		return errInvalidResponse
	}
	if err := consume(io.LimitReader(resp.Body, size+1)); err != nil {
		return errInvalidResponse
	}
	return nil
}

func (c *Client) FetchMaintenanceRelease(ctx context.Context, digest string, size int64,
	consume func(io.Reader) error) error {
	if ctx == nil || consume == nil || len(digest) != 64 || digest != strings.ToLower(digest) ||
		size <= 0 || size > 128<<20 {
		return errInvalidResponse
	}
	if _, err := hex.DecodeString(digest); err != nil {
		return errInvalidResponse
	}
	hc, err := c.ensureEnrolled(ctx)
	if err != nil {
		return errEnrollmentFailed
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet,
		c.cfg.Endpoint+"/api/v1/agent-maintenance-releases/"+digest, nil)
	if err != nil {
		return errInvalidResponse
	}
	resp, err := hc.Do(req)
	if err != nil {
		return errHeartbeatFailed
	}
	defer drain(resp.Body)
	if resp.StatusCode != http.StatusOK || (resp.ContentLength >= 0 && resp.ContentLength != size) {
		return errInvalidResponse
	}
	if err := consume(io.LimitReader(resp.Body, size+1)); err != nil {
		return errInvalidResponse
	}
	return nil
}

// FetchConfig streams one small signed managed-configuration bundle from a
// fixed digest endpoint. The wire cannot select a URL or local path.
func (c *Client) FetchConfig(ctx context.Context, digest string, size int64, consume func(io.Reader) error) error {
	if ctx == nil || consume == nil || len(digest) != 64 || digest != strings.ToLower(digest) || size <= 0 || size > 256<<10 {
		return errInvalidResponse
	}
	if _, err := hex.DecodeString(digest); err != nil {
		return errInvalidResponse
	}
	hc, err := c.ensureEnrolled(ctx)
	if err != nil {
		return errEnrollmentFailed
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.cfg.Endpoint+"/api/v1/agent-configs/"+digest, nil)
	if err != nil {
		return errInvalidResponse
	}
	resp, err := hc.Do(req)
	if err != nil {
		return errHeartbeatFailed
	}
	defer drain(resp.Body)
	if resp.StatusCode != http.StatusOK || (resp.ContentLength >= 0 && resp.ContentLength != size) {
		return errInvalidResponse
	}
	if err := consume(io.LimitReader(resp.Body, size+1)); err != nil {
		return errInvalidResponse
	}
	return nil
}

// ensureEnrolled returns an mTLS http.Client, enrolling (redeeming the one-time
// token) if the agent has no cert yet. Concurrent callers serialize on the mutex
// so a single enrollment happens.
func (c *Client) ensureEnrolled(ctx context.Context) (*http.Client, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.hc != nil {
		return c.hc, nil
	}
	certPEM, err := c.enroll(ctx)
	if err != nil {
		return nil, errEnrollmentFailed
	}
	// Activate from the just-issued cert BEFORE persisting it. enroll() has already
	// redeemed the one-time token server-side, so a valid cert must never be thrown
	// away over a recoverable disk error: build the in-memory mTLS client first,
	// then persist best-effort. A failed write only costs a re-enroll after a
	// process restart — but the token is spent, so failing here would brick the
	// agent permanently (mirrors New's stance that a cert we can't use isn't fatal).
	if err := c.activate(certPEM); err != nil {
		return nil, errEnrollmentFailed
	}
	if err := writeFileAtomic(c.cfg.CertPath, certPEM, 0o644); err != nil {
		c.log.Warn("client cert issued but not persisted; running from in-memory cert")
	}
	c.log.Info("agent enrolled", "agent", c.agentID, "not_after", c.notAfter)
	return c.hc, nil
}

// enroll generates a CSR from the local key and redeems the enrollment token.
func (c *Client) enroll(ctx context.Context) ([]byte, error) {
	if c.cfg.EnrollToken == "" || !validClientMetadata(c.cfg) {
		return nil, errEnrollmentFailed
	}
	csrPEM, err := c.makeCSR()
	if err != nil {
		return nil, errEnrollmentFailed
	}
	body, valid := marshalEnrollRequest(c.cfg, csrPEM)
	if !valid {
		return nil, errEnrollmentFailed
	}
	// Server-auth only: no client cert yet, but we verify the center via the
	// provisioned CA (no InsecureSkipVerify — bootstrap trust is provisioned).
	hc := &http.Client{
		Timeout: c.cfg.Timeout,
		Transport: &http.Transport{TLSClientConfig: &tls.Config{
			RootCAs: c.caPool, MinVersion: tls.VersionTLS12,
		}},
	}
	// One-shot bootstrap client: once enrolled we ship over c.hc (a separate
	// client), so release this client's pooled idle conn + readLoop goroutine on
	// return. Deferred before drain() below so LIFO runs drain first (returning the
	// conn to the pool), then this closes it — otherwise a persistently-failing
	// re-enroll would leak a connection and goroutine on every attempt.
	defer hc.CloseIdleConnections()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost,
		c.cfg.Endpoint+"/api/v1/enroll", bytes.NewReader(body))
	if err != nil {
		return nil, errEnrollmentFailed
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := hc.Do(req)
	if err != nil {
		return nil, errEnrollmentFailed
	}
	defer drain(resp.Body)
	if resp.StatusCode != http.StatusOK {
		return nil, errEnrollmentFailed
	}
	var er enrollResponse
	if err := decodeLimitedJSON(resp.Body, maxResponseBytes, &er); err != nil {
		return nil, errInvalidResponse
	}
	if er.CertPEM == "" {
		return nil, errInvalidResponse
	}
	return []byte(er.CertPEM), nil
}

// makeCSR builds a PEM CSR for the local key. The subject CN is advisory: the
// center overrides it with the server-assigned agent_id when signing.
func (c *Client) makeCSR() ([]byte, error) {
	if !validRequestText(c.cfg.Hostname, maxHostnameBytes, true) || c.key == nil {
		return nil, errEnrollmentFailed
	}
	der, err := x509.CreateCertificateRequest(rand.Reader,
		&x509.CertificateRequest{Subject: pkix.Name{CommonName: c.cfg.Hostname}}, c.key)
	if err != nil {
		return nil, errEnrollmentFailed
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der}), nil
}

// activate builds the mTLS http.Client from the client cert + local key and
// records the agent_id (cert CN) and expiry. Caller holds the mutex (or is New).
func (c *Client) activate(certPEM []byte) error {
	keyPEM, err := marshalKeyPEM(c.key)
	if err != nil {
		return err
	}
	tlsCert, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return fmt.Errorf("build client keypair: %w", err)
	}
	leaf, err := x509.ParseCertificate(tlsCert.Certificate[0])
	if err != nil {
		return fmt.Errorf("parse client cert: %w", err)
	}
	if err := validateClientCertificate(tlsCert.Certificate, leaf, c.caPool); err != nil {
		return err
	}
	c.hc = &http.Client{
		Timeout:       c.cfg.Timeout,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		Transport: &http.Transport{TLSClientConfig: &tls.Config{
			RootCAs:      c.caPool,
			Certificates: []tls.Certificate{tlsCert},
			MinVersion:   tls.VersionTLS12,
		}},
	}
	c.agentID = leaf.Subject.CommonName
	c.notAfter = leaf.NotAfter
	return nil
}

func validateClientCertificate(chain [][]byte, leaf *x509.Certificate, roots *x509.CertPool) error {
	if leaf == nil || roots == nil || !canonicalAgentIDRegexp.MatchString(leaf.Subject.CommonName) {
		return errInvalidResponse
	}
	intermediates := x509.NewCertPool()
	for _, raw := range chain[1:] {
		cert, err := x509.ParseCertificate(raw)
		if err != nil {
			return errInvalidResponse
		}
		intermediates.AddCert(cert)
	}
	_, err := leaf.Verify(x509.VerifyOptions{
		Roots: roots, Intermediates: intermediates, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	})
	if err != nil {
		return errInvalidResponse
	}
	return nil
}

// AgentID returns the enrolled agent identity, or "" before enrollment.
func (c *Client) AgentID() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.agentID
}

// Close releases idle connections.
func (c *Client) Close() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.hc != nil {
		c.hc.CloseIdleConnections()
	}
	return nil
}

// --- local key & cert helpers ---

func loadCAPool(path string) (*x509.CertPool, error) {
	if path == "" {
		return nil, errTrustMaterial
	}
	pem, err := readTrustFile(path, maxCABytes, false)
	if err != nil {
		return nil, errTrustMaterial
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(pem) {
		return nil, errTrustMaterial
	}
	return pool, nil
}

// loadOrCreateKey returns the persisted agent key, generating and persisting a
// fresh P-256 key (0600) on first run.
func loadOrCreateKey(path string) (*ecdsa.PrivateKey, error) {
	if path == "" {
		return nil, errTrustMaterial
	}
	if b, err := readTrustFile(path, maxPrivateKeyBytes, true); err == nil {
		return parsePrivateKeyPEM(b)
	} else if !errors.Is(err, errTrustMaterialAbsent) {
		return nil, errTrustMaterial
	}

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("transport: generate key: %w", err)
	}
	keyPEM, err := marshalKeyPEM(key)
	if err != nil {
		return nil, err
	}
	if keyCreateCommitHook != nil {
		keyCreateCommitHook()
	}
	// Commit without replacement. Concurrent agent startups may all generate a
	// candidate, but exactly one durable identity wins; every loser reloads it.
	installed, err := writeTrustFileIfAbsent(path, keyPEM)
	if err != nil {
		return nil, errTrustMaterial
	}
	if installed {
		return key, nil
	}
	winner, err := readTrustFile(path, maxPrivateKeyBytes, true)
	if err != nil {
		return nil, errTrustMaterial
	}
	return parsePrivateKeyPEM(winner)
}

// keyCreateCommitHook is a test-only seam that pauses candidates after key
// generation but before the no-replace commit. It is always nil in production.
var keyCreateCommitHook func()

func parsePrivateKeyPEM(data []byte) (*ecdsa.PrivateKey, error) {
	block, _ := pem.Decode(data)
	if block == nil {
		return nil, errTrustMaterial
	}
	key, err := x509.ParseECPrivateKey(block.Bytes)
	if err != nil {
		return nil, errTrustMaterial
	}
	return key, nil
}

func marshalKeyPEM(key *ecdsa.PrivateKey) ([]byte, error) {
	der, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return nil, fmt.Errorf("transport: marshal key: %w", err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der}), nil
}

// writeFileAtomic bounds trust material and delegates durable replacement to the
// platform helper. Linux pins every parent with openat, creates the temporary
// file relative to that descriptor, fsyncs it, and renameats over the final
// directory entry without following it. This closes both the path-replacement
// and crash windows that could redirect or tear a client key/certificate.
func writeFileAtomic(path string, data []byte, perm os.FileMode) error {
	if len(data) > maxClientCertBytes || perm.Perm() != 0o600 && perm.Perm() != 0o644 {
		return errTrustMaterial
	}
	return writeTrustFileAtomic(path, data, perm)
}

// readValidCert returns the on-disk cert PEM if it parses, is not expired, and
// its public key matches the local private key (guards against a key rotated out
// from under a stale cert).
func readValidCert(path string, key *ecdsa.PrivateKey) ([]byte, bool) {
	b, err := readTrustFile(path, maxClientCertBytes, false)
	if err != nil {
		return nil, false
	}
	blk, _ := pem.Decode(b)
	if blk == nil {
		return nil, false
	}
	crt, err := x509.ParseCertificate(blk.Bytes)
	if err != nil {
		return nil, false
	}
	if time.Now().After(crt.NotAfter) {
		return nil, false
	}
	pub, ok := crt.PublicKey.(*ecdsa.PublicKey)
	if !ok || pub.X.Cmp(key.X) != 0 || pub.Y.Cmp(key.Y) != 0 {
		return nil, false
	}
	return b, true
}

// --- misc ---

func sleep(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

func drain(rc io.ReadCloser) {
	_, _ = io.Copy(io.Discard, io.LimitReader(rc, 4<<10))
	_ = rc.Close()
}

func validOutboundBatch(events []model.Event) (uint64, bool) {
	var maximum uint64
	seen := make(map[uint64]struct{}, len(events))
	for _, event := range events {
		if event.Seq == 0 || event.Seq > model.MaxEventSequence {
			return 0, false
		}
		if _, duplicate := seen[event.Seq]; duplicate {
			return 0, false
		}
		seen[event.Seq] = struct{}{}
		if event.Seq > maximum {
			maximum = event.Seq
		}
	}
	return maximum, len(events) > 0
}

func decodeLimitedJSON(r io.Reader, limit int64, dst any) error {
	b, err := io.ReadAll(io.LimitReader(r, limit+1))
	if err != nil || int64(len(b)) > limit {
		return errInvalidResponse
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	if err := dec.Decode(dst); err != nil {
		return errInvalidResponse
	}
	var extra any
	if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
		return errInvalidResponse
	}
	return nil
}
