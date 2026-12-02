package weblog

import (
	"context"
	"fmt"
	"log/slog"
	"net/netip"
	"strconv"
	"sync"

	"github.com/sentineledr/agent/internal/collector"
	"github.com/sentineledr/agent/internal/model"
	"github.com/sentineledr/agent/internal/util/tailer"
)

// maxFieldLen rune-caps the attacker-controlled request fields (URL, remote
// address, user agent) this collector echoes into a finding's Message and
// Entities. A web server logs the request target and headers up to its
// client-header buffer (commonly ~8 KiB, larger when raised) and the tailer
// delivers access-log lines up to 256 KiB intact, so an attacker can pad the URL
// or User-Agent far past the center's per-field finding read caps (title 4 KiB,
// entity value 8 KiB, description 64 KiB). One such request would otherwise
// become a finding the center cannot render, fail-closing the tenant's entire
// findings list. 1024 runes stays well under the 8 KiB entity cap even for
// multibyte input (worst case ~4 KiB) while preserving the full attack signature
// and ample context — raw attack URL/UA echo is deliberate telemetry, only
// pathological padding is trimmed. Sibling collectors truncate evidence the same
// way (see network/siteguard).
const maxFieldLen = 1024

// maxProtoLen rune-caps the request-line protocol token kept in Event.Data. A
// real token is "HTTP/1.1" or "HTTP/2.0", but the parser keeps any trailing
// "HTTP/..." word of an attacker-written request line verbatim, and Apache logs
// a malformed version as received. The center weblog evidence view only accepts
// a protocol of at most 64 bytes, so an oversized token made the whole event's
// evidence unreadable. 15 runes plus the ellipsis stays within 64 bytes even
// when every rune is a 4-byte sequence.
const maxProtoLen = 15

// Config is translated by the agent main program from YAML.
type Config struct {
	// AccessLogs is the set of per-site access.log paths to follow
	// (nginx/apache combined format).
	AccessLogs []string
	// SiteByLog optionally maps an access.log path to a site reference (the
	// center-issued canonical ID or a unique domain on this server). May be nil.
	SiteByLog map[string]string
}

// Collector follows one or more web-server access logs and emits events for the
// security-relevant subset of requests.
//
// Volume note: ordinary traffic is deliberately NOT forwarded. The access.log
// already persists every request on disk, so shipping each line would flood the
// pipeline for no analytical gain. This collector uploads only the security
// subset: requests classified as an attack (see signature.go), or auth failures
// (401/403) against sensitive paths. Bulk request retention stays the log
// file's job.
type Collector struct {
	cfg Config
	log *slog.Logger
}

// New builds a weblog Collector. A nil logger falls back to slog.Default so the
// collector is always safe to construct.
func New(cfg Config, log *slog.Logger) *Collector {
	if log == nil {
		log = slog.Default()
	}
	return &Collector{cfg: cfg, log: log}
}

// Name implements collector.Collector.
func (c *Collector) Name() string { return "weblog" }

// Run follows every configured access log concurrently, one goroutine per path,
// each tailing from the end (history is skipped). It blocks until ctx is
// cancelled or any tailer fails; the first non-cancellation error cancels the
// siblings and is returned. A clean shutdown returns ctx.Err().
func (c *Collector) Run(ctx context.Context, emit collector.Emit) error {
	if len(c.cfg.AccessLogs) == 0 {
		<-ctx.Done()
		return ctx.Err()
	}

	// Child context so a single tailer failure tears the whole group down.
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()

	var wg sync.WaitGroup
	errCh := make(chan error, len(c.cfg.AccessLogs))

	for _, path := range c.cfg.AccessLogs {
		path := path
		site := ""
		if c.cfg.SiteByLog != nil {
			site = c.cfg.SiteByLog[path]
		}

		c.log.Debug("weblog: following access log", "path", path, "site", site)
		wg.Add(1)
		go func() {
			defer wg.Done()
			t := &tailer.Tailer{Path: path, FromEnd: true}
			err := t.Run(ctx, func(line string) {
				c.handleLine(line, site, emit)
			})
			// context.Canceled/DeadlineExceeded is the normal shutdown path;
			// only real failures propagate. (Compared to the sentinels
			// directly to avoid pulling in the errors package.)
			if err != nil && err != context.Canceled && err != context.DeadlineExceeded {
				c.log.Error("weblog: tailer failed", "path", path, "err", err)
				select {
				case errCh <- err:
					cancel() // stop the siblings
				default:
				}
			}
		}()
	}

	wg.Wait()
	close(errCh)
	if err := <-errCh; err != nil {
		return err
	}
	return ctx.Err()
}

// handleLine parses one access-log line and, when it is security-relevant,
// emits a single weblog event. Normal traffic is dropped (see the Collector doc
// comment on volume).
func (c *Collector) handleLine(line, site string, emit collector.Emit) {
	rec, ok := Parse(line)
	if !ok {
		return
	}

	attackType, sev, score, matched := Classify(rec)
	if attackType == "" {
		// No attack signature, scanner UA, or sensitive-path hit: ordinary traffic,
		// dropped (see the Collector doc comment on volume).
		//
		// Note there is deliberately no separate "auth failure" trigger here. Any
		// request to a sensitive path is already classified as a scan by Classify
		// (via sensitivePath) regardless of HTTP status, so a 401/403 probe of such a
		// path never reaches this branch with an empty attackType. Flagging auth
		// failures on *non*-sensitive endpoints (login brute-force) is intentionally
		// left to the SSH/auth collector and center rate rules — folding it in here
		// would flag ordinary password typos as attacks.
		return
	}

	// Bound the attacker-controlled request fields before they enter the event.
	// The URL and User-Agent are uncapped up to the 256 KiB tailer line limit and
	// would otherwise exceed the center's per-field finding read caps and poison
	// the tenant's findings list (see maxFieldLen). The HTTP method is already
	// bounded to <=16 letters by the parser (reMethod); remote_addr is normally the
	// real peer IP but is trimmed defensively for logs that record a client-supplied
	// X-Forwarded-For value in that field.
	urlStr := rec.Path
	if rec.Query != "" {
		urlStr = rec.Path + "?" + rec.Query
	}
	urlStr = truncate(urlStr, maxFieldLen)
	remoteAddr := canonicalRemoteAddr(rec.RemoteAddr)
	userAgent := truncate(rec.UserAgent, maxFieldLen)

	// The query, referer and protocol travel in Event.Data, which the center
	// weblog evidence view validates (query/referer <=8192 bytes each, protocol
	// <=64 bytes, whole detail object <=32 KiB as jsonb text). They are as
	// attacker-controlled as the URL and User-Agent: a single request with a
	// padded query string or Referer header (the classified signature itself can
	// sit anywhere in it) otherwise produced an event whose evidence could never
	// be read. Classification above already ran on the full, untruncated record,
	// so capping here cannot lose a detection.
	data := map[string]any{
		"attack_type": attackType,
		"matched":     matched,
		"query":       truncate(rec.Query, maxFieldLen),
		"referer":     truncate(rec.Referer, maxFieldLen),
		"bytes":       rec.Bytes,
		"proto":       truncate(rec.Proto, maxProtoLen),
	}
	if !rec.Time.IsZero() {
		data["log_time"] = rec.Time.UTC().Format("2006-01-02T15:04:05Z07:00")
	}

	// The weblog source waits for pipeline space until shutdown (the access log
	// itself is the backlog), so a rejection only happens while stopping. The
	// line has already been consumed and there is no persisted offset to rewind,
	// so a stopping rejection is a deliberate, final drop.
	_ = emit(model.Event{
		Type:     model.EventWebLog,
		Severity: sev,
		Score:    score,
		Title:    "Web attack: " + attackType,
		Message: fmt.Sprintf("%s %s from %s (HTTP %d)",
			rec.Method, urlStr, remoteAddr, rec.Status),
		TraceKey: remoteAddr,
		SiteID:   site,
		Entities: map[string]string{
			"ip":         remoteAddr,
			"url":        urlStr,
			"method":     rec.Method,
			"status":     strconv.Itoa(rec.Status),
			"user_agent": userAgent,
		},
		Data: data,
	})
}

// canonicalRemoteAddr returns the canonical text form of a logged peer address:
// an IPv4-mapped IPv6 address (what nginx logs for every IPv4 client on a
// `listen [::]:80 ipv6only=off` dual-stack socket) is unmapped to dotted IPv4,
// IPv6 is lower-cased and RFC 5952-compressed, and an interface zone is dropped.
// That is the single spelling the rest of the pipeline keys on: the center
// weblog evidence reader only accepts a source IP equal to its canonical form,
// so a mapped spelling made the evidence of every event from such a host
// unreadable, and it also split one client across two trace keys. A value that
// is not an IP at all (a unix-socket listener's "unix:", a hostname, a
// client-supplied X-Forwarded-For list) keeps its text, rune-capped as before
// and then bounded by wlDisplayText because it becomes the trace key.
func canonicalRemoteAddr(raw string) string {
	if addr, err := netip.ParseAddr(raw); err == nil {
		return addr.WithZone("").Unmap().String()
	}
	return wlDisplayText(truncate(raw, maxFieldLen))
}

// truncate rune-caps s to n, appending an ellipsis when it was cut.
func truncate(s string, n int) string {
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return string(r[:n]) + "…"
}
