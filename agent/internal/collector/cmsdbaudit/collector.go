// Package cmsdbaudit performs an explicitly opted-in, read-only audit of CMS
// database administrators and WordPress active plugins. Credentials are loaded
// from protected files and are never copied into events, logs, or returned
// errors.
package cmsdbaudit

import (
	"context"
	"fmt"
	"log/slog"
	"time"

	"github.com/sentineledr/agent/internal/collector"
	"github.com/sentineledr/agent/internal/model"
)

const (
	defaultScanInterval = 15 * time.Minute
	defaultMaxTargets   = 64
)

type Config struct {
	ScanInterval    time.Duration
	MaxTargets      int
	CredentialFiles []string
}

type auditFunc func(context.Context, target) (snapshot, error)

type Collector struct {
	cfg   Config
	log   *slog.Logger
	audit auditFunc
	seen  map[string]map[string]struct{}
	bad   bool
}

func New(cfg Config, log *slog.Logger) *Collector {
	return newWithAudit(cfg, log, auditMySQL)
}

func newWithAudit(cfg Config, log *slog.Logger, audit auditFunc) *Collector {
	bad := cfg.MaxTargets > defaultMaxTargets
	if cfg.ScanInterval <= 0 {
		cfg.ScanInterval = defaultScanInterval
	}
	if cfg.MaxTargets <= 0 {
		cfg.MaxTargets = defaultMaxTargets
	}
	if len(cfg.CredentialFiles) > cfg.MaxTargets {
		bad = true
	}
	cfg.CredentialFiles = append([]string(nil), cfg.CredentialFiles...)
	if log == nil {
		log = slog.Default()
	}
	return &Collector{cfg: cfg, log: log, audit: audit, seen: make(map[string]map[string]struct{}), bad: bad}
}

func (c *Collector) Name() string { return "cms_db_audit" }

func (c *Collector) Run(ctx context.Context, emit collector.Emit) error {
	c.scan(ctx, emit)
	ticker := time.NewTicker(c.cfg.ScanInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-ticker.C:
			c.scan(ctx, emit)
		}
	}
}

func (c *Collector) scan(ctx context.Context, emit collector.Emit) {
	if c.bad {
		c.logFixed("CMS database audit configuration rejected")
		return
	}
	loaded := make([]target, 0, len(c.cfg.CredentialFiles))
	counts := make(map[string]int, len(c.cfg.CredentialFiles))
	for _, filename := range c.cfg.CredentialFiles {
		target, err := loadTarget(filename)
		if err != nil {
			c.logFixed("CMS database audit credential rejected")
			continue
		}
		loaded = append(loaded, target)
		counts[targetKey(target)]++
	}
	// The first rejected delivery stops emission for the rest of this scan, but
	// every target is still audited so its committed set keeps tracking what is
	// currently observed.
	deliver := true
	for _, target := range loaded {
		identity := targetKey(target)
		if counts[identity] != 1 {
			c.logFixed("CMS database audit target identity is duplicated")
			continue
		}
		result, ok := c.callAudit(ctx, target)
		if !ok {
			c.logFixed("CMS database audit dependency failed")
			continue
		}
		result, err := validateAndFreezeSnapshot(result)
		if err != nil {
			c.logFixed("CMS database audit returned an invalid result")
			continue
		}
		deliver = c.emitSnapshot(target, result, emit, deliver)
	}
	if !deliver {
		c.logFixed("CMS database audit event delivery deferred; will retry")
	}
}

func (c *Collector) callAudit(ctx context.Context, target target) (result snapshot, ok bool) {
	if c.audit == nil || ctx == nil {
		return snapshot{}, false
	}
	defer func() {
		if recover() != nil {
			result = snapshot{}
			ok = false
		}
	}()
	result, err := c.audit(ctx, target)
	return result, err == nil
}

// emitSnapshot offers events for items not in the target's committed set and
// returns whether delivery may continue. The new committed set is the
// previously committed items still observed plus the items accepted now; with
// every delivery accepted that is exactly the observed set. deliver=false (or
// the first rejection) stops emitting while the set is still recomputed, so an
// unsent item is offered again next scan and a vanished one is still pruned.
func (c *Collector) emitSnapshot(target target, result snapshot, emit collector.Emit, deliver bool) bool {
	identity := targetKey(target)
	previous := c.seen[identity]
	current := make(map[string]struct{}, len(result.Accounts)+len(result.ActivePlugins))
	expectedAdmins := toSet(target.ExpectedAdmins)
	expectedPlugins := toSet(target.ExpectedActivePlugins)

	for _, item := range result.Accounts {
		key := fmt.Sprintf("account|%d|%s|%s|%t", item.ID, item.Name, item.Role, item.Enabled)
		if _, alreadyEmitted := previous[key]; alreadyEmitted {
			current[key] = struct{}{}
			continue
		}
		if !deliver {
			continue
		}
		_, expected := expectedAdmins[item.Name]
		unexpected := item.Enabled && len(expectedAdmins) > 0 && !expected
		severity := model.SevInfo
		score := 10
		title := "CMS privileged database account observed"
		message := "A bounded read-only CMS database audit observed a privileged account."
		attackType := "cms_db_account_inventory"
		if unexpected {
			severity = model.SevHigh
			score = 80
			title = "Unexpected CMS privileged database account"
			message = "A privileged CMS account is outside the configured expected-account set."
			attackType = "rogue_account"
		}
		if emit(model.Event{
			Type: model.EventIntegrity, Severity: severity, Score: score,
			Title: title, Message: message,
			TraceKey: fmt.Sprintf("cmsdb:%s:%s:account:%d", target.CMS, target.SiteRoot, item.ID),
			Entities: map[string]string{"user": item.Name, "file": target.SiteRoot},
			Data: map[string]any{
				"attack_type": attackType, "cms": target.CMS, "role": item.Role,
				"enabled": item.Enabled, "expected": expected,
			},
		}) != nil {
			deliver = false
			continue
		}
		current[key] = struct{}{}
	}

	for _, plugin := range result.ActivePlugins {
		key := "plugin|" + plugin
		if _, alreadyEmitted := previous[key]; alreadyEmitted {
			current[key] = struct{}{}
			continue
		}
		if !deliver {
			continue
		}
		_, expected := expectedPlugins[plugin]
		unexpected := len(expectedPlugins) > 0 && !expected
		severity := model.SevInfo
		score := 5
		title := "WordPress active plugin observed"
		message := "A bounded read-only database audit observed an active WordPress plugin."
		if unexpected {
			severity = model.SevMedium
			score = 55
			title = "Unexpected active WordPress plugin"
			message = "An active WordPress plugin is outside the configured expected-plugin set."
		}
		if emit(model.Event{
			Type: model.EventIntegrity, Severity: severity, Score: score,
			Title: title, Message: message,
			TraceKey: "cmsdb:wordpress:" + target.SiteRoot + ":plugin:" + plugin,
			Entities: map[string]string{"file": target.SiteRoot},
			Data: map[string]any{
				"attack_type": "cms_active_plugin_inventory", "cms": "wordpress",
				"plugin": plugin, "expected": expected,
			},
		}) != nil {
			deliver = false
			continue
		}
		current[key] = struct{}{}
	}
	c.seen[identity] = current
	return deliver
}

func (c *Collector) logFixed(message string) {
	if c.log == nil {
		return
	}
	defer func() { _ = recover() }()
	c.log.Error(message)
}

func targetKey(target target) string { return target.CMS + "\x00" + target.SiteRoot }

func toSet(values []string) map[string]struct{} {
	result := make(map[string]struct{}, len(values))
	for _, value := range values {
		result[value] = struct{}{}
	}
	return result
}
