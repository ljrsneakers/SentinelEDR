package response

import (
	"context"
	"net"
	"strings"
	"testing"
)

// TestClassifyReserved pins the reserved/non-routable classifier: every address
// the whole system agrees must never be auto-blocked, plus the class label and
// evaluation order (e.g. link-local *multicast* ff02::1 is "multicast", not
// "link_local"). It mirrors the center's threatintel reserved_test.go so the two
// hand-synced copies cannot silently drift apart.
func TestClassifyReserved(t *testing.T) {
	positives := []struct {
		ip    string
		class string
	}{
		{"0.0.0.0", "unspecified"},
		{"0.1.2.3", "reserved"}, // RFC1122 0.0.0.0/8 non-zero host -> reserved (exact 0.0.0.0 stays unspecified above)
		{"::", "unspecified"},
		{"127.0.0.1", "loopback"},
		{"::1", "loopback"},
		{"169.254.1.1", "link_local"},
		{"fe80::1", "link_local"},
		{"10.0.0.1", "private"},
		{"172.16.5.4", "private"},
		{"192.168.1.1", "private"},
		{"fc00::1", "private"}, // IPv6 ULA
		{"224.0.0.1", "multicast"},
		{"ff02::1", "multicast"}, // link-local multicast -> multicast, not link_local
		{"255.255.255.255", "broadcast"},
		{"100.64.0.1", "reserved"},   // CGNAT
		{"192.0.0.1", "reserved"},    // IETF protocol assignments
		{"192.0.2.5", "reserved"},    // TEST-NET-1
		{"198.18.0.1", "reserved"},   // RFC2544 benchmarking
		{"198.51.100.9", "reserved"}, // TEST-NET-2
		{"203.0.113.5", "reserved"},  // TEST-NET-3
		{"240.0.0.1", "reserved"},    // former class E
		{"2001:db8::1", "reserved"},  // IPv6 documentation
	}
	for _, c := range positives {
		ip := net.ParseIP(c.ip)
		if ip == nil {
			t.Fatalf("test bug: %q is not a valid IP", c.ip)
		}
		cat, reserved := classifyReserved(ip)
		if !reserved {
			t.Errorf("%s: expected reserved=true", c.ip)
			continue
		}
		if cat != c.class {
			t.Errorf("%s: class = %q, want %q", c.ip, cat, c.class)
		}
	}

	// Genuinely routable public addresses must NOT be classified reserved, or the
	// responder would never block a real external attacker.
	negatives := []string{routableIP, "8.8.8.8", "1.1.1.1", "13.107.42.14", "2606:4700:4700::1111"}
	for _, s := range negatives {
		ip := net.ParseIP(s)
		if ip == nil {
			t.Fatalf("test bug: %q is not a valid IP", s)
		}
		if cat, reserved := classifyReserved(ip); reserved {
			t.Errorf("%s: expected routable, got reserved class %q", s, cat)
		}
	}
}

// TestHandleSkipsReservedIP is the core regression for the self-DoS gap: on the
// local (disconnected-autonomy) path a chain whose source IP is reserved — most
// dangerously the internal gateway behind NAT/reverse-proxy — must be skipped, not
// DROPped, and must surface a "skipped" audit naming the reason.
func TestHandleSkipsReservedIP(t *testing.T) {
	cases := []struct{ name, ip string }{
		{"loopback", "127.0.0.1"},
		{"private gateway", "10.0.0.1"},
		{"link-local", "169.254.1.1"},
		{"doc range TEST-NET-3", "203.0.113.5"},
		{"cgnat", "100.64.0.1"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			b := newFakeBlocker()
			m := NewManager(Config{Enabled: true}, b, testLogger())
			emit, evs := collect()

			m.Handle(context.Background(), bruteEvent(c.ip), emit)

			if b.blockCall != 0 || b.isBlocked(c.ip) {
				t.Fatalf("reserved ip %s must never reach the firewall", c.ip)
			}
			if len(*evs) != 1 || (*evs)[0].Data["action"] != "skipped" {
				t.Fatalf("expected one skipped audit, got %+v", *evs)
			}
			if !strings.Contains((*evs)[0].Title, "reserved") {
				t.Fatalf("audit title should name the reserved skip, got %q", (*evs)[0].Title)
			}
		})
	}
}

// TestBlockIPSkipsReservedNoop covers the command path's defense-in-depth guard:
// a reserved target is an idempotent no-op success (the center never enqueues one,
// so this only ever fires on a malformed/legacy command) while a routable target
// still blocks.
func TestBlockIPSkipsReservedNoop(t *testing.T) {
	b := newFakeBlocker()
	m := NewManager(Config{Enabled: true}, b, testLogger())

	if err := m.BlockIP(context.Background(), net.ParseIP("10.0.0.1"), 0); err != nil {
		t.Fatalf("BlockIP reserved should be a no-op success, got %v", err)
	}
	if b.blockCall != 0 || b.isBlocked("10.0.0.1") {
		t.Fatal("reserved command target must not reach the firewall")
	}

	if err := m.BlockIP(context.Background(), net.ParseIP(routableIP), 0); err != nil {
		t.Fatalf("BlockIP routable: %v", err)
	}
	if !b.isBlocked(routableIP) {
		t.Fatal("routable command target should be blocked")
	}
}

// TestUnblockIPAllowsReserved confirms the unblock direction is intentionally NOT
// reserved-guarded: an operator (or a stale rule) may have a reserved IP blocked,
// and lifting it must always succeed. Mirrors the center's
// TestEnqueueCommand_UnblockAllowsReserved.
func TestUnblockIPAllowsReserved(t *testing.T) {
	b := newFakeBlocker()
	m := NewManager(Config{Enabled: true}, b, testLogger())

	// Seed a reserved IP as blocked directly on the backend.
	if err := b.Block(context.Background(), net.ParseIP("10.0.0.1")); err != nil {
		t.Fatalf("seed block: %v", err)
	}
	if !b.isBlocked("10.0.0.1") {
		t.Fatal("precondition: seeded block should be present")
	}

	if err := m.UnblockIP(context.Background(), net.ParseIP("10.0.0.1")); err != nil {
		t.Fatalf("UnblockIP reserved should succeed, got %v", err)
	}
	if b.isBlocked("10.0.0.1") {
		t.Fatal("reserved ip should have been unblocked")
	}
}
