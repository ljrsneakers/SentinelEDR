package firewall

import (
	"bytes"
	"context"
	"errors"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

// fakeRunner records every invocation and replies from a scripted table keyed
// by the joined argv. A missing key returns exit-failure (mimicking iptables
// -C for an absent rule).
type fakeRunner struct {
	calls   []string
	replies map[string]reply
}

type reply struct {
	out []byte
	err error
}

type fakeExitError int

func (e fakeExitError) Error() string { return "exit failure" }
func (e fakeExitError) ExitCode() int { return int(e) }

func newFake() *fakeRunner { return &fakeRunner{replies: map[string]reply{}} }

func seedValidIPTablesChain(f *fakeRunner, bin string) {
	f.replies[bin+" -w -S SENTINELEDR"] = reply{out: []byte("-N SENTINELEDR\n")}
}

func (f *fakeRunner) run(_ context.Context, name string, args ...string) ([]byte, error) {
	key := name + " " + strings.Join(args, " ")
	f.calls = append(f.calls, key)
	if r, ok := f.replies[key]; ok {
		return r.out, r.err
	}
	return nil, fakeExitError(1)
}

func (f *fakeRunner) called(substr string) bool {
	for _, c := range f.calls {
		if strings.Contains(c, substr) {
			return true
		}
	}
	return false
}

func TestIPTablesBlockAddsDropRule(t *testing.T) {
	f := newFake()
	seedValidIPTablesChain(f, "iptables")
	// chain creation + INPUT hook succeed; -C (rule check) fails => must -A.
	// Every invocation now carries the leading -w xtables-lock wait flag.
	f.replies["iptables -w -N SENTINELEDR"] = reply{}
	f.replies["iptables -w -C INPUT -j SENTINELEDR"] = reply{}
	f.replies["iptables -w -A SENTINELEDR -s 203.0.113.7 -j DROP"] = reply{}

	fw := NewIPTables(f.run)
	if err := fw.Block(context.Background(), net.ParseIP("203.0.113.7")); err != nil {
		t.Fatalf("Block: %v", err)
	}
	if !f.called("-A SENTINELEDR -s 203.0.113.7 -j DROP") {
		t.Fatalf("expected DROP rule to be appended; calls=%v", f.calls)
	}
}

func TestIPTablesBlockIdempotent(t *testing.T) {
	f := newFake()
	seedValidIPTablesChain(f, "iptables")
	f.replies["iptables -w -N SENTINELEDR"] = reply{}
	f.replies["iptables -w -C INPUT -j SENTINELEDR"] = reply{}
	// Rule already present: -C succeeds, so -A must NOT be issued.
	f.replies["iptables -w -C SENTINELEDR -s 203.0.113.7 -j DROP"] = reply{}

	fw := NewIPTables(f.run)
	if err := fw.Block(context.Background(), net.ParseIP("203.0.113.7")); err != nil {
		t.Fatalf("Block: %v", err)
	}
	if f.called("-A SENTINELEDR -s 203.0.113.7") {
		t.Fatalf("must not re-add an existing rule; calls=%v", f.calls)
	}
}

func TestIPTablesCheckFailuresDoNotMutateOrForgetRules(t *testing.T) {
	t.Run("block check", func(t *testing.T) {
		f := newFake()
		seedValidIPTablesChain(f, "iptables")
		f.replies["iptables -w -N SENTINELEDR"] = reply{}
		f.replies["iptables -w -C INPUT -j SENTINELEDR"] = reply{}
		f.replies["iptables -w -C SENTINELEDR -s 45.9.148.99 -j DROP"] = reply{err: fakeExitError(2)}
		fw := NewIPTables(f.run)
		if err := fw.Block(context.Background(), net.ParseIP("45.9.148.99")); err == nil {
			t.Fatal("Block accepted an operational rule-check failure")
		}
		if f.called("-A SENTINELEDR -s 45.9.148.99") {
			t.Fatalf("Block mutated after failed rule check: %v", f.calls)
		}
	})

	t.Run("unblock check", func(t *testing.T) {
		f := newFake()
		seedValidIPTablesChain(f, "iptables")
		f.replies["iptables -w -C SENTINELEDR -s 45.9.148.99 -j DROP"] = reply{err: fakeExitError(2)}
		fw := NewIPTables(f.run)
		if err := fw.Unblock(context.Background(), net.ParseIP("45.9.148.99")); err == nil {
			t.Fatal("Unblock treated an operational rule-check failure as an absent rule")
		}
		if f.called("-D SENTINELEDR -s 45.9.148.99") {
			t.Fatalf("Unblock mutated after failed rule check: %v", f.calls)
		}
	})
}

func TestIPTablesListReportsOperationalFailure(t *testing.T) {
	f := newFake()
	f.replies["iptables -w -S SENTINELEDR"] = reply{err: fakeExitError(2)}
	fw := NewIPTables(f.run)
	if _, err := fw.List(context.Background()); err == nil {
		t.Fatal("List suppressed an operational firewall failure")
	}
}

func TestLimitedOutputRetainsBoundedPrefix(t *testing.T) {
	var out limitedOutput
	payload := []byte(strings.Repeat("x", maxCommandOutputBytes+1024))
	n, err := out.Write(payload)
	if err != nil || n != len(payload) {
		t.Fatalf("Write = %d, %v; want %d, nil", n, err, len(payload))
	}
	if out.Len() != maxCommandOutputBytes || !out.truncated {
		t.Fatalf("limited output = %d bytes, truncated=%v", out.Len(), out.truncated)
	}
}

func TestDefaultRunnerRejectsOversizedCommandOutput(t *testing.T) {
	out, err := runCommand(context.Background(), os.Args[0], "-test.run=^TestFirewallHelperProcess$", "--", "oversized")
	if !errors.Is(err, errCommandOutputLimit) {
		t.Fatalf("defaultRunner error = %v, want output-limit error", err)
	}
	if len(out) != maxCommandOutputBytes {
		t.Fatalf("defaultRunner retained %d bytes, want %d", len(out), maxCommandOutputBytes)
	}
}

func TestRunCommandPreservesLogicalArgv0(t *testing.T) {
	_, err := runCommandAs(context.Background(), os.Args[0], "iptables", "-test.run=^TestFirewallHelperProcess$", "--", "argv0")
	if err != nil {
		t.Fatalf("runCommandAs: %v", err)
	}
}

func TestRunCommandUsesMinimalEnvironmentAndRootDirectory(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("firewall command contract is Linux-specific")
	}
	t.Setenv("HOME", "/tmp/untrusted-home")
	t.Setenv("LANG", "untrusted-locale")
	t.Setenv("LC_ALL", "untrusted-locale")
	t.Setenv("PATH", "/tmp/untrusted-bin")
	t.Setenv("LD_LIBRARY_PATH", "/tmp/untrusted-libs")
	t.Setenv("LOCPATH", "/tmp/untrusted-locale-data")
	t.Setenv("XTABLES_LIBDIR", "/tmp/untrusted-xtables")
	t.Setenv("SENTINELEDR_FIREWALL_UNTRUSTED", "secret")

	_, err := runCommand(context.Background(), os.Args[0], "-test.run=^TestFirewallHelperProcess$", "--", "contract")
	if err != nil {
		t.Fatalf("runCommand: %v", err)
	}
}

func TestRunCommandCancellationKillsDescendants(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("process-group cancellation is Linux-specific")
	}
	dir := t.TempDir()
	ready := filepath.Join(dir, "ready")
	survived := filepath.Join(dir, "survived")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	pollDone := make(chan struct{})
	go func() {
		defer close(pollDone)
		ticker := time.NewTicker(5 * time.Millisecond)
		defer ticker.Stop()
		timer := time.NewTimer(2 * time.Second)
		defer timer.Stop()
		for {
			if _, err := os.Stat(ready); err == nil {
				cancel()
				return
			}
			select {
			case <-ticker.C:
			case <-timer.C:
				cancel()
				return
			}
		}
	}()

	started := time.Now()
	_, err := runCommandAs(ctx, os.Args[0], "iptables", "-test.run=^TestFirewallHelperProcess$", "--", "descendant-parent", os.Args[0], ready, survived)
	<-pollDone
	if err == nil {
		t.Fatal("cancelled firewall command returned success")
	}
	if _, statErr := os.Stat(ready); statErr != nil {
		t.Fatalf("descendant did not start before cancellation: %v", statErr)
	}
	if elapsed := time.Since(started); elapsed > 2*time.Second+firewallCommandWaitDelay {
		t.Fatalf("cancelled command tree returned after %v", elapsed)
	}
	time.Sleep(500 * time.Millisecond)
	if _, statErr := os.Stat(survived); !os.IsNotExist(statErr) {
		t.Fatalf("descendant survived process-group cancellation: %v", statErr)
	}
}

func TestIPTablesBlockUsesSingleBoundedOperationContext(t *testing.T) {
	var operationDeadline time.Time
	calls := 0
	run := func(ctx context.Context, name string, args ...string) ([]byte, error) {
		deadline, ok := ctx.Deadline()
		if !ok {
			t.Fatal("firewall runner received a context without a deadline")
		}
		if operationDeadline.IsZero() {
			operationDeadline = deadline
		} else if !deadline.Equal(operationDeadline) {
			t.Fatalf("firewall operation renewed deadline: first=%v current=%v", operationDeadline, deadline)
		}
		calls++
		switch name + " " + strings.Join(args, " ") {
		case "iptables -w -N SENTINELEDR":
			return nil, nil
		case "iptables -w -S SENTINELEDR":
			return []byte("-N SENTINELEDR\n"), nil
		case "iptables -w -C INPUT -j SENTINELEDR":
			return nil, nil
		case "iptables -w -C SENTINELEDR -s 45.9.148.99 -j DROP":
			return nil, fakeExitError(1)
		case "iptables -w -A SENTINELEDR -s 45.9.148.99 -j DROP":
			return nil, nil
		default:
			return nil, errors.New("unexpected firewall invocation")
		}
	}

	start := time.Now()
	if err := NewIPTables(run).Block(context.Background(), net.ParseIP("45.9.148.99")); err != nil {
		t.Fatalf("Block: %v", err)
	}
	remaining := time.Until(operationDeadline)
	if calls != 5 || remaining <= 0 || remaining > maxFirewallOperationDuration ||
		operationDeadline.Sub(start) < maxFirewallOperationDuration-time.Second {
		t.Fatalf("calls=%d remaining=%v, want one fresh %v operation budget", calls, remaining, maxFirewallOperationDuration)
	}
}

func TestFirewallOperationsRejectNilContextBeforeRunner(t *testing.T) {
	called := false
	run := func(context.Context, string, ...string) ([]byte, error) {
		called = true
		return nil, nil
	}
	ip := net.ParseIP("45.9.148.99")
	ipt := NewIPTables(run)
	nft := NewNFTables(run)
	tests := []struct {
		name string
		call func() error
	}{
		// These calls deliberately characterize fail-closed handling of a broken caller.
		{name: "iptables block", call: func() error { return ipt.Block(nil, ip) }},          //nolint:staticcheck
		{name: "iptables unblock", call: func() error { return ipt.Unblock(nil, ip) }},      //nolint:staticcheck
		{name: "iptables list", call: func() error { _, err := ipt.List(nil); return err }}, //nolint:staticcheck
		{name: "nftables block", call: func() error { return nft.Block(nil, ip) }},          //nolint:staticcheck
		{name: "nftables unblock", call: func() error { return nft.Unblock(nil, ip) }},      //nolint:staticcheck
		{name: "nftables list", call: func() error { _, err := nft.List(nil); return err }}, //nolint:staticcheck
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if err := tc.call(); !errors.Is(err, errFirewallContextRequired) {
				t.Fatalf("error = %v, want context-required failure", err)
			}
		})
	}
	if called {
		t.Fatal("nil context reached firewall runner")
	}
}

func TestFirewallBinaryResolutionIgnoresPATH(t *testing.T) {
	dir := t.TempDir()
	hijack := filepath.Join(dir, "nft")
	if err := os.WriteFile(hijack, []byte("not executed"), 0o700); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	t.Setenv("PATH", dir)

	path, err := resolveFirewallBinary("nft")
	if err == nil && path == hijack {
		t.Fatal("trusted firewall resolution accepted a PATH-controlled binary")
	}
	if _, err := resolveFirewallBinary(os.Args[0]); !errors.Is(err, errFirewallBinaryUnavailable) {
		t.Fatalf("unknown binary error = %v, want fixed unavailable error", err)
	}
}

func TestFirstExecutableRequiresAbsoluteCleanTrustedCandidate(t *testing.T) {
	untrusted := filepath.Join(t.TempDir(), "untrusted")
	trusted := filepath.Join(t.TempDir(), "trusted")
	const resolved = "/resolved/firewall-tool"
	var checked []string
	validate := func(candidate string) (string, bool) {
		checked = append(checked, candidate)
		return resolved, candidate == trusted
	}

	got, err := firstExecutableWithValidator([]string{"relative", untrusted, trusted}, validate)
	if err != nil || got != resolved {
		t.Fatalf("firstExecutableWithValidator = %q, %v; want %q, nil", got, err, resolved)
	}
	if len(checked) != 2 || checked[0] != untrusted || checked[1] != trusted {
		t.Fatalf("validator saw %v, want only clean absolute candidates", checked)
	}
	if _, err := firstExecutableWithValidator([]string{trusted}, nil); !errors.Is(err, errFirewallBinaryUnavailable) {
		t.Fatalf("nil validator error = %v, want unavailable", err)
	}
}

func TestFirewallHelperProcess(t *testing.T) {
	mode := ""
	var modeArgs []string
	for i, arg := range os.Args {
		if arg == "--" && i+1 < len(os.Args) {
			mode = os.Args[i+1]
			modeArgs = os.Args[i+2:]
			break
		}
	}
	switch mode {
	case "":
		return
	case "argv0":
		if os.Args[0] != "iptables" {
			os.Exit(2)
		}
		os.Exit(0)
	case "contract":
		cwd, err := os.Getwd()
		wantEnv := []string{
			"HOME=/",
			"LANG=C",
			"LC_ALL=C",
			"PATH=/usr/sbin:/usr/bin:/sbin:/bin",
		}
		if err != nil || cwd != "/" || !slices.Equal(os.Environ(), wantEnv) {
			os.Exit(2)
		}
		os.Exit(0)
	case "descendant-parent":
		if len(modeArgs) != 3 {
			os.Exit(2)
		}
		executable, ready, survived := modeArgs[0], modeArgs[1], modeArgs[2]
		child := exec.Command(executable, "-test.run=^TestFirewallHelperProcess$", "--", "descendant", ready, survived)
		child.Stdout = os.Stdout
		child.Stderr = os.Stderr
		if err := child.Start(); err != nil {
			os.Exit(2)
		}
		time.Sleep(30 * time.Second)
		os.Exit(2)
	case "descendant":
		if len(modeArgs) != 2 {
			os.Exit(2)
		}
		ready, survived := modeArgs[0], modeArgs[1]
		if err := os.WriteFile(ready, []byte("ready"), 0o600); err != nil {
			os.Exit(2)
		}
		time.Sleep(300 * time.Millisecond)
		if err := os.WriteFile(survived, []byte("survived"), 0o600); err != nil {
			os.Exit(2)
		}
		os.Exit(0)
	case "oversized":
	default:
		os.Exit(2)
	}
	payload := bytes.Repeat([]byte("x"), maxCommandOutputBytes+4096)
	if _, err := os.Stdout.Write(payload); err != nil {
		os.Exit(2)
	}
	os.Exit(0)
}

func TestIPTablesUsesIP6TablesForV6(t *testing.T) {
	f := newFake()
	seedValidIPTablesChain(f, "ip6tables")
	f.replies["ip6tables -w -N SENTINELEDR"] = reply{}
	f.replies["ip6tables -w -C INPUT -j SENTINELEDR"] = reply{}
	f.replies["ip6tables -w -A SENTINELEDR -s 2001:db8::1 -j DROP"] = reply{}

	fw := NewIPTables(f.run)
	if err := fw.Block(context.Background(), net.ParseIP("2001:db8::1")); err != nil {
		t.Fatalf("Block: %v", err)
	}
	if !f.called("ip6tables -w -A SENTINELEDR -s 2001:db8::1 -j DROP") {
		t.Fatalf("IPv6 must go through ip6tables; calls=%v", f.calls)
	}
}

// TestIPTablesAlwaysWaitsForXtablesLock is the M3.26a regression guard for the
// portable xtables-lock wait: every iptables/ip6tables invocation the backend
// emits — across ensure/Block/Unblock/List, both families — MUST carry "-w" as
// its first argument. Without it, a sibling process (fail2ban / docker / the
// BaoTa panel, or a second concurrent SentinelEDR block of a different IP after
// the manager releases its mutex) holding the kernel-wide lock makes the CLI exit
// immediately ("Another app is currently holding the xtables lock"), silently
// dropping the block. Bare "-w" (no seconds) is required for CentOS 7's iptables
// 1.4.21, which rejects the numeric "-w N" form.
func TestIPTablesAlwaysWaitsForXtablesLock(t *testing.T) {
	f := newFake()
	seedValidIPTablesChain(f, "iptables")
	// Block path (v4): chain create + hook, -C absent so -A runs.
	f.replies["iptables -w -N SENTINELEDR"] = reply{}
	f.replies["iptables -w -C INPUT -j SENTINELEDR"] = reply{}
	f.replies["iptables -w -A SENTINELEDR -s 45.9.148.99 -j DROP"] = reply{}
	fw := NewIPTables(f.run)
	if err := fw.Block(context.Background(), net.ParseIP("45.9.148.99")); err != nil {
		t.Fatalf("Block: %v", err)
	}
	// Unblock path: -C now reports the rule present, so -D runs.
	f.replies["iptables -w -C SENTINELEDR -s 45.9.148.99 -j DROP"] = reply{}
	f.replies["iptables -w -D SENTINELEDR -s 45.9.148.99 -j DROP"] = reply{}
	if err := fw.Unblock(context.Background(), net.ParseIP("45.9.148.99")); err != nil {
		t.Fatalf("Unblock: %v", err)
	}
	// List path: both families are queried with -S.
	f.replies["iptables -w -S SENTINELEDR"] = reply{out: []byte("-N SENTINELEDR\n-A SENTINELEDR -s 45.9.148.99/32 -j DROP\n")}
	f.replies["ip6tables -w -S SENTINELEDR"] = reply{out: []byte("-N SENTINELEDR\n")}
	if _, err := fw.List(context.Background()); err != nil {
		t.Fatalf("List: %v", err)
	}

	if len(f.calls) == 0 {
		t.Fatal("no iptables calls recorded")
	}
	for _, c := range f.calls {
		fields := strings.Fields(c)
		if len(fields) < 2 {
			t.Fatalf("malformed call %q", c)
		}
		if fields[0] != "iptables" && fields[0] != "ip6tables" {
			t.Fatalf("unexpected binary in call %q", c)
		}
		if fields[1] != "-w" {
			t.Fatalf("invocation missing leading -w xtables-lock wait: %q", c)
		}
	}
}

func TestParseIPTablesList(t *testing.T) {
	out := []byte("-N SENTINELEDR\n" +
		"-A SENTINELEDR -s 1.2.3.4/32 -j DROP\n" +
		"-A SENTINELEDR -s 5.6.7.8/32 -j DROP\n")
	got, err := parseManagedIPTablesChain(out, true)
	if err != nil {
		t.Fatalf("parseManagedIPTablesChain: %v", err)
	}
	want := []string{"1.2.3.4", "5.6.7.8"}
	if len(got) != len(want) {
		t.Fatalf("got %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("got %v, want %v", got, want)
		}
	}
}

func TestIPTablesRejectsIncompatibleManagedChainBeforeMutation(t *testing.T) {
	for _, tc := range []struct {
		name string
		out  string
	}{
		{name: "early return", out: "-N SENTINELEDR\n-A SENTINELEDR -j RETURN\n"},
		{name: "accept rule", out: "-N SENTINELEDR\n-A SENTINELEDR -s 45.9.148.99/32 -j ACCEPT\n"},
		{name: "wide drop", out: "-N SENTINELEDR\n-A SENTINELEDR -s 45.9.148.0/24 -j DROP\n"},
		{name: "wrong family", out: "-N SENTINELEDR\n-A SENTINELEDR -s 2001:4860:4860::8888/128 -j DROP\n"},
		{name: "missing declaration", out: "-A SENTINELEDR -s 45.9.148.99/32 -j DROP\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFake()
			f.replies["iptables -w -N SENTINELEDR"] = reply{
				out: []byte("iptables: Chain already exists."),
				err: fakeExitError(1),
			}
			f.replies["iptables -w -S SENTINELEDR"] = reply{out: []byte(tc.out)}
			fw := NewIPTables(f.run)
			err := fw.Block(context.Background(), net.ParseIP("45.9.148.99"))
			if !errors.Is(err, errIPTablesStructure) {
				t.Fatalf("Block error = %v, want incompatible-chain error", err)
			}
			if f.called("-C SENTINELEDR -s") || f.called("-A SENTINELEDR -s") {
				t.Fatalf("incompatible chain reached block mutation: %v", f.calls)
			}
			if f.called("-C INPUT -j SENTINELEDR") || f.called("-I INPUT") {
				t.Fatalf("incompatible chain was attached to INPUT: %v", f.calls)
			}
		})
	}
}

func TestIPTablesManagedChainValidationIsCachedPerFamily(t *testing.T) {
	f := newFake()
	seedValidIPTablesChain(f, "iptables")
	f.replies["iptables -w -N SENTINELEDR"] = reply{}
	f.replies["iptables -w -C INPUT -j SENTINELEDR"] = reply{}
	f.replies["iptables -w -A SENTINELEDR -s 45.9.148.99 -j DROP"] = reply{}
	f.replies["iptables -w -A SENTINELEDR -s 45.9.148.100 -j DROP"] = reply{}
	fw := NewIPTables(f.run)
	for _, raw := range []string{"45.9.148.99", "45.9.148.100"} {
		if err := fw.Block(context.Background(), net.ParseIP(raw)); err != nil {
			t.Fatalf("Block(%s): %v", raw, err)
		}
	}
	count := 0
	for _, call := range f.calls {
		if call == "iptables -w -S SENTINELEDR" {
			count++
		}
	}
	if count != 1 {
		t.Fatalf("managed chain validation calls=%d, want 1; calls=%v", count, f.calls)
	}
}

func TestIPTablesEnsureIsSerializedAcrossConcurrentBlocks(t *testing.T) {
	validationStarted := make(chan struct{})
	releaseValidation := make(chan struct{})
	secondCreate := make(chan struct{})
	var onceValidation sync.Once
	var onceSecond sync.Once
	var mu sync.Mutex
	createCalls := 0
	run := func(_ context.Context, name string, args ...string) ([]byte, error) {
		key := name + " " + strings.Join(args, " ")
		switch key {
		case "iptables -w -N SENTINELEDR":
			mu.Lock()
			createCalls++
			if createCalls == 2 {
				onceSecond.Do(func() { close(secondCreate) })
			}
			mu.Unlock()
			return nil, nil
		case "iptables -w -S SENTINELEDR":
			onceValidation.Do(func() { close(validationStarted) })
			<-releaseValidation
			return []byte("-N SENTINELEDR\n"), nil
		case "iptables -w -C INPUT -j SENTINELEDR":
			return nil, nil
		}
		if strings.Contains(key, "-w -A SENTINELEDR -s") {
			return nil, nil
		}
		return nil, fakeExitError(1)
	}

	fw := NewIPTables(run)
	results := make(chan error, 2)
	go func() {
		results <- fw.Block(context.Background(), net.ParseIP("45.9.148.99"))
	}()
	select {
	case <-validationStarted:
	case <-time.After(2 * time.Second):
		t.Fatal("first block did not reach managed-chain validation")
	}
	go func() {
		results <- fw.Block(context.Background(), net.ParseIP("45.9.148.100"))
	}()
	select {
	case <-secondCreate:
		t.Fatal("second block entered ensure while first validation was in flight")
	case <-time.After(100 * time.Millisecond):
	}
	close(releaseValidation)
	for range 2 {
		if err := <-results; err != nil {
			t.Fatalf("concurrent Block: %v", err)
		}
	}
}

func TestIPTablesListRejectsIncompatibleManagedChain(t *testing.T) {
	f := newFake()
	f.replies["iptables -w -S SENTINELEDR"] = reply{out: []byte("-N SENTINELEDR\n-A SENTINELEDR -j RETURN\n")}
	fw := NewIPTables(f.run)
	if _, err := fw.List(context.Background()); !errors.Is(err, errIPTablesStructure) {
		t.Fatalf("List error = %v, want incompatible-chain error", err)
	}
}

func TestIPTablesUnblockValidatesOwnershipBeforeMutation(t *testing.T) {
	t.Run("missing chain", func(t *testing.T) {
		f := newFake()
		fw := NewIPTables(f.run)
		if err := fw.Unblock(context.Background(), net.ParseIP("45.9.148.99")); err != nil {
			t.Fatalf("Unblock missing chain: %v", err)
		}
		if f.called("-C SENTINELEDR -s") || f.called("-D SENTINELEDR -s") {
			t.Fatalf("missing chain reached rule mutation: %v", f.calls)
		}
	})

	t.Run("incompatible chain", func(t *testing.T) {
		f := newFake()
		f.replies["iptables -w -S SENTINELEDR"] = reply{out: []byte("-N SENTINELEDR\n-A SENTINELEDR -j RETURN\n")}
		fw := NewIPTables(f.run)
		err := fw.Unblock(context.Background(), net.ParseIP("45.9.148.99"))
		if !errors.Is(err, errIPTablesStructure) {
			t.Fatalf("Unblock error = %v, want incompatible-chain error", err)
		}
		if f.called("-C SENTINELEDR -s") || f.called("-D SENTINELEDR -s") {
			t.Fatalf("incompatible chain reached rule mutation: %v", f.calls)
		}
	})

	t.Run("validation failure", func(t *testing.T) {
		f := newFake()
		f.replies["iptables -w -S SENTINELEDR"] = reply{out: []byte("permission denied"), err: fakeExitError(2)}
		fw := NewIPTables(f.run)
		if err := fw.Unblock(context.Background(), net.ParseIP("45.9.148.99")); err == nil {
			t.Fatal("Unblock suppressed managed-chain validation failure")
		}
		if f.called("-D SENTINELEDR -s") {
			t.Fatalf("validation failure reached delete: %v", f.calls)
		}
	})
}

func TestNFTablesBlockAddsElement(t *testing.T) {
	f := newFake()
	seedValidNFTables(f)
	f.replies["nft add element inet sentineldr blocklist4 { 203.0.113.9 }"] = reply{}

	fw := NewNFTables(f.run)
	if err := fw.Block(context.Background(), net.ParseIP("203.0.113.9")); err != nil {
		t.Fatalf("Block: %v", err)
	}
	if !f.called("nft add element inet sentineldr blocklist4 { 203.0.113.9 }") {
		t.Fatalf("expected element add; calls=%v", f.calls)
	}
}

// TestNFTablesBlockIdempotent is the M3.26a guard for nft add-element
// idempotency. Interval sets do NOT silently dedupe: `nft add element` for an
// address already in the set exits non-zero with "File exists". Block must treat
// that as success (via isExists) so re-blocking a still-active repeat offender
// does not surface as a spurious block-failure. Mirrors the iptables idempotency
// contract in TestIPTablesBlockIdempotent.
func TestNFTablesBlockIdempotent(t *testing.T) {
	f := newFake()
	seedValidNFTables(f)
	// The address is already present: nft exits non-zero with "File exists".
	f.replies["nft add element inet sentineldr blocklist4 { 203.0.113.9 }"] = reply{
		out: []byte("Error: Could not process rule: File exists"),
		err: errors.New("exit status 1"),
	}

	fw := NewNFTables(f.run)
	if err := fw.Block(context.Background(), net.ParseIP("203.0.113.9")); err != nil {
		t.Fatalf("Block on an already-present element must be a no-op success, got %v", err)
	}
}

func managedNFTTableOutput(v4Type, v4Flags, v4Elements, v6Type, v6Flags, v6Elements, chainHeader, chainRules string) []byte {
	elements := func(value string) string {
		if value == "" {
			return ""
		}
		return " elements = { " + value + " }\n"
	}
	return []byte("table inet sentineldr {\n" +
		" set blocklist4 {\n type " + v4Type + "\n flags " + v4Flags + "\n" + elements(v4Elements) + " }\n" +
		" set blocklist6 {\n type " + v6Type + "\n flags " + v6Flags + "\n" + elements(v6Elements) + " }\n" +
		" chain input {\n " + chainHeader + "\n" + chainRules + " }\n" +
		"}\n")
}

func validManagedNFTTable(v4Elements, v6Elements string) []byte {
	return managedNFTTableOutput(
		"ipv4_addr", "interval", v4Elements,
		"ipv6_addr", "interval", v6Elements,
		"type filter hook input priority -10; policy accept;",
		" ip saddr @blocklist4 drop\n ip6 saddr @blocklist6 drop\n",
	)
}

func seedValidNFTables(f *fakeRunner) {
	f.replies["nft add table inet sentineldr"] = reply{}
	f.replies["nft add set inet sentineldr blocklist4 { type ipv4_addr ; flags interval ; }"] = reply{}
	f.replies["nft add set inet sentineldr blocklist6 { type ipv6_addr ; flags interval ; }"] = reply{}
	f.replies["nft add chain inet sentineldr input { type filter hook input priority -10 ; policy accept ; }"] = reply{}
	f.replies["nft list table inet sentineldr"] = reply{out: validManagedNFTTable("", "")}
}

func TestNFTablesRejectsIncompatibleManagedObjects(t *testing.T) {
	t.Run("set type", func(t *testing.T) {
		f := newFake()
		seedValidNFTables(f)
		f.replies["nft list table inet sentineldr"] = reply{out: managedNFTTableOutput(
			"ipv6_addr", "interval", "", "ipv6_addr", "interval", "",
			"type filter hook input priority -10; policy accept;",
			" ip saddr @blocklist4 drop\n ip6 saddr @blocklist6 drop\n",
		)}
		fw := NewNFTables(f.run)
		if err := fw.Block(context.Background(), net.ParseIP("45.9.148.99")); !errors.Is(err, errNFTablesStructure) {
			t.Fatalf("Block error = %v, want incompatible-structure error", err)
		}
		if f.called("nft add element") {
			t.Fatalf("incompatible set must fail before mutation: %v", f.calls)
		}
	})

	t.Run("set flags", func(t *testing.T) {
		f := newFake()
		seedValidNFTables(f)
		f.replies["nft list table inet sentineldr"] = reply{out: managedNFTTableOutput(
			"ipv4_addr", "timeout", "", "ipv6_addr", "interval", "",
			"type filter hook input priority -10; policy accept;",
			" ip saddr @blocklist4 drop\n ip6 saddr @blocklist6 drop\n",
		)}
		fw := NewNFTables(f.run)
		if err := fw.Block(context.Background(), net.ParseIP("45.9.148.99")); !errors.Is(err, errNFTablesStructure) {
			t.Fatalf("Block error = %v, want incompatible-structure error", err)
		}
		if f.called("nft add element") {
			t.Fatalf("set without interval flag must fail before mutation: %v", f.calls)
		}
	})

	t.Run("base chain", func(t *testing.T) {
		f := newFake()
		seedValidNFTables(f)
		f.replies["nft list table inet sentineldr"] = reply{out: managedNFTTableOutput(
			"ipv4_addr", "interval", "", "ipv6_addr", "interval", "",
			"type filter hook output priority -10; policy accept;",
			"",
		)}
		fw := NewNFTables(f.run)
		if err := fw.Block(context.Background(), net.ParseIP("45.9.148.99")); !errors.Is(err, errNFTablesStructure) {
			t.Fatalf("Block error = %v, want incompatible-structure error", err)
		}
		if f.called("nft add rule") || f.called("nft add element") {
			t.Fatalf("incompatible chain must fail before rule or element mutation: %v", f.calls)
		}
	})
}

func TestNFTablesRejectsUnexpectedRulesBeforeMutation(t *testing.T) {
	f := newFake()
	seedValidNFTables(f)
	f.replies["nft list table inet sentineldr"] = reply{out: managedNFTTableOutput(
		"ipv4_addr", "interval", "", "ipv6_addr", "interval", "",
		"type filter hook input priority -10; policy accept;",
		" ip saddr @blocklist4 accept\n log prefix @blocklist6\n",
	)}

	fw := NewNFTables(f.run)
	if err := fw.Block(context.Background(), net.ParseIP("45.9.148.99")); !errors.Is(err, errNFTablesStructure) {
		t.Fatalf("Block error = %v, want incompatible-structure error", err)
	}
	if f.called("nft add rule") || f.called("nft add element") {
		t.Fatalf("unexpected chain rules reached mutation: %v", f.calls)
	}
}

func TestNFTablesExistingTableIsValidatedBeforeCreationOrMutation(t *testing.T) {
	f := newFake()
	f.replies["nft add table inet sentineldr"] = reply{out: []byte("File exists"), err: fakeExitError(1)}
	f.replies["nft list table inet sentineldr"] = reply{out: []byte("table inet sentineldr { set foreign { type ipv4_addr } }")}
	fw := NewNFTables(f.run)
	if err := fw.Block(context.Background(), net.ParseIP("45.9.148.99")); !errors.Is(err, errNFTablesStructure) {
		t.Fatalf("Block error = %v, want incompatible-structure error", err)
	}
	if f.called("nft add set") || f.called("nft add chain") || f.called("nft add rule") || f.called("nft add element") {
		t.Fatalf("pre-existing incompatible table was modified: %v", f.calls)
	}
}

func TestNFTablesAddsMissingRulesOnlyAfterStrictValidation(t *testing.T) {
	f := newFake()
	f.replies["nft add table inet sentineldr"] = reply{out: []byte("File exists"), err: fakeExitError(1)}
	f.replies["nft list table inet sentineldr"] = reply{out: managedNFTTableOutput(
		"ipv4_addr", "interval", "", "ipv6_addr", "interval", "",
		"type filter hook input priority -10; policy accept;", "",
	)}
	f.replies["nft add rule inet sentineldr input ip saddr @blocklist4 drop"] = reply{}
	f.replies["nft add rule inet sentineldr input ip6 saddr @blocklist6 drop"] = reply{}
	f.replies["nft add element inet sentineldr blocklist4 { 45.9.148.99 }"] = reply{}
	fw := NewNFTables(f.run)
	if err := fw.Block(context.Background(), net.ParseIP("45.9.148.99")); err != nil {
		t.Fatalf("Block: %v", err)
	}
	if !f.called("nft add rule inet sentineldr input ip saddr @blocklist4 drop") ||
		!f.called("nft add rule inet sentineldr input ip6 saddr @blocklist6 drop") {
		t.Fatalf("strict empty chain did not receive both managed rules: %v", f.calls)
	}
}

func TestNFTablesUnblockValidatesOwnershipBeforeDeletion(t *testing.T) {
	t.Run("missing table", func(t *testing.T) {
		f := newFake()
		f.replies["nft list table inet sentineldr"] = reply{out: []byte("No such file"), err: fakeExitError(1)}
		if err := NewNFTables(f.run).Unblock(context.Background(), net.ParseIP("45.9.148.99")); err != nil {
			t.Fatalf("Unblock missing table: %v", err)
		}
		if f.called("nft delete element") {
			t.Fatalf("missing table reached deletion: %v", f.calls)
		}
	})

	t.Run("incompatible table", func(t *testing.T) {
		f := newFake()
		f.replies["nft list table inet sentineldr"] = reply{out: managedNFTTableOutput(
			"ipv4_addr", "interval", "45.9.148.99", "ipv6_addr", "interval", "",
			"type filter hook input priority -10; policy accept;",
			" ip saddr @blocklist4 accept\n ip6 saddr @blocklist6 drop\n",
		)}
		err := NewNFTables(f.run).Unblock(context.Background(), net.ParseIP("45.9.148.99"))
		if !errors.Is(err, errNFTablesStructure) {
			t.Fatalf("Unblock error = %v, want incompatible-structure error", err)
		}
		if f.called("nft delete element") {
			t.Fatalf("incompatible table reached deletion: %v", f.calls)
		}
	})

	t.Run("valid table", func(t *testing.T) {
		f := newFake()
		f.replies["nft list table inet sentineldr"] = reply{out: validManagedNFTTable("45.9.148.99", "")}
		f.replies["nft delete element inet sentineldr blocklist4 { 45.9.148.99 }"] = reply{}
		if err := NewNFTables(f.run).Unblock(context.Background(), net.ParseIP("45.9.148.99")); err != nil {
			t.Fatalf("Unblock valid table: %v", err)
		}
		if !f.called("nft delete element inet sentineldr blocklist4 { 45.9.148.99 }") {
			t.Fatalf("valid managed table did not reach exact deletion: %v", f.calls)
		}
	})
}

func TestNFTablesEnsureIsSerializedAndCached(t *testing.T) {
	validationStarted := make(chan struct{})
	releaseValidation := make(chan struct{})
	secondCreate := make(chan struct{})
	var onceValidation sync.Once
	var onceSecond sync.Once
	var mu sync.Mutex
	createCalls := 0
	listCalls := 0
	run := func(_ context.Context, name string, args ...string) ([]byte, error) {
		key := name + " " + strings.Join(args, " ")
		switch {
		case key == "nft add table inet sentineldr":
			mu.Lock()
			createCalls++
			if createCalls == 2 {
				onceSecond.Do(func() { close(secondCreate) })
			}
			mu.Unlock()
			return nil, nil
		case strings.HasPrefix(key, "nft add set inet sentineldr "),
			strings.HasPrefix(key, "nft add chain inet sentineldr input "):
			return nil, nil
		case key == "nft list table inet sentineldr":
			mu.Lock()
			listCalls++
			mu.Unlock()
			onceValidation.Do(func() { close(validationStarted) })
			<-releaseValidation
			return validManagedNFTTable("", ""), nil
		case strings.HasPrefix(key, "nft add element inet sentineldr blocklist4 "):
			return nil, nil
		default:
			return nil, errors.New("unexpected nftables invocation")
		}
	}

	fw := NewNFTables(run)
	results := make(chan error, 2)
	go func() { results <- fw.Block(context.Background(), net.ParseIP("45.9.148.99")) }()
	select {
	case <-validationStarted:
	case <-time.After(2 * time.Second):
		t.Fatal("first block did not reach managed-table validation")
	}
	go func() { results <- fw.Block(context.Background(), net.ParseIP("45.9.148.100")) }()
	select {
	case <-secondCreate:
		t.Fatal("second block entered initialization while validation was in flight")
	case <-time.After(100 * time.Millisecond):
	}
	close(releaseValidation)
	for range 2 {
		if err := <-results; err != nil {
			t.Fatalf("concurrent Block: %v", err)
		}
	}
	mu.Lock()
	defer mu.Unlock()
	if createCalls != 1 || listCalls != 1 {
		t.Fatalf("createCalls=%d listCalls=%d, want cached single initialization", createCalls, listCalls)
	}
}

func TestNFTablesListDistinguishesMissingFromOperationalFailure(t *testing.T) {
	t.Run("missing", func(t *testing.T) {
		f := newFake()
		f.replies["nft list table inet sentineldr"] = reply{out: []byte("Error: No such file or directory"), err: fakeExitError(1)}
		fw := NewNFTables(f.run)
		got, err := fw.List(context.Background())
		if err != nil || len(got) != 0 {
			t.Fatalf("List missing sets = %v, %v; want empty success", got, err)
		}
	})

	t.Run("operational failure", func(t *testing.T) {
		f := newFake()
		f.replies["nft list table inet sentineldr"] = reply{out: []byte("permission denied"), err: fakeExitError(2)}
		fw := NewNFTables(f.run)
		if _, err := fw.List(context.Background()); err == nil {
			t.Fatal("List suppressed an operational nftables failure")
		}
	})

	t.Run("output limit is not missing", func(t *testing.T) {
		f := newFake()
		f.replies["nft list table inet sentineldr"] = reply{out: []byte("Error: No such file or directory"), err: errCommandOutputLimit}
		fw := NewNFTables(f.run)
		if _, err := fw.List(context.Background()); !errors.Is(err, errCommandOutputLimit) {
			t.Fatalf("List error = %v, want output-limit failure", err)
		}
	})
}

func TestParseManagedNFTTable(t *testing.T) {
	state, err := parseManagedNFTTable(validManagedNFTTable("1.2.3.4, 5.6.7.8", "2001:4860:4860::8888"))
	if err != nil {
		t.Fatalf("parseManagedNFTTable: %v", err)
	}
	if len(state.ips) != 3 || state.ips[0] != "1.2.3.4" || state.ips[1] != "5.6.7.8" ||
		state.ips[2] != "2001:4860:4860::8888" || !state.dropV4 || !state.dropV6 {
		t.Fatalf("parseManagedNFTTable = %#v", state)
	}
}

func TestParseManagedNFTTableRejectsAmbiguousOwnership(t *testing.T) {
	tests := []struct {
		name string
		out  []byte
	}{
		{
			name: "wide interval element",
			out:  validManagedNFTTable("45.9.148.0/24", ""),
		},
		{
			name: "element timeout suffix",
			out:  validManagedNFTTable("45.9.148.99 timeout 5m", ""),
		},
		{
			name: "duplicate drop",
			out: managedNFTTableOutput(
				"ipv4_addr", "interval", "", "ipv6_addr", "interval", "",
				"type filter hook input priority -10; policy accept;",
				" ip saddr @blocklist4 drop\n ip saddr @blocklist4 drop\n ip6 saddr @blocklist6 drop\n",
			),
		},
		{
			name: "foreign object",
			out:  []byte("table inet sentineldr { set foreign { type ipv4_addr flags interval } }"),
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := parseManagedNFTTable(tc.out); !errors.Is(err, errNFTablesStructure) {
				t.Fatalf("parse error = %v, want incompatible-structure error", err)
			}
		})
	}
}

func TestNewSelectsBackend(t *testing.T) {
	if b, _ := New("iptables", nil); b.Name() != "iptables" {
		t.Fatal("iptables backend expected")
	}
	if b, _ := New("nftables", nil); b.Name() != "nftables" {
		t.Fatal("nftables backend expected")
	}
	if b, _ := New("", nil); b.Name() != "iptables" {
		t.Fatal("empty method should default to iptables")
	}
	if _, err := New("pf", nil); err == nil {
		t.Fatal("unknown method should error")
	}
}
