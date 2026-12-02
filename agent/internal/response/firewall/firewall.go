// Package firewall implements host-firewall blockers (iptables / nftables)
// behind a common interface. All external commands go through an injectable
// Runner so the backends are fully unit-testable without touching the kernel.
//
// Every backend confines its rules to a dedicated chain/table owned solely by
// the agent (SENTINELEDR / inet sentineldr). This guarantees we never touch a
// user's own firewall rules and that our blocks are trivially auditable and
// reversible.
package firewall

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// Runner executes an external command and returns its combined stdout+stderr.
// The default shells out via os/exec; tests inject a fake.
type Runner func(ctx context.Context, name string, args ...string) ([]byte, error)

const (
	maxCommandOutputBytes        = 1 << 20
	maxFirewallOperationDuration = 15 * time.Second
	firewallCommandWaitDelay     = time.Second
)

var (
	errCommandOutputLimit        = errors.New("firewall command output exceeded limit")
	errFirewallContextRequired   = errors.New("firewall command requires context")
	errFirewallBinaryUnavailable = errors.New("trusted firewall command unavailable")
	errIPTablesStructure         = errors.New("iptables managed chain is incompatible")
	errNFTablesStructure         = errors.New("nftables managed structure is incompatible")
)

var trustedFirewallBinaryCandidates = map[string][]string{
	"iptables":  {"/usr/sbin/iptables", "/sbin/iptables", "/usr/bin/iptables", "/bin/iptables"},
	"ip6tables": {"/usr/sbin/ip6tables", "/sbin/ip6tables", "/usr/bin/ip6tables", "/bin/ip6tables"},
	"nft":       {"/usr/sbin/nft", "/sbin/nft", "/usr/bin/nft", "/bin/nft"},
}

func defaultRunner(ctx context.Context, name string, args ...string) ([]byte, error) {
	commandCtx, cancel, err := boundedFirewallContext(ctx)
	if err != nil {
		return nil, err
	}
	defer cancel()
	path, err := resolveFirewallBinary(name)
	if err != nil {
		return nil, err
	}
	return runCommandAs(commandCtx, path, name, args...)
}

func boundedFirewallContext(ctx context.Context) (context.Context, context.CancelFunc, error) {
	if ctx == nil {
		return nil, nil, errFirewallContextRequired
	}
	bounded, cancel := context.WithTimeout(ctx, maxFirewallOperationDuration)
	return bounded, cancel, nil
}

// resolveFirewallBinary ignores PATH entirely. The agent can run with elevated
// capabilities, so inheriting a service or operator-controlled PATH must never
// decide which firewall program receives those privileges.
func resolveFirewallBinary(name string) (string, error) {
	candidates, ok := trustedFirewallBinaryCandidates[name]
	if !ok {
		return "", errFirewallBinaryUnavailable
	}
	return firstExecutable(candidates)
}

func firstExecutable(candidates []string) (string, error) {
	return firstExecutableWithValidator(candidates, validateTrustedExecutable)
}

func firstExecutableWithValidator(candidates []string, validate func(string) (string, bool)) (string, error) {
	if validate == nil {
		return "", errFirewallBinaryUnavailable
	}
	for _, candidate := range candidates {
		if !filepath.IsAbs(candidate) || filepath.Clean(candidate) != candidate {
			continue
		}
		if resolved, ok := validate(candidate); ok {
			return resolved, nil
		}
	}
	return "", errFirewallBinaryUnavailable
}

func runCommand(ctx context.Context, path string, args ...string) ([]byte, error) {
	return runCommandAs(ctx, path, path, args...)
}

func runCommandAs(ctx context.Context, path, argv0 string, args ...string) ([]byte, error) {
	if ctx == nil {
		return nil, errFirewallContextRequired
	}
	if argv0 == "" {
		return nil, errFirewallBinaryUnavailable
	}
	cmd := exec.CommandContext(ctx, path, args...)
	// iptables and ip6tables are commonly symlinks to an xtables multi-call
	// binary which selects behavior from argv[0]. Execute the frozen, validated
	// target while preserving the trusted logical command identity.
	cmd.Args[0] = argv0
	// Firewall CLIs run with the agent's elevated authority. Do not inherit
	// loader, locale, plugin, or home-directory controls from the service
	// environment, and do not expose an operator-selected working directory.
	cmd.Env = []string{
		"HOME=/",
		"LANG=C",
		"LC_ALL=C",
		"PATH=/usr/sbin:/usr/bin:/sbin:/bin",
	}
	cmd.Dir = "/"
	cmd.Stdin = bytes.NewReader(nil)
	isolateFirewallCommand(cmd)
	// Bound pipe draining even if an unexpected descendant keeps inherited
	// stdout/stderr descriptors open after cancellation.
	cmd.WaitDelay = firewallCommandWaitDelay
	var out limitedOutput
	cmd.Stdout = &out
	cmd.Stderr = &out
	err := cmd.Run()
	if out.truncated {
		return out.Bytes(), errCommandOutputLimit
	}
	return out.Bytes(), err
}

// limitedOutput retains a bounded prefix while continuing to drain the child
// process pipes. Returning len(p) prevents a noisy or compromised firewall CLI
// from blocking on a full pipe while keeping its output from exhausting agent
// memory.
type limitedOutput struct {
	buf       bytes.Buffer
	truncated bool
}

func (w *limitedOutput) Write(p []byte) (int, error) {
	original := len(p)
	remaining := maxCommandOutputBytes - w.buf.Len()
	if remaining > 0 {
		if remaining < len(p) {
			_, _ = w.buf.Write(p[:remaining])
		} else {
			_, _ = w.buf.Write(p)
		}
	}
	if original > remaining {
		w.truncated = true
	}
	return original, nil
}

func (w *limitedOutput) Bytes() []byte { return w.buf.Bytes() }
func (w *limitedOutput) Len() int      { return w.buf.Len() }

type exitCoder interface {
	ExitCode() int
}

func isExitCode(err error, code int) bool {
	var e exitCoder
	return errors.As(err, &e) && e.ExitCode() == code
}

// Names owned exclusively by the agent.
const (
	chainName = "SENTINELEDR"
	tableName = "sentineldr"
	setV4     = "blocklist4"
	setV6     = "blocklist6"
)

// New returns the Blocker matching method ("iptables" or "nftables"). An empty
// method defaults to iptables. run may be nil to use the real command runner.
func New(method string, run Runner) (Backend, error) {
	switch method {
	case "", "iptables":
		return NewIPTables(run), nil
	case "nftables":
		return NewNFTables(run), nil
	default:
		return nil, fmt.Errorf("unknown block method %q", method)
	}
}

// Backend is the firewall abstraction the response manager drives. IPs passed
// in are already validated (non-nil net.IP).
type Backend interface {
	Name() string
	Block(ctx context.Context, ip net.IP) error
	Unblock(ctx context.Context, ip net.IP) error
	List(ctx context.Context) ([]string, error)
}

// isExists reports whether command output indicates the object already existed
// (iptables/nft are not idempotent and error on re-create).
func isExists(out []byte) bool {
	s := strings.ToLower(string(out))
	return strings.Contains(s, "already exists") || strings.Contains(s, "file exists")
}

func isBenignExists(out []byte, err error) bool {
	return !errors.Is(err, errCommandOutputLimit) && isExists(out)
}

func isBenignMissing(out []byte, err error) bool {
	return err != nil && !errors.Is(err, errCommandOutputLimit) &&
		strings.Contains(strings.ToLower(string(out)), "no such")
}

// ---------------------------------------------------------------------------
// iptables / ip6tables backend
// ---------------------------------------------------------------------------

// IPTables blocks IPv4 via iptables and IPv6 via ip6tables, keeping all DROP
// rules in a dedicated SENTINELEDR chain hooked into INPUT.
type IPTables struct {
	run       Runner
	v4        string
	v6        string
	ensureMu  sync.Mutex
	validated map[string]bool
}

// NewIPTables builds an iptables backend. run may be nil for the real runner.
func NewIPTables(run Runner) *IPTables {
	if run == nil {
		run = defaultRunner
	}
	return &IPTables{
		run:       run,
		v4:        "iptables",
		v6:        "ip6tables",
		validated: make(map[string]bool, 2),
	}
}

func (t *IPTables) Name() string { return "iptables" }

func (t *IPTables) bin(ip net.IP) string {
	if ip.To4() != nil {
		return t.v4
	}
	return t.v6
}

// ipt runs iptables/ip6tables with a leading "-w" so the CLI waits for the
// xtables lock instead of failing fast when another process is holding it. The
// response manager deliberately releases its own mutex before shelling out (so a
// slow block of one IP does not stall a block of another), which means two of our
// own Block/Unblock calls — plus any sibling fail2ban / docker / panel firewall
// activity — can run concurrently and would otherwise collide on the kernel-wide
// lock ("Another app is currently holding the xtables lock"), causing a block to
// error out and the malicious IP to be silently left un-dropped.
//
// Bare "-w" (no seconds argument) is used for portability: the numeric "-w N"
// form is rejected by the iptables 1.4.x that ships on CentOS 7 (a supported
// BaoTa platform), whereas bare "-w" is honored by every iptables >= 1.4.20. The
// wait is ultimately bounded by the command's context.
func (t *IPTables) ipt(ctx context.Context, bin string, args ...string) ([]byte, error) {
	return t.run(ctx, bin, append([]string{"-w"}, args...)...)
}

// ensure makes the dedicated chain exist and be referenced from INPUT. It is
// idempotent and safe to call before every block.
func (t *IPTables) ensure(ctx context.Context, bin string) error {
	t.ensureMu.Lock()
	defer t.ensureMu.Unlock()
	if out, err := t.ipt(ctx, bin, "-N", chainName); err != nil && !isBenignExists(out, err) {
		return fmt.Errorf("%s -N %s: %w: %s", bin, chainName, err, bytes.TrimSpace(out))
	}
	// Validate before attaching the chain to INPUT. Hooking an incompatible
	// pre-existing chain first could briefly activate an attacker-controlled
	// ACCEPT/RETURN rule even though validation subsequently fails.
	if _, err := t.validateManagedChainOnceLocked(ctx, bin, false); err != nil {
		return err
	}
	// Hook INPUT -> our chain only if not already present (-C returns non-zero
	// when the rule is absent).
	if out, err := t.ipt(ctx, bin, "-C", "INPUT", "-j", chainName); err != nil {
		if !isExitCode(err, 1) {
			return fmt.Errorf("%s check INPUT hook: %w: %s", bin, err, bytes.TrimSpace(out))
		}
		if out, err := t.ipt(ctx, bin, "-I", "INPUT", "1", "-j", chainName); err != nil {
			return fmt.Errorf("%s hook INPUT: %w: %s", bin, err, bytes.TrimSpace(out))
		}
	}
	return nil
}

// validateManagedChainOnce rejects a pre-existing same-name chain containing
// anything other than the exact host DROP rules this backend creates. A
// successful result is cached per address family: repeatedly listing a large
// chain before every block would be quadratic and can exceed the command-output
// budget. Root can always rewrite firewall state after validation, so polling
// for out-of-band root mutations does not establish a stronger trust boundary.
func (t *IPTables) validateManagedChainOnceLocked(ctx context.Context, bin string, allowMissing bool) (bool, error) {
	if t.validated == nil {
		t.validated = make(map[string]bool, 2)
	}
	if t.validated[bin] {
		return true, nil
	}
	out, err := t.ipt(ctx, bin, "-S", chainName)
	if err != nil {
		if allowMissing && isExitCode(err, 1) {
			return false, nil
		}
		return false, fmt.Errorf("%s validate block chain: %w: %s", bin, err, bytes.TrimSpace(out))
	}
	if _, err := parseManagedIPTablesChain(out, bin == t.v4); err != nil {
		return false, err
	}
	t.validated[bin] = true
	return true, nil
}

func (t *IPTables) validateExistingManagedChain(ctx context.Context, bin string) (bool, error) {
	t.ensureMu.Lock()
	defer t.ensureMu.Unlock()
	return t.validateManagedChainOnceLocked(ctx, bin, true)
}

// Block adds a DROP rule for ip (idempotent).
func (t *IPTables) Block(ctx context.Context, ip net.IP) error {
	ctx, cancel, err := boundedFirewallContext(ctx)
	if err != nil {
		return err
	}
	defer cancel()
	bin := t.bin(ip)
	if err := t.ensure(ctx, bin); err != nil {
		return err
	}
	out, err := t.ipt(ctx, bin, "-C", chainName, "-s", ip.String(), "-j", "DROP")
	if err == nil {
		return nil // already blocked
	}
	if !isExitCode(err, 1) {
		return fmt.Errorf("%s check block %s: %w: %s", bin, ip, err, bytes.TrimSpace(out))
	}
	if out, err := t.ipt(ctx, bin, "-A", chainName, "-s", ip.String(), "-j", "DROP"); err != nil {
		return fmt.Errorf("%s block %s: %w: %s", bin, ip, err, bytes.TrimSpace(out))
	}
	return nil
}

// Unblock removes the DROP rule for ip. A missing rule is not an error.
func (t *IPTables) Unblock(ctx context.Context, ip net.IP) error {
	ctx, cancel, err := boundedFirewallContext(ctx)
	if err != nil {
		return err
	}
	defer cancel()
	bin := t.bin(ip)
	exists, err := t.validateExistingManagedChain(ctx, bin)
	if err != nil {
		return err
	}
	if !exists {
		return nil
	}
	out, err := t.ipt(ctx, bin, "-C", chainName, "-s", ip.String(), "-j", "DROP")
	if err != nil {
		if isExitCode(err, 1) {
			return nil // not present
		}
		return fmt.Errorf("%s check unblock %s: %w: %s", bin, ip, err, bytes.TrimSpace(out))
	}
	if out, err := t.ipt(ctx, bin, "-D", chainName, "-s", ip.String(), "-j", "DROP"); err != nil {
		return fmt.Errorf("%s unblock %s: %w: %s", bin, ip, err, bytes.TrimSpace(out))
	}
	return nil
}

// List returns the currently blocked IPs across both families.
func (t *IPTables) List(ctx context.Context) ([]string, error) {
	ctx, cancel, err := boundedFirewallContext(ctx)
	if err != nil {
		return nil, err
	}
	defer cancel()
	var ips []string
	for _, bin := range []string{t.v4, t.v6} {
		out, err := t.ipt(ctx, bin, "-S", chainName)
		if err != nil {
			if isExitCode(err, 1) {
				continue // chain may not exist yet on this family
			}
			return nil, fmt.Errorf("%s list block chain: %w: %s", bin, err, bytes.TrimSpace(out))
		}
		parsed, err := parseManagedIPTablesChain(out, bin == t.v4)
		if err != nil {
			return nil, err
		}
		ips = append(ips, parsed...)
	}
	return ips, nil
}

// parseManagedIPTablesChain accepts only the exact declarations and host DROP
// rules emitted by this backend. Any other rule can shadow later drops or means
// another owner already controls the supposedly dedicated chain.
func parseManagedIPTablesChain(out []byte, wantV4 bool) ([]string, error) {
	var ips []string
	declaration := false
	sc := bufio.NewScanner(bytes.NewReader(out))
	sc.Buffer(make([]byte, 4096), maxCommandOutputBytes)
	for sc.Scan() {
		fields := strings.Fields(sc.Text())
		if len(fields) == 2 && fields[0] == "-N" && fields[1] == chainName && !declaration {
			declaration = true
			continue
		}
		if len(fields) != 6 || fields[0] != "-A" || fields[1] != chainName ||
			fields[2] != "-s" || fields[4] != "-j" || fields[5] != "DROP" {
			return nil, errIPTablesStructure
		}
		ip, ok := parseHostSource(fields[3], wantV4)
		if !ok {
			return nil, errIPTablesStructure
		}
		ips = append(ips, ip)
	}
	if sc.Err() != nil || !declaration {
		return nil, errIPTablesStructure
	}
	return ips, nil
}

func parseHostSource(source string, wantV4 bool) (string, bool) {
	ip := net.ParseIP(source)
	if ip == nil {
		parsed, network, err := net.ParseCIDR(source)
		if err != nil {
			return "", false
		}
		ones, bits := network.Mask.Size()
		if ones != bits || !network.IP.Equal(parsed) {
			return "", false
		}
		ip = parsed
	}
	if (ip.To4() != nil) != wantV4 {
		return "", false
	}
	return ip.String(), true
}

// ---------------------------------------------------------------------------
// nftables backend
// ---------------------------------------------------------------------------

// NFTables blocks addresses by adding them to named sets consulted by a single
// drop rule in a dedicated inet table. Sets make membership tests and auditing
// O(1) and keep the ruleset compact under thousands of blocked IPs.
type NFTables struct {
	run       Runner
	ensureMu  sync.Mutex
	validated bool
}

// NewNFTables builds an nftables backend. run may be nil for the real runner.
func NewNFTables(run Runner) *NFTables {
	if run == nil {
		run = defaultRunner
	}
	return &NFTables{run: run}
}

func (t *NFTables) Name() string { return "nftables" }

func (t *NFTables) set(ip net.IP) string {
	if ip.To4() != nil {
		return setV4
	}
	return setV6
}

// ensure creates a new managed table or validates an existing one before any
// mutation. Initialization is serialized so concurrent first blocks cannot
// append duplicate rules after observing the same incomplete chain.
func (t *NFTables) ensure(ctx context.Context) error {
	t.ensureMu.Lock()
	defer t.ensureMu.Unlock()
	if t.validated {
		return nil
	}
	out, err := t.run(ctx, "nft", "add", "table", "inet", tableName)
	created := err == nil
	if err != nil && !isBenignExists(out, err) {
		return fmt.Errorf("nft add managed table: %w: %s", err, bytes.TrimSpace(out))
	}
	if created {
		steps := [][]string{
			{"add", "set", "inet", tableName, setV4, "{", "type", "ipv4_addr", ";", "flags", "interval", ";", "}"},
			{"add", "set", "inet", tableName, setV6, "{", "type", "ipv6_addr", ";", "flags", "interval", ";", "}"},
			{"add", "chain", "inet", tableName, "input", "{", "type", "filter", "hook", "input", "priority", "-10", ";", "policy", "accept", ";", "}"},
		}
		for _, s := range steps {
			if out, err := t.run(ctx, "nft", s...); err != nil {
				return fmt.Errorf("nft %s: %w: %s", strings.Join(s, " "), err, bytes.TrimSpace(out))
			}
		}
	}
	state, exists, err := t.readManagedTableLocked(ctx)
	if err != nil {
		return err
	}
	if !exists {
		return errNFTablesStructure
	}
	if !state.dropV4 {
		if o, err := t.run(ctx, "nft", "add", "rule", "inet", tableName, "input", "ip", "saddr", "@"+setV4, "drop"); err != nil {
			return fmt.Errorf("nft add v4 rule: %w: %s", err, bytes.TrimSpace(o))
		}
	}
	if !state.dropV6 {
		if o, err := t.run(ctx, "nft", "add", "rule", "inet", tableName, "input", "ip6", "saddr", "@"+setV6, "drop"); err != nil {
			return fmt.Errorf("nft add v6 rule: %w: %s", err, bytes.TrimSpace(o))
		}
	}
	t.validated = true
	return nil
}

type managedNFTState struct {
	ips            []string
	dropV4, dropV6 bool
}

func (t *NFTables) readManagedTableLocked(ctx context.Context) (managedNFTState, bool, error) {
	out, err := t.run(ctx, "nft", "list", "table", "inet", tableName)
	if err != nil {
		if isBenignMissing(out, err) {
			return managedNFTState{}, false, nil
		}
		return managedNFTState{}, false, fmt.Errorf("nft list managed table: %w: %s", err, bytes.TrimSpace(out))
	}
	state, err := parseManagedNFTTable(out)
	return state, true, err
}

func (t *NFTables) validateExisting(ctx context.Context) (bool, error) {
	t.ensureMu.Lock()
	defer t.ensureMu.Unlock()
	if t.validated {
		return true, nil
	}
	state, exists, err := t.readManagedTableLocked(ctx)
	if err != nil || !exists {
		return exists, err
	}
	if !state.dropV4 || !state.dropV6 {
		return false, errNFTablesStructure
	}
	t.validated = true
	return true, nil
}

func nftTokens(out []byte) []string {
	s := strings.NewReplacer("{", " { ", "}", " } ", ";", " ", ",", " ").Replace(string(out))
	return strings.Fields(s)
}

func consumeNFTTokens(tokens []string, index *int, want ...string) bool {
	if *index < 0 || len(tokens)-*index < len(want) {
		return false
	}
	for i := range want {
		if tokens[*index+i] != want[i] {
			return false
		}
	}
	*index += len(want)
	return true
}

const maxManagedNFTElements = 65_536

func parseManagedNFTTable(out []byte) (managedNFTState, error) {
	tokens := nftTokens(out)
	index := 0
	if !consumeNFTTokens(tokens, &index, "table", "inet", tableName, "{") {
		return managedNFTState{}, errNFTablesStructure
	}
	var state managedNFTState
	seenV4, seenV6, seenChain := false, false, false
	for index < len(tokens) && tokens[index] != "}" {
		if tokens[index] == "set" && index+1 < len(tokens) {
			switch tokens[index+1] {
			case setV4:
				if seenV4 || !parseManagedNFTSetTokens(tokens, &index, setV4, "ipv4_addr", true, &state.ips) {
					return managedNFTState{}, errNFTablesStructure
				}
				seenV4 = true
			case setV6:
				if seenV6 || !parseManagedNFTSetTokens(tokens, &index, setV6, "ipv6_addr", false, &state.ips) {
					return managedNFTState{}, errNFTablesStructure
				}
				seenV6 = true
			default:
				return managedNFTState{}, errNFTablesStructure
			}
			continue
		}
		if tokens[index] == "chain" {
			if seenChain || !parseManagedNFTChainTokens(tokens, &index, &state) {
				return managedNFTState{}, errNFTablesStructure
			}
			seenChain = true
			continue
		}
		return managedNFTState{}, errNFTablesStructure
	}
	if !consumeNFTTokens(tokens, &index, "}") || index != len(tokens) || !seenV4 || !seenV6 || !seenChain {
		return managedNFTState{}, errNFTablesStructure
	}
	return state, nil
}

func parseManagedNFTSetTokens(tokens []string, index *int, name, typ string, wantV4 bool, ips *[]string) bool {
	if !consumeNFTTokens(tokens, index, "set", name, "{", "type", typ, "flags", "interval") {
		return false
	}
	if *index < len(tokens) && tokens[*index] == "elements" {
		if !consumeNFTTokens(tokens, index, "elements", "=", "{") {
			return false
		}
		for *index < len(tokens) && tokens[*index] != "}" {
			if len(*ips) >= maxManagedNFTElements {
				return false
			}
			ip := net.ParseIP(tokens[*index])
			if ip == nil || (ip.To4() != nil) != wantV4 {
				return false
			}
			*ips = append(*ips, ip.String())
			*index++
		}
		if !consumeNFTTokens(tokens, index, "}") {
			return false
		}
	}
	return consumeNFTTokens(tokens, index, "}")
}

func parseManagedNFTChainTokens(tokens []string, index *int, state *managedNFTState) bool {
	if !consumeNFTTokens(tokens, index, "chain", "input", "{", "type", "filter", "hook", "input", "priority", "-10", "policy", "accept") {
		return false
	}
	for *index < len(tokens) && tokens[*index] != "}" {
		switch {
		case consumeNFTTokens(tokens, index, "ip", "saddr", "@"+setV4, "drop"):
			if state.dropV4 {
				return false
			}
			state.dropV4 = true
		case consumeNFTTokens(tokens, index, "ip6", "saddr", "@"+setV6, "drop"):
			if state.dropV6 {
				return false
			}
			state.dropV6 = true
		default:
			return false
		}
	}
	return consumeNFTTokens(tokens, index, "}")
}

// Block adds ip to the appropriate set. Idempotent: contrary to a common
// assumption, nft does NOT silently ignore duplicates — `add element` on an
// interval set that already contains the address exits non-zero with
// "Error: Could not process rule: File exists". We treat that benign outcome as
// success via isExists, mirroring how ensure() and Unblock() handle the
// analogous "already exists" / "No such file" errors. Without this guard a
// second block of an already-blocked IP (the common case: a repeat offender the
// TTL has not yet swept, or a re-fired finding) surfaces as a spurious
// block-failure audit event.
func (t *NFTables) Block(ctx context.Context, ip net.IP) error {
	ctx, cancel, err := boundedFirewallContext(ctx)
	if err != nil {
		return err
	}
	defer cancel()
	if err := t.ensure(ctx); err != nil {
		return err
	}
	set := t.set(ip)
	if out, err := t.run(ctx, "nft", "add", "element", "inet", tableName, set, "{", ip.String(), "}"); err != nil && !isBenignExists(out, err) {
		return fmt.Errorf("nft block %s: %w: %s", ip, err, bytes.TrimSpace(out))
	}
	return nil
}

// Unblock removes ip from its set. A missing element is not treated as fatal.
func (t *NFTables) Unblock(ctx context.Context, ip net.IP) error {
	ctx, cancel, err := boundedFirewallContext(ctx)
	if err != nil {
		return err
	}
	defer cancel()
	exists, err := t.validateExisting(ctx)
	if err != nil {
		return err
	}
	if !exists {
		return nil
	}
	set := t.set(ip)
	if out, err := t.run(ctx, "nft", "delete", "element", "inet", tableName, set, "{", ip.String(), "}"); err != nil {
		if errors.Is(err, errCommandOutputLimit) || !strings.Contains(strings.ToLower(string(out)), "no such") {
			return fmt.Errorf("nft unblock %s: %w: %s", ip, err, bytes.TrimSpace(out))
		}
	}
	return nil
}

// List returns blocked IPs from both sets.
func (t *NFTables) List(ctx context.Context) ([]string, error) {
	ctx, cancel, err := boundedFirewallContext(ctx)
	if err != nil {
		return nil, err
	}
	defer cancel()
	t.ensureMu.Lock()
	defer t.ensureMu.Unlock()
	state, exists, err := t.readManagedTableLocked(ctx)
	if err != nil || !exists {
		return nil, err
	}
	if !state.dropV4 || !state.dropV6 {
		return nil, errNFTablesStructure
	}
	t.validated = true
	return state.ips, nil
}
