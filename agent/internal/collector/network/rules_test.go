package network

import "testing"

// ruleHasID reports whether dets contains a Detection with the given id.
func ruleHasID(dets []Detection, id string) bool {
	for _, d := range dets {
		if d.ID == id {
			return true
		}
	}
	return false
}

// ruleFind returns the Detection with the given id and whether it was found.
func ruleFind(dets []Detection, id string) (Detection, bool) {
	for _, d := range dets {
		if d.ID == id {
			return d, true
		}
	}
	return Detection{}, false
}

func TestClassifyC2Port(t *testing.T) {
	// Outbound established TCP to a known C2 port fires c2_port.
	conn := ConnInfo{
		Proto: "tcp", LocalPort: 44001, RemoteIP: "185.220.101.5",
		RemotePort: 4444, State: StateEstablished, Comm: "unknownd",
	}
	dets := classify(conn, map[int]bool{})
	d, ok := ruleFind(dets, "c2_port")
	if !ok {
		t.Fatalf("expected c2_port to fire, got %+v", dets)
	}
	if d.AttackType != "c2" || d.Weight != 88 {
		t.Errorf("c2_port fields = %q/%d, want c2/88", d.AttackType, d.Weight)
	}
	if d.Evidence != "outbound connection to known C2 port" {
		t.Errorf("c2_port evidence = %q", d.Evidence)
	}
}

func TestClassifyC2PortInboundToListenerDoesNotFire(t *testing.T) {
	// Same remote port, but our local port IS a known listener: this is an
	// inbound connection to a legitimate local service, not an outbound beacon.
	conn := ConnInfo{
		Proto: "tcp", LocalPort: 4444, RemoteIP: "185.220.101.5",
		RemotePort: 4444, State: StateEstablished,
	}
	dets := classify(conn, map[int]bool{4444: true})
	if ruleHasID(dets, "c2_port") {
		t.Errorf("c2_port must not fire for an inbound connection to a listener: %+v", dets)
	}
}

func TestClassifyC2PortSynSentFires(t *testing.T) {
	conn := ConnInfo{
		Proto: "tcp6", LocalPort: 51000, RemoteIP: "2001:db8::1",
		RemotePort: 31337, State: StateSynSent,
	}
	if !ruleHasID(classify(conn, map[int]bool{}), "c2_port") {
		t.Error("c2_port should fire for a SYN_SENT outbound to a C2 port")
	}
}

func TestClassifyMinerPool(t *testing.T) {
	conn := ConnInfo{
		Proto: "tcp", LocalPort: 44100, RemoteIP: "51.68.1.2",
		RemotePort: 3333, State: StateEstablished,
	}
	dets := classify(conn, map[int]bool{})
	d, ok := ruleFind(dets, "miner_pool")
	if !ok {
		t.Fatalf("expected miner_pool to fire, got %+v", dets)
	}
	if d.AttackType != "cryptominer" || d.Weight != 90 {
		t.Errorf("miner_pool fields = %q/%d, want cryptominer/90", d.AttackType, d.Weight)
	}
}

func TestClassifyReverseShellConn(t *testing.T) {
	// bash holding an established outbound socket to a routable remote fires.
	conn := ConnInfo{
		Proto: "tcp", LocalPort: 44200, RemoteIP: "185.220.101.5",
		RemotePort: 8080, State: StateEstablished, Comm: "bash",
	}
	dets := classify(conn, map[int]bool{})
	d, ok := ruleFind(dets, "reverse_shell_conn")
	if !ok {
		t.Fatalf("expected reverse_shell_conn to fire, got %+v", dets)
	}
	if d.AttackType != "reverse_shell" || d.Weight != 85 {
		t.Errorf("reverse_shell_conn fields = %q/%d, want reverse_shell/85", d.AttackType, d.Weight)
	}
	if d.Evidence != "shell/interpreter has an established outbound socket" {
		t.Errorf("reverse_shell_conn evidence = %q", d.Evidence)
	}
}

func TestClassifyReverseShellConnLoopbackDoesNotFire(t *testing.T) {
	// A shell talking to loopback is not a cross-host reverse shell.
	conn := ConnInfo{
		Proto: "tcp", LocalPort: 44201, RemoteIP: "127.0.0.1",
		RemotePort: 8080, State: StateEstablished, Comm: "bash",
	}
	if ruleHasID(classify(conn, map[int]bool{}), "reverse_shell_conn") {
		t.Error("reverse_shell_conn must not fire for a loopback remote")
	}
}

func TestClassifyReverseShellConnInterpreterGate(t *testing.T) {
	// A bare shell / nc-family tool holding an established outbound socket to a
	// routable remote fires reverse_shell_conn on ANY remote port — no legitimate
	// daemon is named sh/bash/nc/socat and holds an outbound socket.
	for _, tc := range []struct {
		comm string
		ip   string
		port int
	}{
		{"bash", "45.9.148.99", 443},
		{"socat", "45.9.148.99", 8080},
		{"nc", "10.0.0.9", 22},
	} {
		conn := ConnInfo{
			Proto: "tcp", LocalPort: 44210, RemoteIP: tc.ip,
			RemotePort: tc.port, State: StateEstablished, Comm: tc.comm,
		}
		if !ruleHasID(classify(conn, map[int]bool{}), "reverse_shell_conn") {
			t.Errorf("reverse_shell_conn should fire for shell tool %s -> %s:%d", tc.comm, tc.ip, tc.port)
		}
	}

	// An interpreter reaching a classic C2 port IS a reverse shell (mirrors the
	// backdoor_listener interpreter-on-C2-port gate in rule 5).
	for _, tc := range []struct {
		comm string
		port int
	}{
		{"python3", 4444},
		{"php", 1337},
		{"ruby", 31337},
		{"perl", 6667},
	} {
		conn := ConnInfo{
			Proto: "tcp", LocalPort: 44211, RemoteIP: "45.9.148.99",
			RemotePort: tc.port, State: StateEstablished, Comm: tc.comm,
		}
		if !ruleHasID(classify(conn, map[int]bool{}), "reverse_shell_conn") {
			t.Errorf("reverse_shell_conn should fire for interpreter %s on C2 port %d", tc.comm, tc.port)
		}
	}

	// The FP fix: an interpreter making a ROUTINE outbound call to a normal service
	// port — a python cron to an HTTPS API / certbot, a Laravel/php queue worker to a
	// managed MySQL, a Ruby sidekiq to Redis, a perl mailer to SMTP, psycopg to
	// Postgres — must NOT fire reverse_shell_conn, even though the remote is routable
	// (including RFC1918). This is the FP flood the ungated union produced before.
	for _, tc := range []struct {
		comm string
		ip   string
		port int
	}{
		{"python3", "45.9.148.99", 443}, // HTTPS API / certbot
		{"php", "10.0.0.20", 3306},      // Laravel queue -> MySQL (RFC1918)
		{"ruby", "192.168.1.10", 6379},  // sidekiq -> Redis (RFC1918)
		{"perl", "45.9.148.99", 25},     // mailer -> SMTP
		{"python", "172.16.5.4", 5432},  // psycopg -> Postgres (RFC1918)
	} {
		conn := ConnInfo{
			Proto: "tcp", LocalPort: 44212, RemoteIP: tc.ip,
			RemotePort: tc.port, State: StateEstablished, Comm: tc.comm,
		}
		if ruleHasID(classify(conn, map[int]bool{}), "reverse_shell_conn") {
			t.Errorf("reverse_shell_conn must NOT fire for interpreter %s -> %s:%d (routine outbound)", tc.comm, tc.ip, tc.port)
		}
	}
}

func TestClassifyWebserverOutbound(t *testing.T) {
	// php-fpm reaching out to an unusual port suggests SSRF/RCE egress.
	conn := ConnInfo{
		Proto: "tcp", LocalPort: 44300, RemoteIP: "203.0.113.9",
		RemotePort: 4444, State: StateEstablished, Comm: "php-fpm",
	}
	dets := classify(conn, map[int]bool{})
	d, ok := ruleFind(dets, "webserver_outbound")
	if !ok {
		t.Fatalf("expected webserver_outbound to fire, got %+v", dets)
	}
	if d.AttackType != "web_rce" || d.Weight != 80 {
		t.Errorf("webserver_outbound fields = %q/%d, want web_rce/80", d.AttackType, d.Weight)
	}
}

func TestClassifyWebserverOutboundCommonEgressDoesNotFire(t *testing.T) {
	// The same web server on 443 is normal egress and must not fire.
	conn := ConnInfo{
		Proto: "tcp", LocalPort: 44301, RemoteIP: "203.0.113.9",
		RemotePort: 443, State: StateEstablished, Comm: "php-fpm",
	}
	if ruleHasID(classify(conn, map[int]bool{}), "webserver_outbound") {
		t.Error("webserver_outbound must not fire on a common egress port (443)")
	}
}

func TestClassifyBackdoorListener(t *testing.T) {
	// nc in LISTEN is a classic bind backdoor.
	conn := ConnInfo{
		Proto: "tcp", LocalIP: "0.0.0.0", LocalPort: 1337,
		RemoteIP: "0.0.0.0", RemotePort: 0, State: StateListen, Comm: "nc",
	}
	dets := classify(conn, map[int]bool{1337: true})
	d, ok := ruleFind(dets, "backdoor_listener")
	if !ok {
		t.Fatalf("expected backdoor_listener to fire, got %+v", dets)
	}
	if d.AttackType != "backdoor" || d.Weight != 78 {
		t.Errorf("backdoor_listener fields = %q/%d, want backdoor/78", d.AttackType, d.Weight)
	}
	if d.Evidence != "shell-like process owns a listening socket" {
		t.Errorf("backdoor_listener evidence = %q", d.Evidence)
	}
}

func TestClassifyBackdoorListenerNginxDoesNotFire(t *testing.T) {
	// A normal web server listening is not a backdoor.
	conn := ConnInfo{
		Proto: "tcp", LocalIP: "0.0.0.0", LocalPort: 80,
		RemoteIP: "0.0.0.0", RemotePort: 0, State: StateListen, Comm: "nginx",
	}
	if ruleHasID(classify(conn, map[int]bool{80: true}), "backdoor_listener") {
		t.Error("backdoor_listener must not fire for a normal nginx listener")
	}
}

func TestClassifyBenignConnection(t *testing.T) {
	// postgres holding an established outbound socket to 5432 is benign.
	conn := ConnInfo{
		Proto: "tcp", LocalPort: 44400, RemoteIP: "10.0.0.20",
		RemotePort: 5432, State: StateEstablished, Comm: "postgres",
	}
	if dets := classify(conn, map[int]bool{}); dets != nil {
		t.Errorf("expected no detections for a benign connection, got %+v", dets)
	}
}

func TestRuleRoutableRemote(t *testing.T) {
	for _, ip := range []string{"", "0.0.0.0", "::", "127.0.0.1", "::1"} {
		if ruleRoutableRemote(ip) {
			t.Errorf("ruleRoutableRemote(%q) = true, want false", ip)
		}
	}
	for _, ip := range []string{"185.220.101.5", "10.0.0.9", "2001:db8::1"} {
		if !ruleRoutableRemote(ip) {
			t.Errorf("ruleRoutableRemote(%q) = false, want true", ip)
		}
	}
}

func TestClassifyC2PortLoopbackDoesNotFire(t *testing.T) {
	// A local client (e.g. the BaoTa panel/supervisorctl) holding an ESTABLISHED
	// outbound socket to supervisord's inet_http_server at 127.0.0.1:9001 must not
	// fire c2_port: 9001 is in ruleC2Ports but a loopback remote is a local IPC
	// endpoint, never a beacon. Mirrors the reverse_shell_conn loopback gate.
	conn := ConnInfo{
		Proto: "tcp", LocalPort: 51234, RemoteIP: "127.0.0.1",
		RemotePort: 9001, State: StateEstablished, Comm: "python3",
	}
	if ruleHasID(classify(conn, map[int]bool{9001: true}), "c2_port") {
		t.Error("c2_port must not fire for a loopback remote (supervisord 127.0.0.1:9001)")
	}
}

func TestClassifyC2PortLoopbackRangeDoesNotFire(t *testing.T) {
	// The whole 127.0.0.0/8 loopback range (not just 127.0.0.1) carries no remote
	// meaning: an outbound to 127.0.0.53 on a C2 port must not fire.
	conn := ConnInfo{
		Proto: "tcp", LocalPort: 51235, RemoteIP: "127.0.0.53",
		RemotePort: 6667, State: StateEstablished,
	}
	if ruleHasID(classify(conn, map[int]bool{}), "c2_port") {
		t.Error("c2_port must not fire for a 127.0.0.0/8 loopback-range remote")
	}
}

func TestClassifyMinerPoolLoopbackDoesNotFire(t *testing.T) {
	// miner_pool carries the same routable-remote gate as c2_port for symmetry: an
	// outbound to a miner port on loopback must not fire.
	conn := ConnInfo{
		Proto: "tcp", LocalPort: 51236, RemoteIP: "127.0.0.1",
		RemotePort: 3333, State: StateEstablished,
	}
	if ruleHasID(classify(conn, map[int]bool{}), "miner_pool") {
		t.Error("miner_pool must not fire for a loopback remote")
	}
}

func TestClassifyReverseShellConnLoopbackRangeDoesNotFire(t *testing.T) {
	// A php/python worker doing a TCP DNS fallback to systemd-resolved's stub at
	// 127.0.0.53:53 holds a brief ESTABLISHED loopback socket; it must not be
	// mistaken for a cross-host reverse shell. Only 127.0.0.1 was excluded before.
	conn := ConnInfo{
		Proto: "tcp", LocalPort: 51237, RemoteIP: "127.0.0.53",
		RemotePort: 53, State: StateEstablished, Comm: "python3",
	}
	if ruleHasID(classify(conn, map[int]bool{}), "reverse_shell_conn") {
		t.Error("reverse_shell_conn must not fire for a 127.0.0.53 loopback-range remote")
	}
}

func TestClassifyWebserverOutboundLoopbackRangeDoesNotFire(t *testing.T) {
	// nginx reverse-proxying to a same-host upstream on a secondary loopback alias
	// (127.0.0.2) is a normal tuning trick, not SSRF/RCE egress.
	conn := ConnInfo{
		Proto: "tcp", LocalPort: 51238, RemoteIP: "127.0.0.2",
		RemotePort: 8080, State: StateEstablished, Comm: "nginx",
	}
	if ruleHasID(classify(conn, map[int]bool{}), "webserver_outbound") {
		t.Error("webserver_outbound must not fire for a 127.0.0.2 loopback-range upstream")
	}
}

func TestRuleRoutableRemoteLoopbackRangeAndLinkLocal(t *testing.T) {
	// The widened classification must exclude the full loopback range, the
	// unspecified addresses, and link-local unicast — while KEEPING private
	// RFC1918 space routable so LAN-internal C2 is still caught.
	notRoutable := []string{
		"", "0.0.0.0", "::", "127.0.0.1", "127.0.0.2", "127.0.0.53",
		"::1", "169.254.169.254", "fe80::1", "notanip",
	}
	for _, ip := range notRoutable {
		if ruleRoutableRemote(ip) {
			t.Errorf("ruleRoutableRemote(%q) = true, want false", ip)
		}
	}
	routable := []string{
		"185.220.101.5", "45.9.148.99", "2001:db8::1",
		"10.0.0.9", "192.168.1.10", "172.16.5.4", // RFC1918 stays routable
	}
	for _, ip := range routable {
		if !ruleRoutableRemote(ip) {
			t.Errorf("ruleRoutableRemote(%q) = false, want true", ip)
		}
	}
}

func TestIsRealRemoteDelegatesToRoutable(t *testing.T) {
	// The entity ("ip") layer must agree with the rule catalog by construction:
	// isRealRemote delegates to ruleRoutableRemote, so the widened loopback-range
	// exclusion applies to correlation tokens too.
	for _, ip := range []string{"127.0.0.1", "127.0.0.53", "169.254.1.1", "0.0.0.0", ""} {
		if isRealRemote(ip) {
			t.Errorf("isRealRemote(%q) = true, want false", ip)
		}
	}
	for _, ip := range []string{"185.220.101.5", "10.0.0.9"} {
		if !isRealRemote(ip) {
			t.Errorf("isRealRemote(%q) = false, want true", ip)
		}
	}
}

func TestRuleExposedListener(t *testing.T) {
	// A loopback bind is not remotely reachable; every other bind (including the
	// all-interfaces wildcard) is exposed. Empty/unparseable fails open.
	for _, ip := range []string{"127.0.0.1", "127.0.0.53", "::1"} {
		if ruleExposedListener(ip) {
			t.Errorf("ruleExposedListener(%q) = true, want false", ip)
		}
	}
	for _, ip := range []string{"0.0.0.0", "::", "45.9.148.99", "10.0.0.5", ""} {
		if !ruleExposedListener(ip) {
			t.Errorf("ruleExposedListener(%q) = false, want true", ip)
		}
	}
}

func TestRuleCommPartitionsDisjoint(t *testing.T) {
	// The shell-tool and interpreter comm partitions must stay disjoint. A comm in
	// both would be treated as an unconditional shell tool in BOTH reverse_shell_conn
	// (rule 3) and backdoor_listener (rule 5), silently defeating the interpreter
	// context gate that spares app servers and routine outbound calls.
	for c := range ruleShellToolComms {
		if ruleInterpreterComms[c] {
			t.Errorf("comm %q is in both ruleShellToolComms and ruleInterpreterComms", c)
		}
	}
}

func TestClassifyBackdoorListenerInterpreterAppServerDoesNotFire(t *testing.T) {
	// A normal interpreter app server in LISTEN on an ordinary port (Flask/Django
	// `python3 … runserver`, `php -S 0.0.0.0:8000`) must NOT fire backdoor_listener.
	for _, tc := range []struct {
		comm string
		port int
	}{
		{"python3", 8000},
		{"php", 8080},
		{"ruby", 3000},
		{"python", 5000},
	} {
		conn := ConnInfo{
			Proto: "tcp", LocalIP: "0.0.0.0", LocalPort: tc.port,
			RemoteIP: "0.0.0.0", RemotePort: 0, State: StateListen, Comm: tc.comm,
		}
		if ruleHasID(classify(conn, map[int]bool{tc.port: true}), "backdoor_listener") {
			t.Errorf("backdoor_listener must not fire for %s app server on :%d", tc.comm, tc.port)
		}
	}
}

func TestClassifyBackdoorListenerInterpreterOnC2PortFires(t *testing.T) {
	// An interpreter bind shell on a classic C2 port with an exposed bind IS a
	// backdoor (`python3 -c '<bind shell>'` on 0.0.0.0:4444).
	conn := ConnInfo{
		Proto: "tcp", LocalIP: "0.0.0.0", LocalPort: 4444,
		RemoteIP: "0.0.0.0", RemotePort: 0, State: StateListen, Comm: "python3",
	}
	if !ruleHasID(classify(conn, map[int]bool{4444: true}), "backdoor_listener") {
		t.Error("backdoor_listener should fire for a python3 bind shell on an exposed C2 port")
	}
}

func TestClassifyBackdoorListenerInterpreterLoopbackC2PortDoesNotFire(t *testing.T) {
	// Even on a C2 port, a loopback-bound interpreter listener is not remotely
	// reachable, so it is not a usable bind backdoor.
	conn := ConnInfo{
		Proto: "tcp", LocalIP: "127.0.0.1", LocalPort: 4444,
		RemoteIP: "0.0.0.0", RemotePort: 0, State: StateListen, Comm: "python3",
	}
	if ruleHasID(classify(conn, map[int]bool{4444: true}), "backdoor_listener") {
		t.Error("backdoor_listener must not fire for a loopback-bound interpreter listener")
	}
}

func TestClassifyBackdoorListenerShellToolAnyPortFires(t *testing.T) {
	// A bare shell or nc/socat-family tool in LISTEN is a backdoor on ANY port,
	// including an ordinary one (bash on :22, socat on :443) — no legitimate
	// daemon is named bash/socat and listens.
	for _, tc := range []struct {
		comm string
		port int
	}{
		{"bash", 22},
		{"socat", 443},
		{"nc", 8888},
	} {
		conn := ConnInfo{
			Proto: "tcp", LocalIP: "0.0.0.0", LocalPort: tc.port,
			RemoteIP: "0.0.0.0", RemotePort: 0, State: StateListen, Comm: tc.comm,
		}
		if !ruleHasID(classify(conn, map[int]bool{tc.port: true}), "backdoor_listener") {
			t.Errorf("backdoor_listener should fire for shell tool %s on :%d", tc.comm, tc.port)
		}
	}
}

func TestRuleIsOutbound(t *testing.T) {
	listeners := map[int]bool{80: true, 22: true}
	// Ephemeral local port is not a listener -> outbound.
	if !ruleIsOutbound(ConnInfo{LocalPort: 44500}, listeners) {
		t.Error("ephemeral local port should be outbound")
	}
	// Local port that is a known listener -> inbound.
	if ruleIsOutbound(ConnInfo{LocalPort: 80}, listeners) {
		t.Error("a bound service port should not be outbound")
	}
}

func TestRuleClip(t *testing.T) {
	short := "1.2.3.4:80"
	if got := ruleClip(short); got != short {
		t.Errorf("ruleClip should not touch a short string, got %q", got)
	}
	long := make([]rune, ruleMaxEvidence+10)
	for i := range long {
		long[i] = 'a'
	}
	got := ruleClip(string(long))
	if len([]rune(got)) != ruleMaxEvidence+3 { // ruleMaxEvidence runes + "..."
		t.Errorf("ruleClip long length = %d, want %d", len([]rune(got)), ruleMaxEvidence+3)
	}
}

func TestRulePortSetsDisjoint(t *testing.T) {
	// The two known-bad-port sets must stay disjoint so a port maps to at most
	// one of c2_port / miner_pool.
	for p := range ruleC2Ports {
		if ruleMinerPorts[p] {
			t.Errorf("port %d is in both ruleC2Ports and ruleMinerPorts", p)
		}
	}
}
