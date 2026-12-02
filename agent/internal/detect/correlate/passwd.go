package correlate

import (
	"bufio"
	"io"
	"os"
	"strconv"
	"strings"
	"sync"
)

// passwdMaxRead bounds how much of /etc/passwd the resolver reads. The file is
// tiny in practice (local accounts only; NSS handles directory-backed users),
// so capping the read keeps a root-planted oversized or hostile file from
// turning this read-only resolver into a self-inflicted memory DoS — the same
// bound collector/persist.acctReadFile applies to the same file.
const passwdMaxRead = 1 << 20

// passwdResolver resolves a username to its numeric UID from /etc/passwd. It
// caches the parsed table and re-reads only when the file's mtime changes, so a
// user created after startup still resolves without re-reading on every login.
// Every error path degrades to (0, false) — a correlation simply does not fire
// for that user rather than the correlator failing. The file is opened strictly
// read-only, honouring the project-wide "detection code never writes" discipline.
type passwdResolver struct {
	path  string
	mu    sync.Mutex
	cache map[string]int
	mtime int64
	// read is injectable only so the resolver's own parsing/caching can be tested
	// without a real /etc/passwd; production always uses the FIFO-safe, bounded
	// reader (passwdReadFile), never a plain os.ReadFile — see passwdReadFile.
	stat func(string) (int64, error)
	open func(string) ([]byte, error)
}

func newPasswdResolver() *passwdResolver {
	return &passwdResolver{
		path: "/etc/passwd",
		stat: func(p string) (int64, error) {
			fi, err := os.Stat(p)
			if err != nil {
				return 0, err
			}
			return fi.ModTime().UnixNano(), nil
		},
		open: passwdReadFile,
	}
}

// passwdReadFile reads at most passwdMaxRead bytes from path through the
// FIFO-safe open guard. It replaces a plain os.ReadFile, which on a compromised
// host is doubly unsafe on the attacker-writable /etc/passwd path: (a) a
// blocking open of a writer-less FIFO planted there hangs forever, and because
// lookup runs it while holding p.mu on the pipeline's single consumer goroutine
// (see correlate.go Observe), that hang wedges the whole event pipeline — not a
// (0,false) degradation but a total stall; (b) it reads an unbounded amount into
// memory. correlateOpenRegularFile returns promptly with an error on any special
// file (O_NONBLOCK + fstat-regular) and io.LimitReader caps the read, so lookup
// degrades to (0,false) instead of hanging or exhausting memory.
func passwdReadFile(path string) ([]byte, error) {
	f, err := correlateOpenRegularFile(path)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	return io.ReadAll(io.LimitReader(f, passwdMaxRead))
}

// lookup returns the UID for user, refreshing the cache when the backing file
// changed. Concurrency-safe.
func (p *passwdResolver) lookup(user string) (int, bool) {
	if user == "" {
		return 0, false
	}
	p.mu.Lock()
	defer p.mu.Unlock()

	mtime, err := p.stat(p.path)
	if err != nil {
		return 0, false
	}
	if p.cache == nil || mtime != p.mtime {
		b, err := p.open(p.path)
		if err != nil {
			return 0, false
		}
		p.cache = parsePasswd(b)
		p.mtime = mtime
	}
	uid, ok := p.cache[user]
	return uid, ok
}

// parsePasswd builds a name->uid map from /etc/passwd content. Malformed lines
// are skipped, never fatal.
func parsePasswd(b []byte) map[string]int {
	m := make(map[string]int, 64)
	sc := bufio.NewScanner(strings.NewReader(string(b)))
	// A single crafted line longer than bufio's default 64 KiB token would make
	// Scan abort and silently drop every account after it — a correlation
	// false-negative that an attacker could use to hide a planted login. The
	// read is already bounded to passwdMaxRead, so allow a token up to that size.
	sc.Buffer(make([]byte, 0, 64*1024), passwdMaxRead)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		// name:passwd:uid:gid:gecos:home:shell
		fields := strings.Split(line, ":")
		if len(fields) < 3 {
			continue
		}
		uid, err := strconv.Atoi(strings.TrimSpace(fields[2]))
		if err != nil {
			continue
		}
		m[fields[0]] = uid
	}
	return m
}
