// Package weblog tails nginx/apache access logs and raises events for the
// security-relevant subset of requests (scan / sqli / xss / upload / lfi / rce).
//
// This file holds the log parser for the "combined" log format shared by
// nginx (log_format combined) and apache (LogFormat combined):
//
//	remote_addr - remote_user [time_local] "request" status bytes "referer" "user_agent"
//
// The parser is intentionally tolerant: malformed lines return ok=false rather
// than panicking, and a request whose timestamp cannot be parsed still yields a
// usable Record (Time is left zero).
package weblog

import (
	"regexp"
	"strconv"
	"strings"
	"time"
)

// Record is the structured result of parsing one access-log line. Path and
// Query are split on the first '?' of the request-target; Query is empty when
// the target has none.
type Record struct {
	RemoteAddr string
	User       string
	Method     string
	Path       string
	Query      string
	Proto      string
	Status     int
	Bytes      int64
	Referer    string
	UserAgent  string
	Time       time.Time
}

// clfTime is the strftime-equivalent Go layout for time_local, e.g.
// "10/Oct/2000:13:55:36 -0700".
const clfTime = "02/Jan/2006:15:04:05 -0700"

var (
	// reLine matches a combined access-log line. The referer and user-agent
	// pair is optional so plain "common" (CLF) lines still parse. Quoted fields
	// tolerate embedded spaces and backslash-escaped quotes.
	reLine = regexp.MustCompile(
		`^(\S+)\s+\S+\s+(\S+)\s+\[([^\]]*)\]\s+"((?:[^"\\]|\\.)*)"\s+(\d{3}|-)\s+(\d+|-)` +
			`(?:\s+"((?:[^"\\]|\\.)*)"\s+"((?:[^"\\]|\\.)*)")?`,
	)

	// reMethod guards against binary garbage (TLS handshakes, port scanners)
	// being mistaken for an HTTP method.
	reMethod = regexp.MustCompile(`^[A-Za-z]{1,16}$`)
)

// Parse extracts a Record from a single log line. ok is false when the line is
// not a recognizable combined-format entry, or when the request line is "-" or
// otherwise malformed.
func Parse(line string) (Record, bool) {
	m := reLine.FindStringSubmatch(line)
	if m == nil {
		return Record{}, false
	}

	method, target, proto, ok := splitRequest(m[4])
	if !ok {
		return Record{}, false
	}

	path, query := target, ""
	if i := strings.IndexByte(target, '?'); i >= 0 {
		path, query = target[:i], target[i+1:]
	}

	status := 0
	if m[5] != "-" {
		status, _ = strconv.Atoi(m[5])
	}

	var nbytes int64
	if m[6] != "-" {
		nbytes, _ = strconv.ParseInt(m[6], 10, 64)
	}

	// A bad timestamp is non-fatal: keep the rest of the record with Time zero.
	var ts time.Time
	if t, err := time.Parse(clfTime, m[3]); err == nil {
		ts = t
	}

	user := m[2]
	if user == "-" {
		user = ""
	}

	return Record{
		RemoteAddr: m[1],
		User:       user,
		Method:     method,
		Path:       path,
		Query:      query,
		Proto:      proto,
		Status:     status,
		Bytes:      nbytes,
		Referer:    m[7],
		UserAgent:  m[8],
		Time:       ts,
	}, true
}

// splitRequest breaks a request line "METHOD request-target HTTP/x.y" into its
// parts. The trailing "HTTP/x.y" token is optional (HTTP/0.9 simple requests).
// Internal spaces in the request-target (produced by malformed clients) are
// preserved so signature matching can still see them. ok is false for "-", an
// empty request, a missing target, or a non-alphabetic method.
func splitRequest(req string) (method, target, proto string, ok bool) {
	req = strings.TrimSpace(req)
	if req == "" || req == "-" {
		return "", "", "", false
	}

	i := strings.IndexByte(req, ' ')
	if i <= 0 {
		return "", "", "", false
	}
	method = req[:i]
	if !reMethod.MatchString(method) {
		return "", "", "", false
	}

	rest := strings.TrimLeft(req[i+1:], " ")
	if j := strings.LastIndexByte(rest, ' '); j >= 0 {
		if tail := rest[j+1:]; strings.HasPrefix(tail, "HTTP/") {
			proto = tail
			rest = strings.TrimRight(rest[:j], " ")
		}
	}
	if rest == "" {
		return "", "", "", false
	}
	return method, rest, proto, true
}
