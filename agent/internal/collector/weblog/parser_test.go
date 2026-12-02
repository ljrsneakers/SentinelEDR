package weblog

import (
	"testing"
	"time"
)

func TestParse(t *testing.T) {
	cases := []struct {
		name string
		line string
		ok   bool
		want Record
	}{
		{
			name: "nginx combined GET with query",
			line: `203.0.113.5 - - [10/Oct/2000:13:55:36 -0700] "GET /search?q=hello&p=2 HTTP/1.1" 200 2326 "https://ref.example/start.html" "Mozilla/5.0 (X11; Linux x86_64)"`,
			ok:   true,
			want: Record{
				RemoteAddr: "203.0.113.5", Method: "GET", Path: "/search", Query: "q=hello&p=2",
				Proto: "HTTP/1.1", Status: 200, Bytes: 2326,
				Referer: "https://ref.example/start.html", UserAgent: "Mozilla/5.0 (X11; Linux x86_64)",
			},
		},
		{
			name: "apache combined with auth user and POST",
			line: `192.0.2.9 - frank [10/Oct/2000:13:55:36 -0700] "POST /login HTTP/1.0" 302 512 "-" "curl/7.68.0"`,
			ok:   true,
			want: Record{
				RemoteAddr: "192.0.2.9", User: "frank", Method: "POST", Path: "/login", Query: "",
				Proto: "HTTP/1.0", Status: 302, Bytes: 512, Referer: "-", UserAgent: "curl/7.68.0",
			},
		},
		{
			name: "bytes dash becomes zero",
			line: `198.51.100.7 - - [10/Oct/2000:13:55:36 -0700] "HEAD /health HTTP/1.1" 204 - "-" "kube-probe/1.29"`,
			ok:   true,
			want: Record{
				RemoteAddr: "198.51.100.7", Method: "HEAD", Path: "/health",
				Proto: "HTTP/1.1", Status: 204, Bytes: 0, Referer: "-", UserAgent: "kube-probe/1.29",
			},
		},
		{
			name: "referer and user-agent contain spaces",
			line: `10.0.0.1 - - [10/Oct/2000:13:55:36 -0700] "GET /a HTTP/1.1" 200 10 "https://x/y z page" "Mozilla/4.08 [en] (Win98; I ;Nav)"`,
			ok:   true,
			want: Record{
				RemoteAddr: "10.0.0.1", Method: "GET", Path: "/a", Proto: "HTTP/1.1", Status: 200, Bytes: 10,
				Referer: "https://x/y z page", UserAgent: "Mozilla/4.08 [en] (Win98; I ;Nav)",
			},
		},
		{
			name: "malformed line",
			line: `this is not a log line at all`,
			ok:   false,
		},
		{
			name: "request is dash",
			line: `1.2.3.4 - - [10/Oct/2000:13:55:36 -0700] "-" 400 0 "-" "-"`,
			ok:   false,
		},
		{
			name: "malformed request without target",
			line: `1.2.3.4 - - [10/Oct/2000:13:55:36 -0700] "GET" 400 0 "-" "-"`,
			ok:   false,
		},
		{
			name: "bad timestamp still parses with zero time",
			line: `5.5.5.5 - - [not-a-date] "GET /x HTTP/1.1" 200 3 "-" "-"`,
			ok:   true,
			want: Record{
				RemoteAddr: "5.5.5.5", Method: "GET", Path: "/x", Proto: "HTTP/1.1", Status: 200, Bytes: 3,
				Referer: "-", UserAgent: "-",
			},
		},
	}

	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got, ok := Parse(c.line)
			if ok != c.ok {
				t.Fatalf("ok = %v, want %v", ok, c.ok)
			}
			if !ok {
				return
			}
			if got.RemoteAddr != c.want.RemoteAddr || got.User != c.want.User ||
				got.Method != c.want.Method || got.Path != c.want.Path || got.Query != c.want.Query ||
				got.Proto != c.want.Proto || got.Status != c.want.Status || got.Bytes != c.want.Bytes ||
				got.Referer != c.want.Referer || got.UserAgent != c.want.UserAgent {
				t.Errorf("Parse() = %+v, want %+v", got, c.want)
			}
		})
	}
}

func TestParseTimestamp(t *testing.T) {
	line := `1.1.1.1 - - [10/Oct/2000:13:55:36 -0700] "GET / HTTP/1.1" 200 1 "-" "-"`
	rec, ok := Parse(line)
	if !ok {
		t.Fatal("expected ok")
	}
	want := time.Date(2000, time.October, 10, 13, 55, 36, 0, time.FixedZone("", -7*3600))
	if !rec.Time.Equal(want) {
		t.Errorf("Time = %v, want %v", rec.Time, want)
	}
}
