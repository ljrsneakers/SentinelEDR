package threatintel

// reserved.go 的单元测试:逐一断言非路由/保留段被判为 reserved 且给出预期类别,
// 而公网可路由地址一律判为非保留(以免被短路、错失真实情报)。

import (
	"net"
	"testing"
)

func TestClassifyReservedPositives(t *testing.T) {
	cases := []struct {
		ip  string
		cat string
	}{
		{"0.0.0.0", "unspecified"},
		{"0.1.2.3", "reserved"}, // RFC1122 0.0.0.0/8 非零主机 -> reserved(0.0.0.0 本身仍判为 unspecified)
		{"127.0.0.1", "loopback"},
		{"::1", "loopback"},
		{"169.254.1.1", "link_local"},
		{"fe80::1", "link_local"},
		{"10.0.0.5", "private"},
		{"172.16.9.9", "private"},
		{"192.168.1.1", "private"},
		{"fc00::1", "private"}, // IPv6 ULA
		{"fd12:3456::1", "private"},
		{"224.0.0.1", "multicast"},
		{"ff02::1", "multicast"},
		{"255.255.255.255", "broadcast"},
		{"100.64.0.1", "reserved"},   // CGNAT
		{"192.0.2.5", "reserved"},    // TEST-NET-1
		{"198.51.100.5", "reserved"}, // TEST-NET-2
		{"203.0.113.5", "reserved"},  // TEST-NET-3
		{"198.18.0.5", "reserved"},   // 基准测试
		{"240.0.0.1", "reserved"},    // 旧 E 类
		{"2001:db8::5", "reserved"},  // IPv6 文档
	}
	for _, c := range cases {
		ip := net.ParseIP(c.ip)
		if ip == nil {
			t.Fatalf("bad test ip %q", c.ip)
		}
		cat, ok := classifyReserved(ip)
		if !ok {
			t.Errorf("classifyReserved(%s) = (_, false), want reserved (%s)", c.ip, c.cat)
			continue
		}
		if cat != c.cat {
			t.Errorf("classifyReserved(%s) cat = %q, want %q", c.ip, cat, c.cat)
		}
	}
}

func TestClassifyReservedNegatives(t *testing.T) {
	public := []string{
		"8.8.8.8", "1.1.1.1", "203.0.114.1", // 相邻 TEST-NET-3 之外
		"93.184.216.34", // example.com
		"2606:4700:4700::1111",
	}
	for _, s := range public {
		ip := net.ParseIP(s)
		if ip == nil {
			t.Fatalf("bad test ip %q", s)
		}
		if cat, ok := classifyReserved(ip); ok {
			t.Errorf("classifyReserved(%s) = (%q, true), want not reserved", s, cat)
		}
	}
}
