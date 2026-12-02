package threatintel

import "net"

// reservedExtra 是 net.IP 内建谓词(IsPrivate/IsLoopback/…)未直接覆盖的保留段,
// 预解析一次以便 classifyReserved 快速判定。命中这些段的地址不应触达网络情报提供
// 方 —— 它们要么非路由,要么是文档/基准测试用途,把它们当作外部威胁封禁只会误伤。
var reservedExtra = func() []*net.IPNet {
	cidrs := []string{
		"0.0.0.0/8",       // RFC1122 “本网络”地址段(0.0.0.0 本身已在上方判为 unspecified)
		"100.64.0.0/10",   // RFC6598 运营商级 NAT(CGNAT)
		"192.0.0.0/24",    // RFC6890 IETF 协议分配
		"192.0.2.0/24",    // TEST-NET-1(文档示例)
		"198.18.0.0/15",   // RFC2544 基准测试
		"198.51.100.0/24", // TEST-NET-2(文档示例)
		"203.0.113.0/24",  // TEST-NET-3(文档示例)
		"240.0.0.0/4",     // 保留(旧 E 类)
		"2001:db8::/32",   // IPv6 文档示例
		"64:ff9b::/96",    // RFC6052 IPv4/IPv6 转换(NAT64 well-known)
		"100::/64",        // RFC6666 弃流地址(Discard-Only)
	}
	out := make([]*net.IPNet, 0, len(cidrs))
	for _, c := range cidrs {
		if _, n, err := net.ParseCIDR(c); err == nil {
			out = append(out, n)
		}
	}
	return out
}()

// ClassifyReserved 是 classifyReserved 的导出封装,供其它包(如自动封禁 responder)
// 复用同一份"保留/非路由地址"定义,确保情报查询短路与封禁拒绝共享唯一事实来源 ——
// 二者对"什么地址绝不外发/绝不封禁"必须给出完全一致的判定,避免定义漂移导致误伤。
func ClassifyReserved(ip net.IP) (string, bool) {
	return classifyReserved(ip)
}

// classifyReserved 判定 ip 是否为非路由/保留地址,并给出类别标签。命中者由 Service
// 短路(分为 0,不查询任何网络提供方)。判定顺序从最具体的内建谓词到自定义保留段。
func classifyReserved(ip net.IP) (string, bool) {
	switch {
	case ip.IsUnspecified():
		return "unspecified", true
	case ip.IsLoopback():
		return "loopback", true
	case ip.IsLinkLocalUnicast(): // 169.254.0.0/16、fe80::/10(仅单播)
		return "link_local", true
	case ip.IsPrivate(): // RFC1918 + IPv6 ULA(fc00::/7)
		return "private", true
	case ip.IsMulticast(): // 224.0.0.0/4、ff00::/8,含链路本地多播(224.0.0.1、ff02::1)
		return "multicast", true
	case ip.Equal(net.IPv4bcast): // 255.255.255.255 受限广播
		return "broadcast", true
	}
	for _, n := range reservedExtra {
		if n.Contains(ip) {
			return "reserved", true
		}
	}
	return "", false
}
