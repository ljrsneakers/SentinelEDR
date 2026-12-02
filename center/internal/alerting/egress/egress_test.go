package egress

import (
	"context"
	"errors"
	"testing"
	"time"
)

// TestControlBlocksNeverLegitimateTargets 钉住守卫的核心:任何部署形态下都非法的目标类别
// 必须返回 ErrBlocked。首要项是云元数据 169.254.169.254(IMDS 凭据窃取的最高危 SSRF 向量)。
func TestControlBlocksNeverLegitimateTargets(t *testing.T) {
	for _, addr := range []string{
		"169.254.169.254:80",  // AWS/GCP/Azure/OpenStack 云元数据(link_local)
		"169.254.169.254:443", // 同上,HTTPS 端口
		"[fe80::1]:80",        // IPv6 链路本地
		"0.0.0.0:80",          // 未指定
		"[::]:443",            // IPv6 未指定
		"224.0.0.1:80",        // 多播
		"[ff02::1]:80",        // IPv6 链路本地多播
		"255.255.255.255:25",  // 受限广播
		"198.18.0.1:80",       // RFC2544 基准保留
		"100.64.0.1:587",      // RFC6598 CGNAT
		"192.0.2.5:443",       // TEST-NET-1 文档段
	} {
		if err := Control("tcp", addr, nil); !errors.Is(err, ErrBlocked) {
			t.Fatalf("Control(%q) = %v, want ErrBlocked", addr, err)
		}
	}
}

// TestControlAllowsDeploymentLegitAndPublic 钉住无回归边界:private(RFC1918/ULA)、loopback
// 与公网可路由地址必须放行——否则会破坏自托管内网中继、本机 SMTP 及正常外部 webhook。
func TestControlAllowsDeploymentLegitAndPublic(t *testing.T) {
	for _, addr := range []string{
		"10.0.0.5:587",               // RFC1918 内网 SMTP 中继
		"172.16.9.9:443",             // RFC1918
		"192.168.1.10:25",            // RFC1918
		"[fd00::1]:443",              // IPv6 ULA(内网)
		"127.0.0.1:25",               // loopback:一体机本机 SMTP
		"[::1]:25",                   // IPv6 loopback
		"45.9.148.99:443",            // 公网可路由(全项目约定的“公网”测试 IP)
		"[2606:4700:4700::1111]:443", // 公网 IPv6
	} {
		if err := Control("tcp", addr, nil); err != nil {
			t.Fatalf("Control(%q) = %v, want nil", addr, err)
		}
	}
}

// TestControlFailsClosedOnMalformed 解析后地址必为 IP 字面量;拆分或解析失败一律拒绝。
func TestControlFailsClosedOnMalformed(t *testing.T) {
	for _, addr := range []string{
		"not-an-address",     // 无 host:port 分隔
		"example.com:80",     // 主机名(解析后不应出现),ParseIP 失败
		"999.999.999.999:80", // 非法 IPv4
		"",                   // 空
	} {
		if err := Control("tcp", addr, nil); !errors.Is(err, ErrBlocked) {
			t.Fatalf("Control(%q) = %v, want ErrBlocked", addr, err)
		}
	}
}

// TestDialerWiresControlBeforeConnect 证明 Dialer 装配的 Control 在建立连接之前生效:拨向
// 链路本地地址应立刻以 ErrBlocked 中止(net.OpError 包装下 errors.Is 可解开),不发生真实网络
// 往返,也不等待超时。这正是 webhook/email 复用的拨号器。
func TestDialerWiresControlBeforeConnect(t *testing.T) {
	d := Dialer(2 * time.Second)
	if d.Control == nil {
		t.Fatal("Dialer must carry the egress Control hook")
	}
	_, err := d.DialContext(context.Background(), "tcp", "169.254.169.254:9")
	if !errors.Is(err, ErrBlocked) {
		t.Fatalf("guarded dial to metadata IP = %v, want ErrBlocked", err)
	}
}
