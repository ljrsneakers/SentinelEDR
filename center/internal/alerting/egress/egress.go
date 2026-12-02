// Package egress 为"可由租户配置的告警投递目标"(webhook 端点、SMTP 服务器)提供拨号期
// 出网守卫。端点主机名只有在拨号前才解析为具体 IP,因此 IP 分类必须发生在 net.Dialer.Control
// 钩子里——这既能拦截直接填入的保留 IP 字面量,又天然抵御 DNS 重绑定(凭据校验期解析成公网、
// 拨号期解析成内网元数据的 TOCTOU 缝隙)。
//
// 策略刻意保守:只拒绝"在任何部署形态下都绝无合法告警用途"的地址类别——云元数据/链路本地
// (169.254.169.254 IMDS 是窃取运维云凭据的最高危 SSRF 向量)、未指定地址、多播、受限广播,
// 以及 TEST-NET/CGNAT/弃流等文档与基准保留段。**刻意放行 private(RFC1918/ULA)与 loopback**:
// 自托管/一体机部署把内网中继、本机 SMTP 视为合法目标(见 webhook.New 注释"受控内网",以及
// email/webhook 测试对 127.0.0.1 的依赖)。对 RFC1918 内网探测与 IPv6-ULA 元数据的 SSRF 决策
// 留给未来"可配 egress 策略"(SaaS 默认拒、on-prem 显式放行),不在本无回归修复范围内。
//
// 类别定义唯一来源为 analysis/threatintel.ClassifyReserved(与自动封禁 responder 共享),避免
// "什么地址非路由"的定义在多处漂移。
package egress

import (
	"errors"
	"net"
	"syscall"
	"time"

	"github.com/sentineledr/center/internal/analysis/threatintel"
)

// ErrBlocked 是出网守卫拒绝目标时返回的哨兵错误。上层(webhook/email)会把它折叠进各自的
// 合成错误以避免向调用方回显目标地址,但测试可借 errors.Is 在 net.OpError 包装下精确断言。
var ErrBlocked = errors.New("egress: destination address not permitted")

// blockedClasses 是 ClassifyReserved 类别中"任何部署形态下都非法"的告警目标子集。关键项
// link_local 覆盖云元数据 169.254.169.254(AWS/GCP/Azure/OpenStack IMDS)。此处刻意不含
// "private"(RFC1918/ULA)与 "loopback"——二者在自托管部署下为合法目标,见包注释。
var blockedClasses = map[string]struct{}{
	"unspecified": {},
	"link_local":  {},
	"multicast":   {},
	"broadcast":   {},
	"reserved":    {},
}

// Control 实现 net.Dialer.Control 签名:在 DNS 解析之后、TCP 连接建立之前被逐个候选地址调用,
// address 形如 "ip:port"(IPv6 为 "[ip]:port")。解析出的 IP 命中 blockedClasses 时返回 ErrBlocked
// 以中止本次拨号。无法拆分或无法解析为 IP 的地址一律 fail-closed(拒绝)——解析后地址必为 IP
// 字面量,拆分/解析失败只可能是异常输入。
func Control(_, address string, _ syscall.RawConn) error {
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		return ErrBlocked
	}
	ip := net.ParseIP(host)
	if ip == nil {
		return ErrBlocked
	}
	if class, reserved := threatintel.ClassifyReserved(ip); reserved {
		if _, blocked := blockedClasses[class]; blocked {
			return ErrBlocked
		}
	}
	return nil
}

// Dialer 返回一个已装配 Control 出网守卫的 net.Dialer,timeout 透传给底层拨号。email 直接用它
// 拨 SMTP;webhook 用它的 DialContext 作为 http.Transport 的拨号器(见各自构造处)。
func Dialer(timeout time.Duration) *net.Dialer {
	return &net.Dialer{Timeout: timeout, Control: Control}
}
