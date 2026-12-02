package threatintel

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/url"
)

const otxEndpoint = "https://otx.alienvault.com/api/v1/indicators/IPv4"

// OTX 是 AlienVault OTX(开放威胁交换)情报提供方:以某 IP 关联的 pulse(威胁情报
// 报告)数量作为威胁强度信号。API Key 仅存于内存,绝不回显。
type OTX struct {
	key      string
	endpoint string
	doer     Doer
}

// NewOTX 构造提供方;key 为空返回 nil(禁用)。doer 为 nil 时用带超时的默认客户端。
func NewOTX(key string, doer Doer) *OTX {
	if key == "" {
		return nil
	}
	if doer == nil {
		doer = &http.Client{Timeout: networkTimeout}
	}
	return &OTX{key: key, endpoint: otxEndpoint, doer: doer}
}

func (o *OTX) Name() string { return "otx" }

type otxResp struct {
	PulseInfo struct {
		Count int `json:"count"`
	} `json:"pulse_info"`
}

// Lookup 查询 OTX general 端点。pulse 数经 pulseScore 映射到 0-100;404(OTX 对
// 未收录 IP 的返回)与 pulse 数 0 均视为"无观点"(ok=false)。
func (o *OTX) Lookup(ctx context.Context, ip net.IP) (Assessment, bool, error) {
	endpoint := fmt.Sprintf("%s/%s/general", o.endpoint, url.PathEscape(ip.String()))
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return Assessment{}, false, err
	}
	req.Header.Set("X-OTX-API-KEY", o.key)
	req.Header.Set("Accept", "application/json")

	resp, err := o.doer.Do(req)
	if err != nil {
		return Assessment{}, false, err
	}
	defer func() { _ = resp.Body.Close() }()
	raw, err := readProviderBody(resp.Body)
	if err != nil {
		return Assessment{}, false, err
	}
	if resp.StatusCode == http.StatusNotFound {
		return Assessment{}, false, nil // 未收录:无观点
	}
	if resp.StatusCode/100 != 2 {
		return Assessment{}, false, fmt.Errorf("otx status %d", resp.StatusCode)
	}
	var r otxResp
	if err := json.Unmarshal(raw, &r); err != nil {
		return Assessment{}, false, fmt.Errorf("otx decode: %w", err)
	}
	if r.PulseInfo.Count <= 0 {
		return Assessment{}, false, nil
	}
	return Assessment{Score: pulseScore(r.PulseInfo.Count), Categories: []string{"otx"}}, true, nil
}

// pulseScore 把 OTX pulse 计数(无上界)压到 0-100 的饱和曲线:单条 pulse 也给出
// 中等分,多条快速逼近高分但不轻易到 100 —— 被人收录进 pulse ≠ 确定恶意,留出与更
// 权威来源(如 AbuseIPDB 高置信举报)聚合时的抬升空间。
func pulseScore(count int) int {
	switch {
	case count <= 0:
		return 0
	case count == 1:
		return 40
	case count <= 3:
		return 60
	case count <= 6:
		return 75
	case count <= 12:
		return 85
	default:
		return 90
	}
}
