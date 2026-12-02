package threatintel

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strings"
)

const (
	// greyNoiseBaseURL 是 GreyNoise Community API 的默认基址;单测中被替换为 httptest
	// 服务器地址,故 Docker 门禁保持离线、确定性。
	greyNoiseBaseURL = "https://api.greynoise.io"
	// greyNoiseMaliciousScore 是 classification==malicious 的分:GreyNoise 已确证该 IP
	// 为恶意扫描者,给高分(与自动封禁的 critical 线 85 对齐),足以独立触发处置。
	greyNoiseMaliciousScore = 85
	// greyNoiseScannerScore 是 noise==true && classification==unknown 的分:该 IP 在扫
	// 互联网(制造背景噪声)但尚未定性,属可疑而非确证 —— 给中等分,留出与更权威来源
	// (如 AbuseIPDB 高置信举报)聚合时的抬升空间,单独不越过默认封禁阈值。
	greyNoiseScannerScore = 40
)

// GreyNoise 是 GreyNoise Community API 情报提供方:以某 IP 的 classification/noise/riot
// 判定其是否为(恶意)互联网扫描者。API Key 仅存于内存,绝不回显、绝不写日志。
type GreyNoise struct {
	key     string
	baseURL string
	doer    Doer
}

// NewGreyNoise 构造提供方;key 为空返回 nil(禁用),此时不发起任何网络调用,优雅降级。
// 与 AbuseIPDB 一致返回具体指针类型而非接口,便于调用方以 具体指针非空判断 规避
// "带类型 nil 装入接口非 nil"陷阱后再装配。doer 为 nil 时用带超时的默认 http.Client。
func NewGreyNoise(key string, doer Doer) *GreyNoise {
	if key == "" {
		return nil
	}
	if doer == nil {
		doer = &http.Client{Timeout: networkTimeout}
	}
	return &GreyNoise{key: key, baseURL: greyNoiseBaseURL, doer: doer}
}

func (g *GreyNoise) Name() string { return "greynoise" }

type greyNoiseResp struct {
	IP             string `json:"ip"`
	Noise          bool   `json:"noise"`          // 是否在扫互联网(制造背景噪声)
	Riot           bool   `json:"riot"`           // 是否为常见良性商用服务(CDN/云/公共 DNS 等)
	Classification string `json:"classification"` // malicious | benign | unknown
	Name           string `json:"name"`           // 关联组织/actor 名(仅富化用,不外传)
	LastSeen       string `json:"last_seen"`
}

// Lookup 查询 GreyNoise Community 端点 GET {baseURL}/v3/community/{ip},API Key 经
// "key" 请求头传递(HTTP 头大小写不敏感,Set 会规范化为 "Key",与 GreyNoise 约定等价)。
// 404 是 GreyNoise 对"未收录 IP"的返回,而未收录恰是绝大多数 IP 的常态 —— 与 OTX 一致
// 视为"无观点"(ok=false, err=nil),绝不当作提供方报错:若把它算作 error,聚合器会把
// complete 置 false,进而(1)整条裁决只按 30s 负缓存 TTL 存、(2)跳过 M2.8 跨 worker 写穿
// (即便 AbuseIPDB 已把它判为高危)—— 对几乎所有真实 IP 静默瓦解共享信誉。其余非 2xx
// (401/429/5xx 等真实故障)仍作 error 返回,由聚合器记日志后跳过。评分与是否有观点的
// 判定见 greyNoiseAssess。本提供方不自守保留/私网地址 —— 与其余提供方相同,交由聚合器
// Score 在触达任何提供方前短路处理。
func (g *GreyNoise) Lookup(ctx context.Context, ip net.IP) (Assessment, bool, error) {
	endpoint := fmt.Sprintf("%s/v3/community/%s", g.baseURL, url.PathEscape(ip.String()))
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return Assessment{}, false, err
	}
	req.Header.Set("key", g.key)
	req.Header.Set("Accept", "application/json")

	resp, err := g.doer.Do(req)
	if err != nil {
		return Assessment{}, false, err
	}
	defer func() { _ = resp.Body.Close() }()
	raw, err := readProviderBody(resp.Body)
	if err != nil {
		return Assessment{}, false, err
	}
	if resp.StatusCode == http.StatusNotFound {
		return Assessment{}, false, nil // 未收录(GreyNoise 对绝大多数 IP 的常态):无观点,不算降级
	}
	if resp.StatusCode/100 != 2 {
		return Assessment{}, false, fmt.Errorf("greynoise status %d", resp.StatusCode)
	}
	var r greyNoiseResp
	if err := json.Unmarshal(raw, &r); err != nil {
		return Assessment{}, false, fmt.Errorf("greynoise decode: %w", err)
	}
	a, ok := greyNoiseAssess(r)
	return a, ok, nil
}

// greyNoiseAssess 把一条 GreyNoise 应答映射为评估。判定顺序即优先级:
//   - classification==malicious:已确证恶意扫描者 —— 高分,打 "malicious" 标签(优先于
//     riot,极端矛盾数据下宁可从严)。
//   - riot==true:GreyNoise RIOT 集合(常见良性商用服务),明确良性 —— 0 分但 ok=true,
//     作为"已知但干净"进入聚合(与 AbuseIPDB 干净 IP 的处理一致,不带任何威胁类别)。
//   - noise==true && classification==unknown:互联网背景扫描器,未定性 —— 中等分,打
//     "scanner" 标签。
//   - benign:明确良性 —— 0 分,ok=true(已知但干净)。
//   - 其余(unknown 且无 noise):GreyNoise 无有效信号 —— 返回 ok=false(无观点),与
//     OTX 对未收录 IP 的处理一致,不在聚合来源表中留痕。
//
// 全程只读判定,绝不把 API Key 或原始应答写入错误/日志。
func greyNoiseAssess(r greyNoiseResp) (Assessment, bool) {
	cls := strings.ToLower(strings.TrimSpace(r.Classification))
	switch {
	case cls == "malicious":
		return Assessment{Score: greyNoiseMaliciousScore, Categories: []string{"malicious"}}, true
	case r.Riot:
		return Assessment{}, true
	case r.Noise && cls == "unknown":
		return Assessment{Score: greyNoiseScannerScore, Categories: []string{"scanner"}}, true
	case cls == "benign":
		return Assessment{}, true
	default:
		return Assessment{}, false
	}
}
