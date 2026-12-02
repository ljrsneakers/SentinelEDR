package threatintel

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"time"
)

// Doer 是可注入的 HTTP 执行器(*http.Client 满足之)。网络提供方经由它访问外部
// 情报 API,故单测中可用 httptest 打桩,Docker 门禁保持离线、确定性。
type Doer interface {
	Do(*http.Request) (*http.Response, error)
}

const (
	abuseIPDBEndpoint = "https://api.abuseipdb.com/api/v2/check"
	abuseIPDBMaxAge   = "90" // maxAgeInDays:仅统计近 90 天的举报
	networkTimeout    = 8 * time.Second
)

// AbuseIPDB 是 AbuseIPDB 网络情报提供方。API Key 仅存于内存,绝不回显、绝不写日志。
type AbuseIPDB struct {
	key      string
	endpoint string
	maxAge   string
	doer     Doer
}

// NewAbuseIPDB 构造提供方;key 为空返回 nil(禁用)。返回具体指针类型而非接口,便于
// 调用方以 具体指针非空判断 规避"带类型 nil 装入接口非 nil"陷阱后再装配。doer 为
// nil 时用一个带超时的默认 http.Client。
func NewAbuseIPDB(key string, doer Doer) *AbuseIPDB {
	if key == "" {
		return nil
	}
	if doer == nil {
		doer = &http.Client{Timeout: networkTimeout}
	}
	return &AbuseIPDB{key: key, endpoint: abuseIPDBEndpoint, maxAge: abuseIPDBMaxAge, doer: doer}
}

func (a *AbuseIPDB) Name() string { return "abuseipdb" }

type abuseIPDBResp struct {
	Data struct {
		AbuseConfidenceScore int    `json:"abuseConfidenceScore"` // 0-100
		CountryCode          string `json:"countryCode"`
		TotalReports         int    `json:"totalReports"`
	} `json:"data"`
	Errors []struct {
		Detail string `json:"detail"`
	} `json:"errors"`
}

// Lookup 查询 AbuseIPDB /check。abuseConfidenceScore(0-100)直接作为本来源分。
// 分为 0 但响应成功时仍返回 ok=true(已知但干净),以便携带国家码进入聚合。
func (a *AbuseIPDB) Lookup(ctx context.Context, ip net.IP) (Assessment, bool, error) {
	u, err := url.Parse(a.endpoint)
	if err != nil {
		return Assessment{}, false, err
	}
	q := u.Query()
	q.Set("ipAddress", ip.String())
	q.Set("maxAgeInDays", a.maxAge)
	u.RawQuery = q.Encode()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return Assessment{}, false, err
	}
	req.Header.Set("Key", a.key)
	req.Header.Set("Accept", "application/json")

	resp, err := a.doer.Do(req)
	if err != nil {
		return Assessment{}, false, err
	}
	defer func() { _ = resp.Body.Close() }()
	raw, err := readProviderBody(resp.Body)
	if err != nil {
		return Assessment{}, false, err
	}
	if resp.StatusCode/100 != 2 {
		return Assessment{}, false, fmt.Errorf("abuseipdb status %d", resp.StatusCode)
	}
	var r abuseIPDBResp
	if err := json.Unmarshal(raw, &r); err != nil {
		return Assessment{}, false, fmt.Errorf("abuseipdb decode: %w", err)
	}
	if len(r.Errors) > 0 {
		return Assessment{}, false, fmt.Errorf("abuseipdb error: %s", r.Errors[0].Detail)
	}
	score := clampScore(r.Data.AbuseConfidenceScore)
	if score == 0 {
		return Assessment{Country: r.Data.CountryCode}, true, nil
	}
	return Assessment{Score: score, Categories: []string{"abuse"}, Country: r.Data.CountryCode}, true, nil
}
