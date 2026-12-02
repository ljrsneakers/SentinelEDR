package storage

// threatintel_postgres.go 的单元测试。复用 postgres_test.go 的 newMock(同包),用 pgxmock
// 断言 SQL 形状、参数映射与行扫描,无需真实库。约定同 chain_postgres_test.go:可空
// TIMESTAMPTZ 列在 AddRow 里非空传 *time.Time 指针、NULL 传 nil;JSONB 列传 []byte;
// COALESCE(country,'') 使读取侧永远扫到普通字符串;写入侧 country/expires_at 的"空->NULL"
// 映射用精确 nil 断言,sources 经 marshalJSONObject 渲染为紧凑 JSON 文本。

import (
	"context"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/pashagolub/pgxmock/v4"
)

// threatIntelCols 是 GetThreatIntel 投影的列名,顺序须与 SELECT 一致。
var threatIntelCols = []string{"ip", "score", "categories", "sources", "country", "expires_at", "fields_ok"}

func TestGetThreatIntelFound(t *testing.T) {
	mock, pg := newMock(t)

	expires := time.Date(2026, 8, 6, 12, 0, 0, 0, time.UTC)

	// 未过期行命中:host(ip) 剥掉掩码回文本;country 经 COALESCE 保证非 NULL;
	// expires_at 非空传 *time.Time;sources JSONB 传 []byte 解析为 map。
	mock.ExpectQuery(`(?s)SELECT host\(t\.ip\).*FROM threat_intel AS t.*WHERE t\.ip = \$1::inet AND \(t\.expires_at IS NULL OR t\.expires_at > now\(\)\)`).
		WithArgs("45.9.148.99", MaxThreatIntelCategories, MaxThreatIntelCategoryBytes,
			MaxThreatIntelSources, MaxThreatIntelSourcesJSONBytes, MaxThreatIntelCountryBytes).
		WillReturnRows(pgxmock.NewRows(threatIntelCols).
			AddRow("45.9.148.99", 90, []string{"bruteforce", "scanner"},
				[]byte(`{"abuseipdb":88,"otx":92}`), "RU", &expires, true))

	ti, err := pg.GetThreatIntel(context.Background(), "45.9.148.99")
	if err != nil {
		t.Fatalf("GetThreatIntel: %v", err)
	}
	if ti.IP != "45.9.148.99" || ti.Score != 90 || ti.Country != "RU" {
		t.Fatalf("ti = %+v", ti)
	}
	if len(ti.Categories) != 2 || ti.Categories[0] != "bruteforce" {
		t.Fatalf("ti.Categories = %v", ti.Categories)
	}
	if ti.Sources == nil || ti.Sources["abuseipdb"] != 88 || ti.Sources["otx"] != 92 {
		t.Fatalf("ti.Sources = %v", ti.Sources)
	}
	if !ti.ExpiresAt.Equal(expires) {
		t.Fatalf("ti.ExpiresAt = %v, want %v", ti.ExpiresAt, expires)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatalf("unmet expectations: %v", err)
	}
}

func TestGetThreatIntelEmptyCategoriesAndSources(t *testing.T) {
	mock, pg := newMock(t)

	// 空 TEXT[] 扫成非 nil 空切片、'{}' JSONB 扫成空 map:两者都应归一为 nil,
	// 让 omitempty 生效;country 为空串(NULL COALESCE 后)、expires_at 为 NULL。
	mock.ExpectQuery(`(?s)SELECT host\(t\.ip\).*FROM threat_intel AS t`).
		WithArgs("1.2.3.4", MaxThreatIntelCategories, MaxThreatIntelCategoryBytes,
			MaxThreatIntelSources, MaxThreatIntelSourcesJSONBytes, MaxThreatIntelCountryBytes).
		WillReturnRows(pgxmock.NewRows(threatIntelCols).
			AddRow("1.2.3.4", 10, []string{}, []byte(`{}`), "", nil, true))

	ti, err := pg.GetThreatIntel(context.Background(), "1.2.3.4")
	if err != nil {
		t.Fatalf("GetThreatIntel: %v", err)
	}
	if ti.Categories != nil {
		t.Fatalf("ti.Categories = %v, want nil", ti.Categories)
	}
	if ti.Sources != nil {
		t.Fatalf("ti.Sources = %v, want nil", ti.Sources)
	}
	if ti.Country != "" {
		t.Fatalf("ti.Country = %q, want empty", ti.Country)
	}
	if !ti.ExpiresAt.IsZero() {
		t.Fatalf("ti.ExpiresAt = %v, want zero", ti.ExpiresAt)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatalf("unmet expectations: %v", err)
	}
}

func TestGetThreatIntelNotFound(t *testing.T) {
	mock, pg := newMock(t)

	// pgx.ErrNoRows(不存在或已过期被 WHERE 过滤)必须映射为 ErrNotFound,供 api 回 404。
	mock.ExpectQuery(`(?s)SELECT host\(t\.ip\).*FROM threat_intel AS t`).
		WithArgs("8.8.8.8", MaxThreatIntelCategories, MaxThreatIntelCategoryBytes,
			MaxThreatIntelSources, MaxThreatIntelSourcesJSONBytes, MaxThreatIntelCountryBytes).
		WillReturnError(pgx.ErrNoRows)

	_, err := pg.GetThreatIntel(context.Background(), "8.8.8.8")
	if err != ErrNotFound {
		t.Fatalf("GetThreatIntel err = %v, want ErrNotFound", err)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatalf("unmet expectations: %v", err)
	}
}

func TestGetThreatIntelRejectsInvalidBoundedRow(t *testing.T) {
	mock, pg := newMock(t)
	mock.ExpectQuery(`(?s)SELECT host\(t\.ip\).*FROM threat_intel AS t`).
		WithArgs("45.9.148.99", MaxThreatIntelCategories, MaxThreatIntelCategoryBytes,
			MaxThreatIntelSources, MaxThreatIntelSourcesJSONBytes, MaxThreatIntelCountryBytes).
		WillReturnRows(pgxmock.NewRows(threatIntelCols).
			AddRow("45.9.148.99", 90, []string{}, []byte(`{}`), "", nil, false))

	if got, err := pg.GetThreatIntel(context.Background(), "45.9.148.99"); err != ErrInvalidThreatIntelResult || got.IP != "" || got.Sources != nil {
		t.Fatalf("result=(%#v,%v)", got, err)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatalf("unmet expectations: %v", err)
	}
}

func TestDecodeThreatSourcesStrictBudgetAndShape(t *testing.T) {
	if got, err := decodeThreatSources([]byte(` {"source":50} `)); err != nil || got["source"] != 50 {
		t.Fatalf("valid=(%v,%v)", got, err)
	}
	for name, payload := range map[string][]byte{
		"array":      []byte(`[]`),
		"nested":     []byte(`{"source":{"score":50}}`),
		"fractional": []byte(`{"source":1.5}`),
		"oversized":  make([]byte, MaxThreatIntelSourcesJSONBytes+1),
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := decodeThreatSources(payload); err != ErrInvalidThreatIntelResult {
				t.Fatalf("error=%v", err)
			}
		})
	}
}

func TestUpsertThreatIntel(t *testing.T) {
	mock, pg := newMock(t)

	expires := time.Date(2026, 8, 6, 13, 0, 0, 0, time.UTC)

	// 全字段写入:ip 原样(SQL 里 ::inet 转型);categories 非 nil 原样;sources 经
	// marshalJSONObject 成紧凑 JSON 文本;country 非空原样;expires_at 非零原样。
	mock.ExpectExec(`(?s)INSERT INTO threat_intel.*ON CONFLICT \(ip\) DO UPDATE SET`).
		WithArgs(
			"45.9.148.99", 90, []string{"scanner", "bruteforce"},
			`{"abuseipdb":88,"otx":92}`, "RU", expires,
		).
		WillReturnResult(pgxmock.NewResult("INSERT", 1))

	err := pg.UpsertThreatIntel(context.Background(), ThreatIntel{
		IP:         "45.9.148.99",
		Score:      90,
		Categories: []string{"scanner", "bruteforce"},
		Sources:    map[string]int{"abuseipdb": 88, "otx": 92},
		Country:    "RU",
		ExpiresAt:  expires,
	})
	if err != nil {
		t.Fatalf("UpsertThreatIntel: %v", err)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatalf("unmet expectations: %v", err)
	}
}

func TestUpsertThreatIntelNilsAndNulls(t *testing.T) {
	mock, pg := newMock(t)

	// nil categories -> []string{}(列 NOT NULL,不能传 SQL NULL);nil sources ->
	// marshalJSONObject => "{}";空 country -> nullStr => nil;零 expires_at -> nullTime => nil。
	mock.ExpectExec(`(?s)INSERT INTO threat_intel`).
		WithArgs("203.0.113.7", 55, []string{}, `{}`, nil, nil).
		WillReturnResult(pgxmock.NewResult("INSERT", 1))

	err := pg.UpsertThreatIntel(context.Background(), ThreatIntel{
		IP:    "203.0.113.7",
		Score: 55,
	})
	if err != nil {
		t.Fatalf("UpsertThreatIntel: %v", err)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatalf("unmet expectations: %v", err)
	}
}
