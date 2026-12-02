package threatintel

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"
)

type failingReader struct {
	secret string
}

func (f failingReader) Read([]byte) (int, error) {
	return 0, errors.New(f.secret)
}

func TestReadProviderBodyEnforcesExactLimitAndSyntheticError(t *testing.T) {
	exact := strings.NewReader(strings.Repeat("x", int(maxProviderResponseBytes)))
	if raw, err := readProviderBody(exact); err != nil || int64(len(raw)) != maxProviderResponseBytes {
		t.Fatalf("exact limit rejected: len=%d err=%v", len(raw), err)
	}
	if _, err := readProviderBody(strings.NewReader(strings.Repeat("x", int(maxProviderResponseBytes)+1))); err == nil || err.Error() != "threatintel response exceeds limit" {
		t.Fatalf("oversized response not rejected synthetically: %v", err)
	}
	const secret = "sensitive-provider-reader-error-sentinel"
	if _, err := readProviderBody(failingReader{secret: secret}); err == nil || err.Error() != "threatintel response read failed" || strings.Contains(err.Error(), secret) {
		t.Fatalf("unsafe reader error: %v", err)
	}
}

func TestAbuseIPDBRejectsValidJSONWithOversizedWhitespaceTail(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, `{"data":{"abuseConfidenceScore":88,"countryCode":"RU"}}`)
		_, _ = io.WriteString(w, strings.Repeat(" ", int(maxProviderResponseBytes)))
	}))
	defer ts.Close()

	p := NewAbuseIPDB("test-key", ts.Client())
	p.endpoint = ts.URL
	if _, _, err := p.Lookup(context.Background(), routableTestIP()); err == nil || err.Error() != "threatintel response exceeds limit" {
		t.Fatalf("oversized valid-prefix response accepted: %v", err)
	}
}

func TestScoreBoundsProviderAssessmentMetadata(t *testing.T) {
	categories := make([]string, maxAssessmentCategories*8)
	for i := range categories {
		categories[i] = " Category/" + strings.Repeat("X", maxCategoryBytes*4)
	}
	fp := &fakeProvider{
		name: "bounded",
		assess: Assessment{
			Score:      999,
			Categories: categories,
			Country:    "country-control\n" + strings.Repeat("Y", 1024),
		},
		ok: true,
	}
	v, ok := NewService(time.Hour, nil, fp).Score(context.Background(), "45.9.148.99")
	if !ok || v.Score != 100 || v.Country != "" || len(v.Categories) > maxAssessmentCategories {
		t.Fatalf("provider metadata not bounded: %+v", v)
	}
	for _, category := range v.Categories {
		if len(category) == 0 || len(category) > maxCategoryBytes || strings.ContainsAny(category, "\r\n/") {
			t.Fatalf("unsafe category survived: %q", category)
		}
	}
}

func TestScoreNormalizesStoreVerdict(t *testing.T) {
	categories := make([]string, maxVerdictCategories*8)
	for i := range categories {
		categories[i] = " Store/Category/" + strings.Repeat("Z", maxCategoryBytes*4)
	}
	sources := make(map[string]int, maxVerdictSources*8)
	for i := 0; i < maxVerdictSources*8; i++ {
		sources["source-"+strconv.Itoa(i)+strings.Repeat("S", maxProviderNameBytes+32)] = 999
	}
	now := time.Unix(1_700_000_000, 0)
	st := &fakeStore{
		getFound:   true,
		getExpires: now.Add(time.Hour),
		getVerdict: Verdict{
			IP:         "10.0.0.1",
			Score:      999,
			Categories: categories,
			Sources:    sources,
			Country:    "invalid-country",
			Reserved:   true,
		},
	}
	s := NewService(time.Hour, nil, &fakeProvider{name: "unused"}).WithStore(st)
	s.now = func() time.Time { return now }
	v, ok := s.Score(context.Background(), "45.9.148.99")
	if !ok || v.IP != "45.9.148.99" || v.Score != 100 || v.Reserved || v.Country != "" {
		t.Fatalf("store verdict identity/scalars not normalized: %+v", v)
	}
	if len(v.Categories) > maxVerdictCategories || len(v.Sources) > maxVerdictSources {
		t.Fatalf("store verdict collections exceed caps: categories=%d sources=%d", len(v.Categories), len(v.Sources))
	}
	if len(v.Sources) != 0 {
		t.Fatalf("oversized nondeterministic source map must fail closed: %v", v.Sources)
	}
}

func routableTestIP() []byte {
	return []byte{45, 9, 148, 99}
}
