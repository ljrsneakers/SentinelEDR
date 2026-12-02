package storage

// recordings.go 纯函数(归一/夹取/时间线收束)的单元测试。这些逻辑不碰数据库,单独在此覆盖,
// 使 recordings_postgres_test.go 只需验 SQL 形状、把 timeline 写入参数用 AnyArg 匹配即可 ——
// 内容归一的正确性由本文件负责,职责清晰、失败定位精准。

import (
	"strings"
	"testing"
	"unicode/utf8"
)

func TestValidateRecordingTraceKeyFilter(t *testing.T) {
	tests := []struct {
		name  string
		value string
		ok    bool
	}{
		{name: "empty", value: "", ok: true},
		{name: "unicode", value: "trace-攻击链", ok: true},
		{name: "exact", value: strings.Repeat("t", MaxRecordingTraceKeyBytes), ok: true},
		{name: "multibyte_exact", value: strings.Repeat("攻", 341) + "x", ok: true},
		{name: "too_long", value: strings.Repeat("t", MaxRecordingTraceKeyBytes+1)},
		{name: "multibyte_too_long", value: strings.Repeat("攻", 342)},
		{name: "invalid_utf8", value: string([]byte{0xff})},
		{name: "nul", value: "trace\x00key"},
		{name: "cr", value: "trace\rkey"},
		{name: "lf", value: "trace\nkey"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := ValidateRecordingTraceKeyFilter(tt.value)
			if (err == nil) != tt.ok {
				t.Fatalf("ValidateRecordingTraceKeyFilter() error = %v, want ok=%v", err, tt.ok)
			}
		})
	}
}

func TestValidateRecordingSessionKindFilter(t *testing.T) {
	for _, value := range []string{"", "ssh_pty", "webshell", "reverse_shell", "other"} {
		if err := ValidateRecordingSessionKindFilter(value); err != nil {
			t.Errorf("ValidateRecordingSessionKindFilter(%q) = %v", value, err)
		}
	}
	for _, value := range []string{"SSH_PTY", "cron_shell", string([]byte{0xff}), "ssh_pty\n"} {
		if err := ValidateRecordingSessionKindFilter(value); err == nil {
			t.Errorf("ValidateRecordingSessionKindFilter(%q) = nil, want error", value)
		}
	}
}

func TestNormalizeSessionKind(t *testing.T) {
	cases := map[string]string{
		"ssh_pty":       "ssh_pty",
		"webshell":      "webshell",
		"reverse_shell": "reverse_shell",
		"other":         "other",
		"  ssh_pty  ":   "ssh_pty", // 去首尾空白后命中白名单
		"":              "other",   // 空 -> other
		"cron_shell":    "other",   // 未知类别 -> other(将来扩白名单即可)
		"SSH_PTY":       "other",   // 大小写敏感,非精确匹配一律 other
	}
	for in, want := range cases {
		if got := NormalizeSessionKind(in); got != want {
			t.Errorf("NormalizeSessionKind(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestNormalizeRecordingEventKind(t *testing.T) {
	cases := map[string]string{
		"exec":   "exec",
		"file":   "file",
		"net":    "net",
		"other":  "other",
		" net ":  "net",
		"":       "other",
		"keylog": "other",
		"NET":    "other",
	}
	for in, want := range cases {
		if got := NormalizeRecordingEventKind(in); got != want {
			t.Errorf("NormalizeRecordingEventKind(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestClampRecordingListLimit(t *testing.T) {
	cases := map[int]int{
		0:                         DefaultRecordingListLimit,
		-5:                        DefaultRecordingListLimit,
		20:                        20,
		MaxRecordingListLimit:     MaxRecordingListLimit,
		MaxRecordingListLimit + 1: MaxRecordingListLimit,
		999999:                    MaxRecordingListLimit,
	}
	for in, want := range cases {
		if got := ClampRecordingListLimit(in); got != want {
			t.Errorf("ClampRecordingListLimit(%d) = %d, want %d", in, got, want)
		}
	}
}

func TestSanitizeTimelineEmptyReturnsNil(t *testing.T) {
	if got := SanitizeTimeline(nil); got != nil {
		t.Errorf("SanitizeTimeline(nil) = %v, want nil", got)
	}
	if got := SanitizeTimeline([]RecordingEvent{}); got != nil {
		t.Errorf("SanitizeTimeline(empty) = %v, want nil", got)
	}
}

func TestSanitizeTimelineNormalizesKind(t *testing.T) {
	in := []RecordingEvent{
		{Kind: "exec", Detail: "ls"},
		{Kind: "keylog", Detail: "x"}, // 未知 -> other
		{Kind: "", Detail: "y"},       // 空 -> other
	}
	got := SanitizeTimeline(in)
	if len(got) != 3 {
		t.Fatalf("len = %d, want 3", len(got))
	}
	if got[0].Kind != "exec" || got[1].Kind != "other" || got[2].Kind != "other" {
		t.Errorf("kinds = %q/%q/%q, want exec/other/other", got[0].Kind, got[1].Kind, got[2].Kind)
	}
	// 入参不得被就地修改(SanitizeTimeline 返回全新切片)。
	if in[1].Kind != "keylog" {
		t.Errorf("input mutated: in[1].Kind = %q, want keylog", in[1].Kind)
	}
}

func TestSanitizeTimelineClampsCount(t *testing.T) {
	in := make([]RecordingEvent, MaxRecordingTimeline+50)
	for i := range in {
		in[i] = RecordingEvent{Kind: "exec", Detail: "x"}
	}
	got := SanitizeTimeline(in)
	if len(got) != MaxRecordingTimeline {
		t.Fatalf("len = %d, want %d (clamped)", len(got), MaxRecordingTimeline)
	}
}

func TestSanitizeTimelineTruncatesDetailRuneSafe(t *testing.T) {
	// 用 3 字节的多字节 rune 反复拼接,使 detail 字节数远超上限,验证:截断后不超上限、
	// 仍是合法 UTF-8(绝不切断一个 rune)。
	long := strings.Repeat("世", MaxRecordingDetail) // 3*MaxRecordingDetail 字节
	got := SanitizeTimeline([]RecordingEvent{{Kind: "exec", Detail: long}})
	if len(got) != 1 {
		t.Fatalf("len = %d, want 1", len(got))
	}
	d := got[0].Detail
	if len(d) > MaxRecordingDetail {
		t.Errorf("detail byte len = %d, want <= %d", len(d), MaxRecordingDetail)
	}
	if !utf8.ValidString(d) {
		t.Errorf("truncated detail is not valid UTF-8: %q", d)
	}
	// 短 detail 原样保留。
	short := SanitizeTimeline([]RecordingEvent{{Kind: "exec", Detail: "ls -la"}})
	if short[0].Detail != "ls -la" {
		t.Errorf("short detail = %q, want ls -la", short[0].Detail)
	}
}
