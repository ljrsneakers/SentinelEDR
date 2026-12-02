package storage

import (
	"strings"
	"testing"
	"time"
)

func validChainForBoundary() Chain {
	started := time.Date(2026, 8, 5, 8, 0, 0, 0, time.UTC)
	last := started.Add(time.Hour)
	return Chain{
		ID:         "11111111-1111-4111-8111-111111111111",
		ServerID:   "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
		SiteID:     "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb",
		SrcIP:      "45.9.148.99",
		Title:      "attack chain",
		Stage:      "initial_access",
		TotalScore: 90,
		Severity:   "high",
		Status:     "open",
		EventCount: 1,
		StartedAt:  &started,
		LastAt:     &last,
		CreatedAt:  last,
	}
}

func validChainEventForBoundary(seq int) ChainEvent {
	return ChainEvent{
		Seq:          seq,
		FindingID:    "cccccccc-cccc-4ccc-8ccc-cccccccccccc",
		OccurredAt:   time.Date(2026, 8, 5, 8, seq, 0, 0, time.UTC),
		Tactic:       "execution",
		Action:       "webshell write",
		Description:  "suspicious php dropped",
		EntityBefore: map[string]string{"path": "/var/www/index.php"},
		EntityAfter:  map[string]string{"path": "/var/www/x.php"},
	}
}

func TestValidateChainListBoundaries(t *testing.T) {
	exact := validChainForBoundary()
	exact.Title = strings.Repeat("t", MaxChainTitleBytes)
	exact.Stage = strings.Repeat("a", MaxChainStageBytes)
	if err := ValidateChainList([]Chain{exact}, 1); err != nil {
		t.Fatalf("exact boundary: %v", err)
	}

	tests := []struct {
		name   string
		mutate func(*Chain)
	}{
		{name: "bad id", mutate: func(c *Chain) { c.ID = "chain-1" }},
		{name: "bad server", mutate: func(c *Chain) { c.ServerID = strings.ToUpper(c.ServerID) }},
		{name: "bad site", mutate: func(c *Chain) { c.SiteID = "site-1" }},
		{name: "noncanonical ip", mutate: func(c *Chain) { c.SrcIP = "2001:0db8::1" }},
		{name: "title over", mutate: func(c *Chain) { c.Title = strings.Repeat("t", MaxChainTitleBytes+1) }},
		{name: "invalid utf8", mutate: func(c *Chain) { c.Title = string([]byte{0xff}) }},
		{name: "bad stage", mutate: func(c *Chain) { c.Stage = "Initial Access" }},
		{name: "score negative", mutate: func(c *Chain) { c.TotalScore = -1 }},
		{name: "score over", mutate: func(c *Chain) { c.TotalScore = 101 }},
		{name: "bad severity", mutate: func(c *Chain) { c.Severity = "urgent" }},
		{name: "bad status", mutate: func(c *Chain) { c.Status = "closed" }},
		{name: "event count over", mutate: func(c *Chain) { c.EventCount = MaxChainTimelineEvents + 1 }},
		{name: "zero created", mutate: func(c *Chain) { c.CreatedAt = time.Time{} }},
		{name: "reverse range", mutate: func(c *Chain) {
			*c.StartedAt = c.LastAt.Add(time.Second)
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := validChainForBoundary()
			tt.mutate(&got)
			if err := ValidateChainList([]Chain{got}, 1); err != ErrInvalidChainResult {
				t.Fatalf("err = %v, want ErrInvalidChainResult", err)
			}
		})
	}
	if err := ValidateChainList([]Chain{validChainForBoundary(), validChainForBoundary()}, 1); err != ErrInvalidChainResult {
		t.Fatalf("over page err = %v", err)
	}
}

func TestValidateChainListStableOrder(t *testing.T) {
	base := time.Date(2026, 8, 5, 12, 0, 0, 0, time.UTC)
	chain := func(id string, created time.Time, last *time.Time) Chain {
		item := validChainForBoundary()
		item.ID = id
		item.CreatedAt = created
		item.LastAt = last
		return item
	}
	newer := base.Add(time.Hour)
	older := base.Add(-time.Hour)

	valid := []struct {
		name  string
		items []Chain
	}{
		{
			name: "last at descending",
			items: []Chain{
				chain("11111111-1111-4111-8111-111111111111", base, &newer),
				chain("22222222-2222-4222-8222-222222222222", base, &older),
			},
		},
		{
			name: "created at fallback",
			items: []Chain{
				chain("11111111-1111-4111-8111-111111111111", newer, nil),
				chain("22222222-2222-4222-8222-222222222222", older, nil),
			},
		},
		{
			name: "uuid descending tie breaker",
			items: []Chain{
				chain("22222222-2222-4222-8222-222222222222", base, nil),
				chain("11111111-1111-4111-8111-111111111111", base, nil),
			},
		},
	}
	for _, tt := range valid {
		t.Run(tt.name, func(t *testing.T) {
			if err := ValidateChainList(tt.items, len(tt.items)); err != nil {
				t.Fatalf("valid order rejected: %v", err)
			}
		})
	}

	invalid := []struct {
		name  string
		items []Chain
	}{
		{
			name: "activity ascending",
			items: []Chain{
				chain("22222222-2222-4222-8222-222222222222", older, nil),
				chain("11111111-1111-4111-8111-111111111111", newer, nil),
			},
		},
		{
			name: "uuid ascending in tie",
			items: []Chain{
				chain("11111111-1111-4111-8111-111111111111", base, nil),
				chain("22222222-2222-4222-8222-222222222222", base, nil),
			},
		},
		{
			name: "duplicate id across different activity",
			items: []Chain{
				chain("11111111-1111-4111-8111-111111111111", newer, nil),
				chain("11111111-1111-4111-8111-111111111111", older, nil),
			},
		},
	}
	for _, tt := range invalid {
		t.Run(tt.name, func(t *testing.T) {
			if err := ValidateChainList(tt.items, len(tt.items)); err != ErrInvalidChainResult {
				t.Fatalf("err=%v, want ErrInvalidChainResult", err)
			}
		})
	}
}

func TestValidateChainDetailBoundaries(t *testing.T) {
	head := validChainForBoundary()
	event := validChainEventForBoundary(1)
	event.Action = strings.Repeat("a", MaxChainActionBytes)
	event.Description = strings.Repeat("d", MaxChainDescriptionBytes)
	event.EntityBefore = map[string]string{strings.Repeat("k", MaxChainEntityKeyBytes): strings.Repeat("v", MaxChainEntityValueBytes)}
	detail := ChainDetail{Chain: head, Timeline: []ChainEvent{event}}
	if err := ValidateChainDetail(detail); err != nil {
		t.Fatalf("exact boundary: %v", err)
	}

	tests := []struct {
		name   string
		mutate func(*ChainDetail)
	}{
		{name: "nil timeline", mutate: func(d *ChainDetail) { d.Timeline = nil }},
		{name: "zero seq", mutate: func(d *ChainDetail) { d.Timeline[0].Seq = 0 }},
		{name: "bad finding", mutate: func(d *ChainDetail) { d.Timeline[0].FindingID = "finding" }},
		{name: "zero occurred", mutate: func(d *ChainDetail) { d.Timeline[0].OccurredAt = time.Time{} }},
		{name: "bad tactic", mutate: func(d *ChainDetail) { d.Timeline[0].Tactic = "Initial Access" }},
		{name: "empty action", mutate: func(d *ChainDetail) { d.Timeline[0].Action = "" }},
		{name: "action over", mutate: func(d *ChainDetail) { d.Timeline[0].Action = strings.Repeat("a", MaxChainActionBytes+1) }},
		{name: "description over", mutate: func(d *ChainDetail) { d.Timeline[0].Description = strings.Repeat("d", MaxChainDescriptionBytes+1) }},
		{name: "too many entities", mutate: func(d *ChainDetail) {
			d.Timeline[0].EntityAfter = make(map[string]string, MaxChainEntities+1)
			for i := 0; i <= MaxChainEntities; i++ {
				d.Timeline[0].EntityAfter[string(rune('a'+i))] = "v"
			}
		}},
		{name: "entity value over", mutate: func(d *ChainDetail) {
			d.Timeline[0].EntityAfter = map[string]string{"k": strings.Repeat("v", MaxChainEntityValueBytes+1)}
		}},
		{name: "entity json over", mutate: func(d *ChainDetail) {
			d.Timeline[0].EntityAfter = make(map[string]string, 17)
			for i := 0; i < 17; i++ {
				d.Timeline[0].EntityAfter[string(rune('a'+i))] = strings.Repeat("v", MaxChainEntityValueBytes)
			}
		}},
		{name: "duplicate seq", mutate: func(d *ChainDetail) {
			d.Timeline = append(d.Timeline, validChainEventForBoundary(1))
		}},
		{name: "descending seq", mutate: func(d *ChainDetail) {
			d.Timeline = append(d.Timeline, validChainEventForBoundary(2))
			d.Timeline[0].Seq = 3
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := ChainDetail{Chain: validChainForBoundary(), Timeline: []ChainEvent{validChainEventForBoundary(1)}}
			tt.mutate(&got)
			if err := ValidateChainDetail(got); err != ErrInvalidChainResult {
				t.Fatalf("err = %v, want ErrInvalidChainResult", err)
			}
		})
	}
}

func TestValidateChainDetailTimelineAndBatchCaps(t *testing.T) {
	head := validChainForBoundary()
	head.EventCount = MaxChainTimelineEvents
	timeline := make([]ChainEvent, MaxChainTimelineEvents)
	for i := range timeline {
		timeline[i] = validChainEventForBoundary(i + 1)
		timeline[i].FindingID = ""
		timeline[i].Description = ""
		timeline[i].EntityBefore = nil
		timeline[i].EntityAfter = nil
	}
	if err := ValidateChainDetail(ChainDetail{Chain: head, Timeline: timeline}); err != nil {
		t.Fatalf("4096 compact events: %v", err)
	}
	timeline = append(timeline, validChainEventForBoundary(MaxChainTimelineEvents+1))
	if err := ValidateChainDetail(ChainDetail{Chain: head, Timeline: timeline}); err != ErrInvalidChainResult {
		t.Fatalf("4097 events err = %v", err)
	}

	head.EventCount = 40
	large := make([]ChainEvent, 40)
	for i := range large {
		large[i] = validChainEventForBoundary(i + 1)
		large[i].Description = strings.Repeat("d", MaxChainDescriptionBytes)
	}
	if err := ValidateChainDetail(ChainDetail{Chain: head, Timeline: large}); err != ErrInvalidChainResult {
		t.Fatalf("over cumulative budget err = %v", err)
	}
}
