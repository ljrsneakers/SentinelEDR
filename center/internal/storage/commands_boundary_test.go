package storage

import (
	"errors"
	"math"
	"strings"
	"testing"
	"time"
)

func validCommandView() CommandView {
	created := time.Date(2026, 8, 17, 10, 0, 0, 0, time.UTC)
	delivered := created.Add(time.Minute)
	acked := delivered.Add(time.Minute)
	return CommandView{
		ID:            "11111111-1111-1111-1111-111111111111",
		AgentID:       "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa",
		Action:        CmdBlockIP,
		IP:            "45.9.148.99",
		Reason:        strings.Repeat("r", MaxCommandReasonBytes),
		Status:        CmdAcked,
		TTLSec:        math.MaxInt32,
		SourceFinding: "33333333-3333-3333-3333-333333333333",
		Detail:        strings.Repeat("d", MaxCommandDetailBytes),
		CreatedAt:     created,
		DeliveredAt:   &delivered,
		AckedAt:       &acked,
	}
}

func validCommandRow() CommandRow {
	return CommandRow{
		OrgID:         "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa",
		AgentID:       "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb",
		Action:        CmdBlockIP,
		IP:            "45.9.148.99",
		Reason:        strings.Repeat("r", MaxCommandReasonBytes),
		TTLSec:        math.MaxInt32,
		SourceFinding: "cccccccc-cccc-cccc-cccc-cccccccccccc",
	}
}

func validPendingCommand() Command {
	return Command{
		ID:         "11111111-1111-1111-1111-111111111111",
		Action:     CmdBlockIP,
		IP:         "45.9.148.99",
		Reason:     strings.Repeat("r", MaxCommandReasonBytes),
		TTLSec:     math.MaxInt32,
		EnqueueSeq: 1,
		CreatedAt:  time.Date(2026, 8, 18, 10, 0, 0, 0, time.UTC),
	}
}

func TestValidateCommandRowAndEnqueueResult(t *testing.T) {
	if err := ValidateCommandRow(validCommandRow()); err != nil {
		t.Fatalf("valid command row: %v", err)
	}
	withoutFinding := validCommandRow()
	withoutFinding.SourceFinding = ""
	withoutFinding.Reason = ""
	withoutFinding.Action = CmdUnblockIP
	withoutFinding.ActorUserID = "dddddddd-dddd-dddd-dddd-dddddddddddd"
	if err := ValidateCommandRow(withoutFinding); err != nil {
		t.Fatalf("valid optional fields: %v", err)
	}

	tests := []struct {
		name   string
		mutate func(*CommandRow)
	}{
		{"org id", func(v *CommandRow) { v.OrgID = strings.ToUpper(v.OrgID) }},
		{"agent id", func(v *CommandRow) { v.AgentID = "agent" }},
		{"actor id", func(v *CommandRow) { v.ActorUserID = "actor" }},
		{"finding id", func(v *CommandRow) { v.SourceFinding = "finding" }},
		{"action", func(v *CommandRow) { v.Action = "reboot" }},
		{"empty ip", func(v *CommandRow) { v.IP = "" }},
		{"non canonical ip", func(v *CommandRow) { v.IP = "2001:0db8::1" }},
		{"zoned ip", func(v *CommandRow) { v.IP = "fe80::1%eth0" }},
		{"reason over", func(v *CommandRow) { v.Reason = strings.Repeat("r", MaxCommandReasonBytes+1) }},
		{"reason invalid utf8", func(v *CommandRow) { v.Reason = string([]byte{0xff}) }},
		{"reason tab", func(v *CommandRow) { v.Reason = "bad\treason" }},
		{"reason unicode control", func(v *CommandRow) { v.Reason = "bad\u0085reason" }},
		{"negative ttl", func(v *CommandRow) { v.TTLSec = -1 }},
		{"ttl overflow", func(v *CommandRow) { v.TTLSec = int64ToInt(t, int64(math.MaxInt32)+1) }},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			row := validCommandRow()
			tc.mutate(&row)
			if err := ValidateCommandRow(row); !errors.Is(err, ErrInvalidCommandRow) {
				t.Fatalf("error=%v, want ErrInvalidCommandRow", err)
			}
		})
	}

	for _, id := range []string{"", "dddddddd-dddd-dddd-dddd-dddddddddddd"} {
		if err := ValidateCommandEnqueueResult(id); err != nil {
			t.Fatalf("valid enqueue id %q: %v", id, err)
		}
	}
	for _, id := range []string{"bad", "DDDDDDDD-DDDD-DDDD-DDDD-DDDDDDDDDDDD"} {
		if err := ValidateCommandEnqueueResult(id); !errors.Is(err, ErrInvalidCommandEnqueueResult) {
			t.Fatalf("enqueue id %q error=%v", id, err)
		}
	}
}

func TestValidatePendingCommandBatch(t *testing.T) {
	if err := ValidatePendingCommandBatch(nil, MaxPendingCommands); err != nil {
		t.Fatalf("empty batch: %v", err)
	}
	valid := validPendingCommand()
	valid.ID = strings.ToUpper(valid.ID)
	if err := ValidatePendingCommandBatch([]Command{valid}, 1); err != nil {
		t.Fatalf("uppercase UUID compatibility: %v", err)
	}

	for _, limit := range []int{-1, 0, MaxPendingCommands + 1} {
		if err := ValidatePendingCommandBatch(nil, limit); !errors.Is(err, ErrInvalidPendingCommands) {
			t.Fatalf("limit %d error=%v", limit, err)
		}
	}
	if err := validatePendingCommandsRequest("AAAAAAAA-AAAA-AAAA-AAAA-AAAAAAAAAAAA", 1); !errors.Is(err, ErrInvalidPendingCommands) {
		t.Fatalf("uppercase agent request error=%v", err)
	}
	if err := validatePendingCommandsRequest(validCommandRow().AgentID, MaxPendingCommands); err != nil {
		t.Fatalf("valid request: %v", err)
	}

	tests := []struct {
		name   string
		mutate func(*Command)
	}{
		{"id", func(v *Command) { v.ID = "command" }},
		{"action", func(v *Command) { v.Action = "reboot" }},
		{"ip", func(v *Command) { v.IP = "not-an-ip" }},
		{"non canonical ip", func(v *Command) { v.IP = "2001:0db8::1" }},
		{"zoned ip", func(v *Command) { v.IP = "fe80::1%eth0" }},
		{"reason over", func(v *Command) { v.Reason = strings.Repeat("r", MaxCommandReasonBytes+1) }},
		{"reason invalid utf8", func(v *Command) { v.Reason = string([]byte{0xff}) }},
		{"reason control", func(v *Command) { v.Reason = "bad\u0085reason" }},
		{"negative ttl", func(v *Command) { v.TTLSec = -1 }},
		{"ttl overflow", func(v *Command) { v.TTLSec = int64ToInt(t, int64(math.MaxInt32)+1) }},
		{"sequence", func(v *Command) { v.EnqueueSeq = 0 }},
		{"time", func(v *Command) { v.CreatedAt = time.Time{} }},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			command := validPendingCommand()
			tc.mutate(&command)
			if err := ValidatePendingCommandBatch([]Command{command}, 1); !errors.Is(err, ErrInvalidPendingCommands) {
				t.Fatalf("error=%v", err)
			}
		})
	}

	second := validPendingCommand()
	second.ID = "22222222-2222-2222-2222-222222222222"
	second.EnqueueSeq = 2
	if err := ValidatePendingCommandBatch([]Command{validPendingCommand(), second}, 2); err != nil {
		t.Fatalf("ordered batch: %v", err)
	}
	alias := second
	alias.ID = strings.ToUpper(validPendingCommand().ID)
	if err := ValidatePendingCommandBatch([]Command{validPendingCommand(), alias}, 2); !errors.Is(err, ErrInvalidPendingCommands) {
		t.Fatalf("alias error=%v", err)
	}
	reversed := second
	reversed.EnqueueSeq = 1
	if err := ValidatePendingCommandBatch([]Command{validPendingCommand(), reversed}, 2); !errors.Is(err, ErrInvalidPendingCommands) {
		t.Fatalf("reversed sequence error=%v", err)
	}
	if err := ValidatePendingCommandBatch([]Command{validPendingCommand(), second}, 1); !errors.Is(err, ErrInvalidPendingCommands) {
		t.Fatalf("over-limit page error=%v", err)
	}
}

func TestValidateCommandListAcceptsBoundaryAndControlCompatibility(t *testing.T) {
	item := validCommandView()
	item.Reason = "operator\nreason"
	if err := ValidateCommandList([]CommandView{item}, 1); err != nil {
		t.Fatalf("valid boundary: %v", err)
	}
}

func TestValidateCommandListRejectsMalformedRows(t *testing.T) {
	tests := []struct {
		name   string
		mutate func(*CommandView)
	}{
		{"id", func(v *CommandView) { v.ID = "COMMAND" }},
		{"agent id", func(v *CommandView) { v.AgentID = strings.ToUpper(v.AgentID) }},
		{"action", func(v *CommandView) { v.Action = "reboot" }},
		{"empty ip", func(v *CommandView) { v.IP = "" }},
		{"non canonical ip", func(v *CommandView) { v.IP = "2001:0db8::1" }},
		{"reason too long", func(v *CommandView) { v.Reason = strings.Repeat("r", MaxCommandReasonBytes+1) }},
		{"reason invalid utf8", func(v *CommandView) { v.Reason = string([]byte{0xff}) }},
		{"reason nul", func(v *CommandView) { v.Reason = "a\x00b" }},
		{"status", func(v *CommandView) { v.Status = "unknown" }},
		{"negative ttl", func(v *CommandView) { v.TTLSec = -1 }},
		{"ttl overflow", func(v *CommandView) { v.TTLSec = int64ToInt(t, int64(math.MaxInt32)+1) }},
		{"source finding", func(v *CommandView) { v.SourceFinding = "finding" }},
		{"detail too long", func(v *CommandView) { v.Detail = strings.Repeat("d", MaxCommandDetailBytes+1) }},
		{"created zero", func(v *CommandView) { v.CreatedAt = time.Time{} }},
		{"created unencodable", func(v *CommandView) { v.CreatedAt = time.Date(10000, 1, 1, 0, 0, 0, 0, time.UTC) }},
		{"delivered before created", func(v *CommandView) { x := v.CreatedAt.Add(-time.Second); v.DeliveredAt = &x }},
		{"acked before created", func(v *CommandView) { x := v.CreatedAt.Add(-time.Second); v.AckedAt = &x }},
		{"acked before delivered", func(v *CommandView) { x := v.CreatedAt.Add(30 * time.Second); v.AckedAt = &x }},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			item := validCommandView()
			tc.mutate(&item)
			if err := ValidateCommandList([]CommandView{item}, 1); !errors.Is(err, ErrInvalidCommandList) {
				t.Fatalf("error=%v", err)
			}
		})
	}
}

func TestValidateCommandListRejectsOversizedPageAndBadLaterRow(t *testing.T) {
	tooMany := make([]CommandView, MaxCommandLimit+1)
	for i := range tooMany {
		tooMany[i] = validCommandView()
	}
	if err := ValidateCommandList(tooMany, MaxCommandLimit); !errors.Is(err, ErrInvalidCommandList) {
		t.Fatalf("too many error=%v", err)
	}

	items := []CommandView{validCommandView(), validCommandView()}
	items[1].ID = "00000000-1111-1111-1111-111111111111"
	items[1].CreatedAt = items[0].CreatedAt.Add(-time.Second)
	items[1].Detail = strings.Repeat("d", MaxCommandDetailBytes+1)
	if err := ValidateCommandList(items, 2); !errors.Is(err, ErrInvalidCommandList) {
		t.Fatalf("bad later row error=%v", err)
	}
}

func TestValidateCommandListRequiresStableCompositeOrder(t *testing.T) {
	newer := validCommandView()
	newer.ID = "33333333-3333-3333-3333-333333333333"
	sameTimeLowerID := validCommandView()
	sameTimeLowerID.ID = "22222222-2222-2222-2222-222222222222"
	older := validCommandView()
	older.ID = "99999999-9999-9999-9999-999999999999"
	older.CreatedAt = newer.CreatedAt.Add(-time.Second)
	if err := ValidateCommandList([]CommandView{newer, sameTimeLowerID, older}, 3); err != nil {
		t.Fatalf("stable page: %v", err)
	}

	tests := []struct {
		name  string
		items []CommandView
	}{
		{"same timestamp ascending id", []CommandView{sameTimeLowerID, newer}},
		{"time ascending", []CommandView{older, newer}},
		{"duplicate tuple", []CommandView{newer, newer}},
		{"duplicate id at different time", []CommandView{newer, func() CommandView {
			item := newer
			item.CreatedAt = newer.CreatedAt.Add(-time.Second)
			return item
		}()}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if err := ValidateCommandList(tc.items, len(tc.items)); !errors.Is(err, ErrInvalidCommandList) {
				t.Fatalf("error=%v", err)
			}
		})
	}
}

func int64ToInt(t *testing.T, value int64) int {
	t.Helper()
	converted := int(value)
	if int64(converted) != value {
		t.Skip("platform int cannot represent the test value")
	}
	return converted
}
