package storage

import (
	"bytes"
	"testing"
)

func TestNextAlertOutboxKeyPhase(t *testing.T) {
	oldKey := bytes.Repeat([]byte{1}, AlertOutboxKeyIdentityBytes)
	newKey := bytes.Repeat([]byte{2}, AlertOutboxKeyIdentityBytes)
	tests := []struct {
		name                         string
		phase                        string
		databaseActive, databasePrev []byte
		active, previous             []byte
		want                         string
		ok                           bool
	}{
		{name: "steady active", phase: "active", databaseActive: oldKey, active: oldKey, want: "active", ok: true},
		{name: "prepare", phase: "active", databaseActive: oldKey, active: oldKey, previous: newKey, want: "prepared", ok: true},
		{name: "activate", phase: "prepared", databaseActive: oldKey, databasePrev: newKey, active: newKey, previous: oldKey, want: "activated", ok: true},
		{name: "steady activated", phase: "activated", databaseActive: newKey, databasePrev: oldKey, active: newKey, previous: oldKey, want: "activated", ok: true},
		{name: "rollback activate", phase: "activated", databaseActive: newKey, databasePrev: oldKey, active: oldKey, previous: newKey, want: "prepared", ok: true},
		{name: "finalize", phase: "activated", databaseActive: newKey, databasePrev: oldKey, active: newKey, want: "active", ok: true},
		{name: "skip prepare", phase: "active", databaseActive: oldKey, active: newKey, previous: oldKey},
		{name: "drop staged key", phase: "prepared", databaseActive: oldKey, databasePrev: newKey, active: oldKey},
		{name: "replace previous", phase: "prepared", databaseActive: oldKey, databasePrev: newKey, active: oldKey, previous: bytes.Repeat([]byte{3}, AlertOutboxKeyIdentityBytes)},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			got, ok := nextAlertOutboxKeyPhase(test.phase, test.databaseActive, test.databasePrev,
				test.active, test.previous)
			if got != test.want || ok != test.ok {
				t.Fatalf("nextAlertOutboxKeyPhase=(%q,%t), want (%q,%t)", got, ok, test.want, test.ok)
			}
		})
	}
}

func TestValidAlertOutboxKeyState(t *testing.T) {
	active := bytes.Repeat([]byte{1}, AlertOutboxKeyIdentityBytes)
	previous := bytes.Repeat([]byte{2}, AlertOutboxKeyIdentityBytes)
	if !validAlertOutboxKeyState("active", active, nil) ||
		!validAlertOutboxKeyState("prepared", active, previous) ||
		!validAlertOutboxKeyState("activated", active, previous) {
		t.Fatal("valid state rejected")
	}
	for _, test := range []struct {
		phase string
		prev  []byte
	}{
		{phase: "active", prev: previous},
		{phase: "prepared"},
		{phase: "activated"},
		{phase: "unknown", prev: previous},
	} {
		if validAlertOutboxKeyState(test.phase, active, test.prev) {
			t.Fatalf("invalid state accepted: phase=%q prev=%d", test.phase, len(test.prev))
		}
	}
}
