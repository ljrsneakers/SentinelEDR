package storage

import (
	"errors"
	"strings"
	"testing"
	"time"
)

func validAlertChannelPolicy() AlertChannelPolicy {
	created := time.Date(2026, 8, 11, 8, 0, 0, 0, time.UTC)
	return AlertChannelPolicy{
		ID: "11111111-1111-4111-8111-111111111111", Name: "值班群",
		Kind: AlertChannelTelegram, MinSeverity: "high", Enabled: true,
		Version:   1,
		CreatedAt: created, UpdatedAt: created.Add(time.Minute),
	}
}

func TestValidateAlertChannelPolicy(t *testing.T) {
	valid := validAlertChannelPolicy()
	exact := valid
	exact.Name = strings.Repeat("😀", MaxAlertChannelNameRunes)
	if len(exact.Name) != MaxAlertChannelNameBytes {
		t.Fatalf("exact bytes=%d", len(exact.Name))
	}
	if err := ValidateAlertChannelPolicy(exact); err != nil {
		t.Fatalf("exact boundary: %v", err)
	}

	tests := []struct {
		name   string
		mutate func(*AlertChannelPolicy)
	}{
		{"empty name", func(v *AlertChannelPolicy) { v.Name = "" }},
		{"too many runes", func(v *AlertChannelPolicy) { v.Name = strings.Repeat("😀", MaxAlertChannelNameRunes+1) }},
		{"invalid utf8", func(v *AlertChannelPolicy) { v.Name = string([]byte{0xff}) }},
		{"control", func(v *AlertChannelPolicy) { v.Name = "ops\nteam" }},
		{"edge whitespace", func(v *AlertChannelPolicy) { v.Name = " ops" }},
		{"bad id", func(v *AlertChannelPolicy) { v.ID = "policy-1" }},
		{"bad kind", func(v *AlertChannelPolicy) { v.Kind = "sms" }},
		{"bad severity", func(v *AlertChannelPolicy) { v.MinSeverity = "urgent" }},
		{"zero created", func(v *AlertChannelPolicy) { v.CreatedAt = time.Time{} }},
		{"bad updated", func(v *AlertChannelPolicy) { v.UpdatedAt = time.Date(10000, 1, 1, 0, 0, 0, 0, time.UTC) }},
		{"reversed time", func(v *AlertChannelPolicy) { v.UpdatedAt = v.CreatedAt.Add(-time.Second) }},
		{"zero version", func(v *AlertChannelPolicy) { v.Version = 0 }},
		{"large version", func(v *AlertChannelPolicy) { v.Version = MaxAlertPolicyVersion + 1 }},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			item := valid
			tt.mutate(&item)
			if err := ValidateAlertChannelPolicy(item); !errors.Is(err, ErrInvalidAlertChannelPolicyResult) {
				t.Fatalf("err=%v", err)
			}
		})
	}
}

func TestValidateAlertChannelPolicyList(t *testing.T) {
	telegram := validAlertChannelPolicy()
	webhook := telegram
	webhook.ID = "22222222-2222-4222-8222-222222222222"
	webhook.Kind = AlertChannelWebhook
	webhook.Name = "SOC Webhook"
	email := telegram
	email.ID = "33333333-3333-4333-8333-333333333333"
	email.Kind = AlertChannelEmail
	email.Name = "SOC Email"
	if err := ValidateAlertChannelPolicyList([]AlertChannelPolicy{telegram, webhook, email}); err != nil {
		t.Fatalf("valid list: %v", err)
	}

	tests := []struct {
		name  string
		items []AlertChannelPolicy
	}{
		{"duplicate kind", []AlertChannelPolicy{telegram, telegram}},
		{"fourth row", []AlertChannelPolicy{telegram, webhook, email, email}},
		{"bad second row", func() []AlertChannelPolicy {
			bad := webhook
			bad.Name = "\n"
			return []AlertChannelPolicy{telegram, bad}
		}()},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if err := ValidateAlertChannelPolicyList(tt.items); !errors.Is(err, ErrInvalidAlertChannelPolicyResult) {
				t.Fatalf("err=%v", err)
			}
		})
	}
}

func TestValidateAlertChannelPolicyInputAndBinding(t *testing.T) {
	policy := validAlertChannelPolicy()
	input := AlertChannelPolicyInput{
		Name: policy.Name, Kind: policy.Kind, MinSeverity: policy.MinSeverity, Enabled: policy.Enabled,
		ExpectedVersion: 0,
	}
	if err := ValidateAlertChannelPolicyForInput(policy, input); err != nil {
		t.Fatalf("valid binding: %v", err)
	}
	input.Enabled = !input.Enabled
	if err := ValidateAlertChannelPolicyForInput(policy, input); !errors.Is(err, ErrInvalidAlertChannelPolicyResult) {
		t.Fatalf("mismatched binding err=%v", err)
	}
}

func TestCloneAlertChannelPolicies(t *testing.T) {
	original := []AlertChannelPolicy{validAlertChannelPolicy()}
	cloned := CloneAlertChannelPolicies(original)
	original[0].Name = "mutated"
	if cloned[0].Name != "值班群" {
		t.Fatalf("clone changed: %+v", cloned)
	}
}
