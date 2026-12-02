package rules

import (
	"reflect"
	"testing"

	"github.com/sentineledr/center/internal/model"
)

func TestNormalizeAndValidate(t *testing.T) {
	got, err := NormalizeAndValidate(Input{
		Name: "  SSH escalation  ", Category: "SSH", Score: 85, Severity: "HIGH", Enabled: true,
		Conditions: Conditions{
			MinSourceScore:     60,
			SourceSeverities:   []string{"HIGH", "medium", "high"},
			RequiredEntityKeys: []string{"IP", "user"},
			DataEquals:         map[string]string{"attack_type": "ssh_bruteforce"},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if got.Name != "SSH escalation" || got.Category != "ssh" || got.Severity != "high" || got.Conditions.Schema != SchemaEventV1 {
		t.Fatalf("normalized input = %#v", got)
	}
	if !reflect.DeepEqual(got.Conditions.SourceSeverities, []string{"high", "medium"}) {
		t.Fatalf("source severities = %#v", got.Conditions.SourceSeverities)
	}
}

func TestNormalizeAndValidateRejectsUnsafeOrUnboundedInput(t *testing.T) {
	tests := []Input{
		{Name: "", Category: "ssh", Score: 50, Severity: "high"},
		{Name: "x", Category: "response", Score: 50, Severity: "high"},
		{Name: "x", Category: "ssh", Score: 101, Severity: "high"},
		{Name: "x", Category: "ssh", Score: 50, Severity: "urgent"},
		{Name: "x", Category: "ssh", Score: 50, Severity: "high", Conditions: Conditions{MinSourceScore: -1}},
		{Name: "x", Category: "ssh", Score: 50, Severity: "high", Conditions: Conditions{RequiredEntityKeys: []string{"password"}}},
		{Name: "x", Category: "ssh", Score: 50, Severity: "high", Conditions: Conditions{DataEquals: map[string]string{"bad key": "x"}}},
	}
	for i, input := range tests {
		if _, err := NormalizeAndValidate(input); err == nil {
			t.Fatalf("case %d unexpectedly accepted", i)
		}
	}
}

func TestMatchUsesANDAndStrictStringData(t *testing.T) {
	rule := Rule{
		Category: "ssh", Enabled: true,
		Conditions: Conditions{
			Schema: SchemaEventV1, MinSourceScore: 60, SourceSeverities: []string{"medium"},
			RequiredEntityKeys: []string{"ip"}, DataEquals: map[string]string{"attack_type": "ssh_bruteforce"},
		},
	}
	event := model.Event{
		Type: "ssh", Severity: "medium", Score: 70,
		Entities: map[string]string{"ip": "45.9.148.99"}, Data: map[string]any{"attack_type": "ssh_bruteforce"},
	}
	if !Match(rule, event) {
		t.Fatal("expected match")
	}
	event.Data["attack_type"] = 123
	if Match(rule, event) {
		t.Fatal("numeric data must not be coerced into a string match")
	}
}
