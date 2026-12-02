package webshell

import (
	"reflect"
	"strings"
	"testing"
)

// hasRule reports whether a rule with the given id fired.
func hasRule(ms []Match, id string) bool {
	for _, m := range ms {
		if m.ID == id {
			return true
		}
	}
	return false
}

// TestClassicWebshellsFireCombos verifies that the canonical webshell one-liners
// trip the high-confidence source->sink combination rules.
func TestClassicWebshellsFireCombos(t *testing.T) {
	cases := []struct {
		name    string
		src     string
		present []string
		absent  []string
	}{
		{
			name:    "china chopper eval post",
			src:     `<?php @eval($_POST['x']);`,
			present: []string{"eval_user_input", "eval_call", "china_chopper"},
			absent:  []string{"cmd_exec_user_input"},
		},
		{
			name:    "system get",
			src:     `<?php system($_GET['cmd']);`,
			present: []string{"cmd_exec_user_input", "cmd_exec_call"},
			absent:  []string{"eval_user_input"},
		},
		{
			name:    "tainted variable then called",
			src:     `<?php $f=$_REQUEST['a']; $f();`,
			present: []string{"dynamic_call_user_input"},
			absent:  []string{"eval_user_input", "cmd_exec_user_input"},
		},
		{
			name:    "superglobal invoked directly",
			src:     `<?php $_GET['x']($_GET['y']);`,
			present: []string{"dynamic_call_user_input"},
			absent:  []string{"cmd_exec_user_input"},
		},
		{
			name:    "assert post",
			src:     `<?php assert($_POST['c']);`,
			present: []string{"eval_user_input", "eval_call", "china_chopper"},
		},
		{
			name:    "preg_replace /e modifier",
			src:     `<?php preg_replace('/.*/e', $_POST['x'], '');`,
			present: []string{"eval_user_input", "preg_replace_eval"},
		},
		{
			name:    "eval base64 payload",
			src:     `<?php eval(base64_decode($_POST['p']));`,
			present: []string{"eval_user_input", "encoded_payload_exec", "eval_call"},
		},
		{
			name:    "packed payload",
			src:     `<?php eval(gzinflate(base64_decode($_POST['p'])));`,
			present: []string{"encoded_payload_exec", "packed_payload"},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ms := scanContent([]byte(tc.src), 0)
			for _, id := range tc.present {
				if !hasRule(ms, id) {
					t.Errorf("expected rule %q to fire for %q; got %v", id, tc.src, ruleIDs(ms))
				}
			}
			for _, id := range tc.absent {
				if hasRule(ms, id) {
					t.Errorf("did not expect rule %q to fire for %q; got %v", id, tc.src, ruleIDs(ms))
				}
			}
		})
	}
}

// TestDangerousAloneNoCombo verifies that a dangerous function used without user
// input trips only the standalone rule, not the user-input combo.
func TestDangerousAloneNoCombo(t *testing.T) {
	cases := []struct {
		name    string
		src     string
		present []string
		absent  []string
	}{
		{
			name:    "eval on config variable",
			src:     `<?php eval($config);`,
			present: []string{"eval_call"},
			absent:  []string{"eval_user_input", "china_chopper"},
		},
		{
			name:    "system on internal variable",
			src:     `<?php system($cmd);`,
			present: []string{"cmd_exec_call"},
			absent:  []string{"cmd_exec_user_input"},
		},
		{
			name:    "create_function on internal input",
			src:     `<?php $fn = create_function('$a', 'return $a;');`,
			present: []string{"create_function"},
			absent:  []string{"eval_user_input"},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ms := scanContent([]byte(tc.src), 0)
			for _, id := range tc.present {
				if !hasRule(ms, id) {
					t.Errorf("expected rule %q to fire for %q; got %v", id, tc.src, ruleIDs(ms))
				}
			}
			for _, id := range tc.absent {
				if hasRule(ms, id) {
					t.Errorf("did not expect rule %q to fire for %q; got %v", id, tc.src, ruleIDs(ms))
				}
			}
		})
	}
}

// TestBenignPHPNoCombos verifies that ordinary CMS-style PHP does not trip any
// high-confidence combination rule (false-positive guard).
func TestBenignPHPNoCombos(t *testing.T) {
	combos := []string{
		"eval_user_input",
		"cmd_exec_user_input",
		"dynamic_call_user_input",
		"china_chopper",
		"include_user_input",
		"encoded_payload_exec",
	}
	cases := []struct {
		name string
		src  string
	}{
		{"wordpress title", `<?php $title = get_the_title(); echo esc_html($title);`},
		{"sanitised get input", `<?php $id = (int) $_GET['id']; $post = get_post($id); echo $post->post_title;`},
		{"array map closure", `<?php $out = array_map(function($x){ return $x * 2; }, $items);`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ms := scanContent([]byte(tc.src), 0)
			for _, id := range combos {
				if hasRule(ms, id) {
					t.Errorf("benign %q unexpectedly fired combo %q; got %v", tc.src, id, ruleIDs(ms))
				}
			}
		})
	}
}

// TestLayerStamped verifies the layer argument is copied onto every Match.
func TestLayerStamped(t *testing.T) {
	ms := scanContent([]byte(`<?php @eval($_POST['x']);`), 2)
	if len(ms) == 0 {
		t.Fatalf("expected matches to stamp layer onto")
	}
	for _, m := range ms {
		if m.Layer != 2 {
			t.Errorf("rule %q: Layer = %d, want 2", m.ID, m.Layer)
		}
	}
}

// TestEvidencePopulated verifies that firing rules attach non-empty metadata.
func TestEvidencePopulated(t *testing.T) {
	ms := scanContent([]byte(`<?php system($_GET['cmd']);`), 0)
	if len(ms) == 0 {
		t.Fatal("expected at least one match")
	}
	for _, m := range ms {
		if m.Evidence == "" {
			t.Errorf("rule %q produced empty evidence", m.ID)
		}
	}
}

func TestEvidenceNeverCopiesSourceBytes(t *testing.T) {
	secret := "SENTINEL_PRIVATE_DB_PASSWORD_9f8e7d"
	content := []byte("<?php @eval($_POST['" + secret + "']); // " + secret)
	ms := scanContent(content, 0)
	if len(ms) == 0 {
		t.Fatal("expected webshell matches")
	}
	for _, m := range ms {
		if strings.Contains(m.Evidence, secret) || strings.Contains(m.Evidence, "$_POST") {
			t.Fatalf("rule %q leaked source bytes in evidence %q", m.ID, m.Evidence)
		}
		if !strings.HasPrefix(m.Evidence, "signature ") && !strings.HasPrefix(m.Evidence, "php_ast ") {
			t.Fatalf("rule %q evidence = %q, want synthetic classifier metadata", m.ID, m.Evidence)
		}
	}
}

// TestDeterministic verifies that scanning identical input twice yields an
// identical slice in the same order.
func TestDeterministic(t *testing.T) {
	src := []byte(`<?php @eval($_POST['x']); system($_GET['c']); include($_GET['p']);`)
	a := scanContent(src, 1)
	b := scanContent(src, 1)
	if !reflect.DeepEqual(a, b) {
		t.Errorf("non-deterministic output:\n a = %v\n b = %v", a, b)
	}
}

// TestNoPanicOnGarbage verifies the scanner is safe on empty, non-PHP, and
// random binary input.
func TestNoPanicOnGarbage(t *testing.T) {
	binary := make([]byte, 0, 1024)
	for i := 0; i < 4; i++ {
		for b := 0; b < 256; b++ {
			binary = append(binary, byte(b))
		}
	}
	inputs := [][]byte{
		nil,
		{},
		[]byte("just some plain text, no php here"),
		[]byte("$_GET without any sink nearby and no eval token"),
		binary,
	}
	for i, in := range inputs {
		// A panic here fails the test; we only assert it returns.
		ms := scanContent(in, 0)
		if len(in) == 0 && ms != nil {
			t.Errorf("input %d: empty content should return nil, got %v", i, ruleIDs(ms))
		}
	}
}

// ruleIDs is a small test helper for readable failure messages.
func ruleIDs(ms []Match) []string {
	ids := make([]string, len(ms))
	for i, m := range ms {
		ids[i] = m.ID
	}
	return ids
}
