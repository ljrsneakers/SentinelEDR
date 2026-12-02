// evasion_test.go — regression locks for three eyoucms detection-evasion gaps
// closed in M4.421a: whitespace between a sink name and its "(" (containsCallAny),
// a trailing-dot upload filename (isPHPFile), and a preg_replace /e modifier
// written against a non-'/' delimiter (suspiciousPHPHead rule 2). Each test pairs
// the evasion that previously slipped through with a legitimate look-alike that
// must still be left alone, so a regression in either direction fails loudly.
package eyoucms

import "testing"

// TestContainsCallAny_WhitespaceBeforeParen locks finding B: PHP accepts a space
// (or tab/newline) between a call name and its "(", so `@eval ($_POST[x])` and
// `system (...)` are real calls a webshell hides behind. The pre-fix fixed-"eval("
// substring test missed them. A whitespaced look-alike whose name is only the tail
// of a longer identifier (`think_filesystem (...)`) must still NOT match.
func TestContainsCallAny_WhitespaceBeforeParen(t *testing.T) {
	// A single space, a tab, a newline, and multiple spaces between the sink name
	// and its "(" — every form PHP accepts and a webshell hides behind.
	mustMatch := []string{
		"@eval ($_post['cmd'])",
		"system\t($_get['c'])",
		"assert\n($p)",
		"passthru  ( $_post['x'] )",
	}
	for _, s := range mustMatch {
		if !containsCallAny(s, codeSinks) {
			t.Errorf("whitespace-before-paren call must match: %q", s)
		}
	}
	// system( only as the tail of filesystem, eval( only as the tail of retrieval,
	// and "eval" followed by a letter with no paren — none is a real sink call.
	mustNotMatch := []string{
		"think_filesystem ($_post['x'])",
		"data_retrieval ($y)",
		"$evaluated = 1;",
	}
	for _, s := range mustNotMatch {
		if containsCallAny(s, codeSinks) {
			t.Errorf("boundary/paren look-alike must NOT match: %q", s)
		}
	}
}

// TestSuspiciousPHPHead_WhitespaceSinkWebshell is the end-to-end lock for finding
// B: a request value flowing into a whitespaced sink is a live webshell and rule 4
// must fire, while a benign helper whose name merely ends in a sink must not.
func TestSuspiciousPHPHead_WhitespaceSinkWebshell(t *testing.T) {
	if ok, _ := suspiciousPHPHead("<?php @eval ($_POST['cmd']); ?>"); !ok {
		t.Error("`@eval ($_POST[..])` (space before paren) must fire as a webshell")
	}
	if ok, reason := suspiciousPHPHead("<?php function do_filesystem ($c){ return $_POST['d']; }"); ok {
		t.Errorf("do_filesystem ( )+$_POST wrongly flagged as %q", reason)
	}
}

// TestIsPHPFile_TrailingDotBypass locks finding D: a trailing dot (or dot+space)
// keeps a file's real PHP handler on Apache/mod_mime and on filesystems that drop
// the trailing dot, so "shell.php." is executable PHP. A non-PHP name with a
// trailing dot ("photo.jpg.") stays non-PHP, and ordinary names are unaffected.
func TestIsPHPFile_TrailingDotBypass(t *testing.T) {
	php := []string{"shell.php.", "shell.php. ", "x.PHP.", "a.phtml.", "b.php..."}
	for _, n := range php {
		if !isPHPFile(n) {
			t.Errorf("trailing-dot PHP name must be PHP: %q", n)
		}
	}
	notPHP := []string{"photo.jpg.", "readme.txt.", "archive.tar.gz.", "plain."}
	for _, n := range notPHP {
		if isPHPFile(n) {
			t.Errorf("trailing-dot non-PHP name must stay non-PHP: %q", n)
		}
	}
	if !isPHPFile("index.php") || isPHPFile("logo.png") {
		t.Error("ordinary name classification changed")
	}
}

// TestSuspiciousPHPHead_PregReplaceEvalDelimiters locks finding E: the /e modifier
// can trail any PHP regex delimiter, so preg_replace('#..#e', $_POST..) is an RCE
// backdoor a '/'-only test missed. The '/' form must still fire, and a legitimate
// preg_replace whose 'e' sits INSIDE the pattern (a char class, an /i modifier, or
// a sibling sprintf "%e") must NOT fire.
func TestSuspiciousPHPHead_PregReplaceEvalDelimiters(t *testing.T) {
	// The original '/' form plus the '#', '~' and '!' delimiter evasions (the last
	// with combined i,e modifiers).
	backdoors := []string{
		"<?php preg_replace('/.*/e', $_POST['x'], '');",
		"<?php preg_replace('#.*#e', $_POST['x'], '');",
		"<?php preg_replace('~.~e', $c, $s);",
		"<?php preg_replace('!x!ie', $c, $s);",
	}
	for _, s := range backdoors {
		if ok, _ := suspiciousPHPHead(s); !ok {
			t.Errorf("preg_replace /e backdoor must fire: %q", s)
		}
	}
	// 'e' inside a char class, no modifier at all, and a sibling sprintf "%e" (whose
	// '%' delimiter is deliberately excluded) beside a plain preg_replace.
	clean := []string{
		"<?php preg_replace('/[a-e]+/i', $x, $s);",
		"<?php preg_replace('#\\d+#', $x, $s);",
		"<?php $t = sprintf(\"%e\", $v); preg_replace('/a/', $y, $z);",
	}
	for _, s := range clean {
		if ok, reason := suspiciousPHPHead(s); ok {
			t.Errorf("clean preg_replace wrongly flagged as %q: %q", reason, s)
		}
	}
}
