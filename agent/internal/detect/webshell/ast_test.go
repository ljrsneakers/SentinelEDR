package webshell

import (
	"strings"
	"testing"
)

func astHas(ms []Match, id string) bool {
	for _, m := range ms {
		if m.ID == id {
			return true
		}
	}
	return false
}

func astMatch(ms []Match, id string) (Match, bool) {
	for _, m := range ms {
		if m.ID == id {
			return m, true
		}
	}
	return Match{}, false
}

func TestPHPASTTracksMultiHopCommandFlow(t *testing.T) {
	content := []byte(`<?php
        $first = $_POST['command'];
        $second = trim($first);
        $third = "prefix " . $second;
        system($third);
    ?>`)
	ms := scanPHPDataflow(content, 0)
	m, ok := astMatch(ms, "ast_tainted_command")
	if !ok {
		t.Fatalf("matches = %#v, want ast_tainted_command", ms)
	}
	if m.Weight != 95 || m.Layer != 0 {
		t.Fatalf("match = %#v, want weight=95 layer=0", m)
	}
	if !strings.Contains(m.Evidence, "source=request_post") || !strings.Contains(m.Evidence, "sink=system") {
		t.Fatalf("evidence = %q, want synthetic source/sink metadata", m.Evidence)
	}
	if strings.Contains(m.Evidence, "command") || strings.Contains(m.Evidence, "prefix") {
		t.Fatalf("evidence leaked source bytes: %q", m.Evidence)
	}
}

func TestPHPASTDoesNotPairIndependentSourceAndSink(t *testing.T) {
	content := []byte(`<?php
        $page = $_GET['page'];
        function maintenance() { system('/usr/bin/true'); }
    ?>`)
	ms := scanPHPDataflow(content, 0)
	if astHas(ms, "ast_tainted_command") {
		t.Fatalf("matches = %#v, independent source and constant sink must not form an AST flow", ms)
	}
}

func TestPHPASTFunctionScopesDoNotCrossContaminate(t *testing.T) {
	content := []byte(`<?php
        function read_request() { $value = $_REQUEST['v']; }
        function run_healthcheck() { system('/usr/bin/true'); }
    ?>`)
	ms := scanPHPDataflow(content, 0)
	if len(ms) != 0 {
		t.Fatalf("matches = %#v, separate function scopes must not share taint", ms)
	}
}

func TestPHPASTResolvesCallableAlias(t *testing.T) {
	content := []byte(`<?php
        $runner = 'system';
        $arg = filter_input(INPUT_GET, 'cmd');
        $runner($arg);
    ?>`)
	ms := scanPHPDataflow(content, 2)
	m, ok := astMatch(ms, "ast_tainted_command")
	if !ok {
		t.Fatalf("matches = %#v, want aliased command sink", ms)
	}
	if m.Layer != 2 || !strings.Contains(m.Evidence, "source=request_get") {
		t.Fatalf("match = %#v, want decoded layer and filter_input source", m)
	}
}

func TestPHPASTDecodedLayerLexesHeaderlessPayloadDespiteStrayOpenTag(t *testing.T) {
	// WS-C1: a decoded layer (layer > 0) is a headerless PHP fragment, so it is
	// lexed as PHP from byte 0. A stray "<?" inside a trailing string literal must
	// not flip the initial lex mode to HTML and skip the real source->sink flow
	// that precedes it. Before the fix, the whole-buffer bytes.Contains("<?")
	// scan set inPHP=false, the lexer skipped everything up to the "<?" inside
	// 'echo', and the filter_input->include flow was a total miss.
	content := []byte(`$p = filter_input(INPUT_GET, 'p'); include($p); echo '<?';`)
	m, ok := astMatch(scanPHPDataflow(content, 1), "ast_tainted_include")
	if !ok {
		t.Fatalf("decoded headerless payload with stray '<?' was not detected as ast_tainted_include")
	}
	if m.Layer != 1 || !strings.Contains(m.Evidence, "source=request_get") {
		t.Fatalf("match = %#v, want decoded layer=1 and request_get source", m)
	}
}

func TestPHPASTRawLayerKeepsHTMLFirstSemantics(t *testing.T) {
	// The layer-0 raw-file path is unchanged by the WS-C1 fix: a leading HTML
	// prologue is skipped and PHP begins at the first "<?php", so the flow after
	// the opening tag is still detected.
	content := []byte("<html><body>Welcome</body></html>\n" +
		"<?php $cmd = $_GET['c']; system($cmd); ?>")
	if !astHas(scanPHPDataflow(content, 0), "ast_tainted_command") {
		t.Fatalf("raw layer-0 flow after an HTML prologue must still be detected")
	}
}

func TestPHPASTResolvesConcatenatedCallable(t *testing.T) {
	content := []byte(`<?php
        $left = 'sys';
        $right = 'tem';
        $runner = $left . $right;
        $arg = $_GET['cmd'];
        $runner($arg);
    ?>`)
	ms := scanPHPDataflow(content, 0)
	if !astHas(ms, "ast_tainted_command") {
		t.Fatalf("matches = %#v, want concatenated command callable", ms)
	}
}

func TestPHPASTTracksArrayAndChainedAssignments(t *testing.T) {
	cases := []string{
		`<?php $data['cmd'] = $_POST['cmd']; system($data['cmd']); ?>`,
		`<?php $first = $second = $_REQUEST['cmd']; exec($first); ?>`,
		`<?php $payload = [$_COOKIE['cmd']]; passthru($payload[0]); ?>`,
	}
	for _, content := range cases {
		ms := scanPHPDataflow([]byte(content), 0)
		if !astHas(ms, "ast_tainted_command") {
			t.Errorf("content %q: matches = %#v, want ast_tainted_command", content, ms)
		}
	}
}

func TestPHPASTDoesNotTreatMethodNameAsBuiltinSink(t *testing.T) {
	content := []byte(`<?php $arg = $_GET['value']; $runner->exec($arg); Tool::system($arg); ?>`)
	ms := scanPHPDataflow(content, 0)
	if astHas(ms, "ast_tainted_command") {
		t.Fatalf("matches = %#v, object/static methods must not be classified as PHP built-ins", ms)
	}
}

func TestPHPASTDetectsUserControlledCallable(t *testing.T) {
	cases := []string{
		`<?php $fn = $_POST['fn']; $fn('id'); ?>`,
		`<?php $_GET['fn']('id'); ?>`,
		`<?php call_user_func($_COOKIE['fn'], 'id'); ?>`,
	}
	for _, content := range cases {
		ms := scanPHPDataflow([]byte(content), 0)
		if !astHas(ms, "ast_user_callable") {
			t.Errorf("content %q: matches = %#v, want ast_user_callable", content, ms)
		}
	}
}

func TestPHPASTTracksRawBodyIntoEval(t *testing.T) {
	content := []byte(`<?php $payload = file_get_contents('php://input'); assert($payload); ?>`)
	ms := scanPHPDataflow(content, 0)
	m, ok := astMatch(ms, "ast_tainted_eval")
	if !ok {
		t.Fatalf("matches = %#v, want ast_tainted_eval", ms)
	}
	if !strings.Contains(m.Evidence, "source=raw_body") || !strings.Contains(m.Evidence, "sink=assert") {
		t.Fatalf("evidence = %q, want raw_body/assert metadata", m.Evidence)
	}
}

func TestPHPASTTracksTaintedIncludeAndInterpolation(t *testing.T) {
	content := []byte(`<?php
        $name = $_GET['page'];
        $path = "pages/$name.php";
        require_once $path;
    ?>`)
	ms := scanPHPDataflow(content, 0)
	if !astHas(ms, "ast_tainted_include") {
		t.Fatalf("matches = %#v, want ast_tainted_include", ms)
	}
}

func TestPHPASTSafeReassignmentClearsTaint(t *testing.T) {
	content := []byte(`<?php $cmd = $_GET['cmd']; $cmd = '/usr/bin/true'; system($cmd); ?>`)
	ms := scanPHPDataflow(content, 0)
	if astHas(ms, "ast_tainted_command") {
		t.Fatalf("matches = %#v, safe reassignment must clear local taint", ms)
	}
}

func TestPHPASTIgnoresCommentsStringsAndHTML(t *testing.T) {
	content := []byte(`<script>system($_GET['x']);</script>
        <?php
        // system($_GET['comment']);
        /* eval($_POST['comment']); */
        $example = 'system($_GET["literal"])';
        echo $example;
        ?>`)
	ms := scanPHPDataflow(content, 0)
	if len(ms) != 0 {
		t.Fatalf("matches = %#v, comments, literals and non-PHP HTML must not execute", ms)
	}
}

func TestPHPASTBacktickInterpolation(t *testing.T) {
	content := []byte("<?php $cmd = $_REQUEST['c']; $out = `sh -c $cmd`; ?>")
	ms := scanPHPDataflow(content, 0)
	if !astHas(ms, "ast_tainted_command") {
		t.Fatalf("matches = %#v, want tainted backtick command", ms)
	}
}

func TestPHPASTHeredocInterpolationAndNowdocLiteral(t *testing.T) {
	heredoc := []byte("<?php $cmd = $_POST['c']; $script = <<<RUN\nsh -c $cmd\nRUN;\nsystem($script); ?>")
	if ms := scanPHPDataflow(heredoc, 0); !astHas(ms, "ast_tainted_command") {
		t.Fatalf("heredoc matches = %#v, want ast_tainted_command", ms)
	}

	nowdoc := []byte("<?php $doc = <<<'TXT'\n$_POST['not_interpolated']\nTXT;\nsystem($doc); ?>")
	if ms := scanPHPDataflow(nowdoc, 0); astHas(ms, "ast_tainted_command") {
		t.Fatalf("nowdoc matches = %#v, nowdoc content must remain literal", ms)
	}
}

func TestPHPASTTokenAndDepthBudgetsArePanicFree(t *testing.T) {
	var b strings.Builder
	b.WriteString("<?php ")
	for i := 0; i < astMaxTokens+1000; i++ {
		b.WriteString("$x[]=")
	}
	b.WriteString("$_POST['x']; system($x);")
	_ = scanPHPDataflow([]byte(b.String()), 0)

	deep := "<?php system(" + strings.Repeat("(", astMaxDepth+20) + "$_GET['x']" + strings.Repeat(")", astMaxDepth+20) + ");"
	_ = scanPHPDataflow([]byte(deep), 0)
}

func BenchmarkPHPASTBenign64KiB(b *testing.B) {
	src := []byte("<?php\n" + strings.Repeat("$value = trim('ordinary content');\n", 1800))
	b.ReportAllocs()
	b.SetBytes(int64(len(src)))
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = scanPHPDataflow(src, 0)
	}
}

func BenchmarkPHPASTMultiHopFlow(b *testing.B) {
	src := []byte(`<?php $a=$_POST['cmd']; $b=trim($a); $runner='sys'.'tem'; $runner($b); ?>`)
	b.ReportAllocs()
	b.SetBytes(int64(len(src)))
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = scanPHPDataflow(src, 0)
	}
}
