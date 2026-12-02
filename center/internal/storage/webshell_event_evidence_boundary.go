package storage

import "errors"

const (
	// MaxWebShellRuleIDs 是 20 个签名规则与 M3.39a 的 4 个 AST 污点规则之和（0107）。
	MaxWebShellRuleIDs       = 24
	MaxWebShellDecodedLayers = 3
)

var ErrInvalidWebShellEventEvidence = errors.New("invalid webshell event evidence")

var validWebShellRuleIDs = map[string]struct{}{
	"eval_user_input": {}, "cmd_exec_user_input": {}, "china_chopper": {},
	"dynamic_call_user_input": {}, "include_user_input": {}, "encoded_payload_exec": {},
	"preg_replace_eval": {}, "known_shell_marker": {}, "packed_payload": {},
	"eval_call": {}, "cmd_exec_call": {}, "backtick_exec": {}, "create_function": {},
	"drop_php_file": {}, "char_obfuscated_call": {}, "varvar_call": {},
	"variable_injection": {}, "raw_input_read": {}, "permissive_chmod": {},
	"silenced_errors": {},
	// M3.39a PHP AST 污点分析的固定规则 ID，与 Agent detect/webshell/ast.go 同步。
	"ast_tainted_eval": {}, "ast_tainted_command": {}, "ast_tainted_include": {},
	"ast_user_callable": {},
}

func ValidateWebShellEventEvidence(item WebShellEventEvidence) error {
	if !ValidEventAssetID(item.EventID) || !validFindingTime(item.CreatedAt) ||
		item.AttackType != "php_webshell" || !validFIMPath(item.FilePath) ||
		item.DecodedLayers < 0 || item.DecodedLayers > MaxWebShellDecodedLayers ||
		item.ScannedBytes < 1 || item.ScannedBytes > maxFIMSafeInteger ||
		item.MatchCount < 0 || item.MatchCount > MaxWebShellRuleIDs ||
		item.MatchCount != len(item.RuleIDs) || item.RuleIDs == nil {
		return ErrInvalidWebShellEventEvidence
	}
	seen := make(map[string]struct{}, len(item.RuleIDs))
	for _, rule := range item.RuleIDs {
		if _, ok := validWebShellRuleIDs[rule]; !ok {
			return ErrInvalidWebShellEventEvidence
		}
		if _, duplicate := seen[rule]; duplicate {
			return ErrInvalidWebShellEventEvidence
		}
		seen[rule] = struct{}{}
	}
	switch item.Kind {
	case WebShellEventKindSignature:
		if item.MatchCount == 0 {
			return ErrInvalidWebShellEventEvidence
		}
	case WebShellEventKindObfuscationOnly:
		if item.MatchCount != 0 || !item.Obfuscated {
			return ErrInvalidWebShellEventEvidence
		}
	default:
		return ErrInvalidWebShellEventEvidence
	}
	return nil
}
