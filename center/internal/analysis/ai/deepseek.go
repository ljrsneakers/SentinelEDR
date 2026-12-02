package ai

import "fmt"

// DeepSeek defaults. DeepSeek's API is OpenAI-compatible, so it reuses the same
// wire client as the local provider; only the hosted endpoint and model IDs
// differ. The base URL deliberately omits a version segment — DeepSeek appends
// /chat/completions to https://api.deepseek.com (the optional /v1 is unrelated
// to model version).
const (
	deepSeekEndpoint     = "https://api.deepseek.com"
	deepSeekDefaultModel = "deepseek-chat" // V3 general model; "deepseek-reasoner" (R1) for deeper analysis
)

// newDeepSeek configures the hosted DeepSeek chat API as an OpenAI-compatible
// provider. DeepSeek is the project's default AI backend precisely because it is
// inexpensive: a low per-call cost lets the pipeline escalate MORE webshell/FIM
// candidates to the model (finer-grained scanning) than a premium cloud backend
// would allow. Because it is a hosted endpoint (snippets leave the host) an API
// key is required and the Analyzer's Redactor still applies — secrets never
// leave in cleartext, only the attack payload the model needs to judge.
func newDeepSeek(cfg Config) (Provider, error) {
	if cfg.APIKey == "" {
		return nil, fmt.Errorf("deepseek provider requires an API key (set AI_API_KEY or DEEPSEEK_API_KEY)")
	}
	endpoint := cfg.Endpoint
	if endpoint == "" {
		endpoint = deepSeekEndpoint
	}
	endpoint, err := normalizeProviderEndpoint(endpoint)
	if err != nil {
		return nil, err
	}
	model := cfg.Model
	if model == "" {
		model = deepSeekDefaultModel
	}
	return newOpenAICompat("deepseek", endpoint, model, cfg), nil
}
