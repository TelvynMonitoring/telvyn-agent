package scan

import "sort"

// ToolName e ToolVersion aparecem no SARIF e no cadastro do achado no Telvyn.
const (
	ToolName    = "telvyn-scan"
	ToolVersion = "0.1.2"
)

// SARIF monta um documento 2.1.0 REDUZIDO: regra, local e hash do trecho. Não inclui region.snippet, contextRegion nem o
// valor de segredo, e a mensagem do achado é a da regra (texto fixo), nunca o conteúdo da linha.
func SARIF(findings []Finding) map[string]any {
	type ruleEntry struct {
		id, message, cwe string
		severity         Severity
		secret           bool
	}
	seen := map[string]ruleEntry{}
	results := make([]map[string]any, 0, len(findings))
	for _, f := range findings {
		seen[f.RuleID] = ruleEntry{f.RuleID, f.Message, f.CWE, f.Severity, f.Secret}
		results = append(results, map[string]any{
			"ruleId":  f.RuleID,
			"level":   level(f.Severity),
			"message": map[string]any{"text": f.Message},
			"locations": []any{map[string]any{"physicalLocation": map[string]any{
				"artifactLocation": map[string]any{"uri": f.Path},
				"region":           map[string]any{"startLine": f.Line},
			}}},
			"partialFingerprints": map[string]any{snippetHashKey: f.SnippetHash},
		})
	}

	ids := make([]string, 0, len(seen))
	for id := range seen {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	rules := make([]map[string]any, 0, len(ids))
	for _, id := range ids {
		r := seen[id]
		tags := []string{}
		if r.cwe != "" {
			tags = append(tags, r.cwe)
		}
		if r.secret {
			tags = append(tags, "secret")
		}
		rules = append(rules, map[string]any{
			"id":               r.id,
			"shortDescription": map[string]any{"text": r.message},
			"properties":       map[string]any{"tags": tags, "security-severity": r.severity.SecuritySeverity()},
		})
	}

	return map[string]any{
		"version": "2.1.0",
		"runs": []any{map[string]any{
			"tool":    map[string]any{"driver": map[string]any{"name": ToolName, "version": ToolVersion, "rules": rules}},
			"results": results,
		}},
	}
}

func level(s Severity) string {
	switch s {
	case Critical, High:
		return "error"
	case Medium:
		return "warning"
	default:
		return "note"
	}
}
