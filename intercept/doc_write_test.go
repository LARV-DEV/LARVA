package intercept

import (
	"regexp"
	"testing"

	"larva/db"
)

func TestEndpointRuleAllowsMarkdownReportWriteButBlocksScriptsAndHTTP(t *testing.T) {
	t.Parallel()
	r := compiledRule{
		InterceptRule: db.InterceptRule{
			Name:        "[built-in] Delete-style endpoint paths",
			MatchTarget: "tool_input",
			MatchType:   "regex",
			Action:      "deny",
		},
		re: regexp.MustCompile(`(?i)/(?:(?:delete|remove|unlink|erase|destroy)[-\w]*|del)(?:[/?#"'\s]|$)`),
	}
	// Markdown report mentioning /delete must NOT be falsely blocked.
	mdWrite := []byte(`{"file_path":"/app/data/tasks/9/report.md","content":"Tested GET /api/user/delete -> 403 Forbidden"}`)
	if ruleMatches(r, "Write", mdWrite) {
		t.Fatal("markdown report Write mentioning /delete should not be blocked by endpoint rule")
	}
	// Executable JS script calling /delete MUST still be blocked.
	jsWrite := []byte(`{"file_path":"/app/data/tasks/9/probe.js","content":"fetch('https://t/api/delete')"}`)
	if !ruleMatches(r, "Write", jsWrite) {
		t.Fatal("JS script Write targeting /delete must still be blocked")
	}
	// Bash curl calling /delete MUST still be blocked.
	bashCall := []byte(`{"command":"curl https://target.local/api/delete"}`)
	if !ruleMatches(r, "Bash", bashCall) {
		t.Fatal("Bash curl calling /delete must still be blocked")
	}
	// Sensitive path even with .txt must still be matched.
	etcWrite := []byte(`{"file_path":"/etc/notes.txt","content":"/delete"}`)
	if !ruleMatches(r, "Write", etcWrite) {
		t.Fatal("Write to /etc/*.txt must not bypass intercept rules")
	}
}
