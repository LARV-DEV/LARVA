package agent

import (
	"strings"
	"testing"
)

func TestOperationalDoctrineBlockInjectedInAllRoles(t *testing.T) {
	t.Parallel()
	prompts := map[string]string{
		"worker":    workerSystem("", "", "/data", "/run"),
		"planner":   plannerSystem("goal", "/data", "/work"),
		"mainagent": mainAgentSystem("goal", "/data", "/work"),
		"chat":      chatSystem("auto", "/data", "/work"),
	}
	for role, body := range prompts {
		for _, want := range []string{
			operationalDoctrineHeader,
			"Check Skills & Tools FIRST",
			"web_search",
			"cve_intel.py",
		} {
			if !strings.Contains(body, want) {
				t.Errorf("%s system prompt missing %q", role, want)
			}
		}
	}
	if !strings.Contains(prompts["planner"], "Planner Routing Discipline") {
		t.Error("planner prompt missing planner-specific routing guidance")
	}
}
