package report

import (
	"encoding/json"
	"fmt"
	"regexp"
	"strings"
	"time"

	"larva/db"
)

// SARIF 2.1.0 output for CI/CD, GitHub Code Scanning, GitLab, and DefectDojo.
// Follows the OASIS SARIF v2.1.0 schema with GitHub-compatible security-severity
// properties so critical/high findings can gate pipelines cleanly.

const (
	sarifSchema  = "https://json.schemastore.org/sarif-2.1.0.json"
	sarifVersion = "2.1.0"
)

type sarifLog struct {
	Schema  string     `json:"$schema"`
	Version string     `json:"version"`
	Runs    []sarifRun `json:"runs"`
}

type sarifRun struct {
	Tool        sarifTool         `json:"tool"`
	Invocations []sarifInvocation `json:"invocations,omitempty"`
	Results     []sarifResult     `json:"results"`
}

type sarifTool struct {
	Driver sarifDriver `json:"driver"`
}

type sarifDriver struct {
	Name           string      `json:"name"`
	Version        string      `json:"version,omitempty"`
	InformationURI string      `json:"informationUri,omitempty"`
	Rules          []sarifRule `json:"rules,omitempty"`
}

type sarifRule struct {
	ID               string           `json:"id"`
	Name             string           `json:"name,omitempty"`
	ShortDescription sarifMessage     `json:"shortDescription"`
	Properties       map[string]any   `json:"properties,omitempty"`
	DefaultConfig    *sarifDefaultCfg `json:"defaultConfiguration,omitempty"`
}

type sarifDefaultCfg struct {
	Level string `json:"level"`
}

type sarifInvocation struct {
	ExecutionSuccessful bool   `json:"executionSuccessful"`
	EndTimeUTC          string `json:"endTimeUtc,omitempty"`
}

type sarifResult struct {
	RuleID              string            `json:"ruleId"`
	Level               string            `json:"level"`
	Message             sarifMessage      `json:"message"`
	Locations           []sarifLocation   `json:"locations,omitempty"`
	PartialFingerprints map[string]string `json:"partialFingerprints,omitempty"`
	Properties          map[string]any    `json:"properties,omitempty"`
}

type sarifMessage struct {
	Text string `json:"text"`
}

type sarifLocation struct {
	PhysicalLocation sarifPhysicalLocation `json:"physicalLocation"`
}

type sarifPhysicalLocation struct {
	ArtifactLocation sarifArtifactLocation `json:"artifactLocation"`
}

type sarifArtifactLocation struct {
	URI string `json:"uri"`
}

var cwePattern = regexp.MustCompile(`(?i)\bCWE-(\d+)\b`)

// InferCWE normalizes an explicit CWE from VulnClass/Name or maps common
// vulnerability classes to their canonical CWE identifier.
func InferCWE(vulnClass, name string) string {
	for _, s := range []string{vulnClass, name} {
		if m := cwePattern.FindStringSubmatch(s); len(m) == 2 {
			return "CWE-" + m[1]
		}
	}
	lower := strings.ToLower(vulnClass + " " + name)
	switch {
	case strings.Contains(lower, "sqli"), strings.Contains(lower, "sql injection"):
		return "CWE-89"
	case strings.Contains(lower, "xss"), strings.Contains(lower, "cross-site scripting"):
		return "CWE-79"
	case strings.Contains(lower, "ssrf"), strings.Contains(lower, "server-side request forgery"):
		return "CWE-918"
	case strings.Contains(lower, "idor"), strings.Contains(lower, "bola"), strings.Contains(lower, "broken object level"):
		return "CWE-639"
	case strings.Contains(lower, "bfla"), strings.Contains(lower, "broken function level"), strings.Contains(lower, "access control"), strings.Contains(lower, "authorization"):
		return "CWE-285"
	case strings.Contains(lower, "rce"), strings.Contains(lower, "command injection"), strings.Contains(lower, "os command"):
		return "CWE-78"
	case strings.Contains(lower, "ssti"), strings.Contains(lower, "template injection"):
		return "CWE-1336"
	case strings.Contains(lower, "xxe"), strings.Contains(lower, "xml external entity"):
		return "CWE-611"
	case strings.Contains(lower, "path traversal"), strings.Contains(lower, "lfi"), strings.Contains(lower, "directory traversal"):
		return "CWE-22"
	case strings.Contains(lower, "csrf"), strings.Contains(lower, "cross-site request forgery"):
		return "CWE-352"
	case strings.Contains(lower, "open redirect"):
		return "CWE-601"
	case strings.Contains(lower, "deserialization"):
		return "CWE-502"
	case strings.Contains(lower, "jwt"), strings.Contains(lower, "authentication"), strings.Contains(lower, "auth bypass"):
		return "CWE-287"
	case strings.Contains(lower, "cors"):
		return "CWE-942"
	case strings.Contains(lower, "secret"), strings.Contains(lower, "credential"), strings.Contains(lower, "info leak"), strings.Contains(lower, "sensitive data"):
		return "CWE-200"
	default:
		return ""
	}
}

func sarifLevel(severity string) string {
	switch strings.ToLower(strings.TrimSpace(severity)) {
	case "critical", "high":
		return "error"
	case "medium":
		return "warning"
	default:
		return "note"
	}
}

func sarifSecuritySeverity(severity string) string {
	switch strings.ToLower(strings.TrimSpace(severity)) {
	case "critical":
		return "9.5"
	case "high":
		return "8.0"
	case "medium":
		return "5.5"
	case "low":
		return "3.0"
	default:
		return "1.0"
	}
}

func sarifRuleID(f *db.DBFinding) string {
	if cwe := InferCWE(f.VulnClass, f.Name); cwe != "" {
		return "LARVA/" + cwe
	}
	cls := strings.TrimSpace(f.VulnClass)
	if cls == "" {
		return "LARVA/FINDING"
	}
	norm := unsafeFilenameChars.ReplaceAllString(strings.ToUpper(cls), "_")
	norm = strings.Trim(norm, "_")
	if norm == "" {
		return "LARVA/FINDING"
	}
	return "LARVA/" + norm
}

func primaryTrafficBinding(f *db.DBFinding) *db.FindingTrafficBinding {
	for _, wantRole := range []string{"proof", "verification", "supporting", "baseline"} {
		for i := range f.TrafficBindings {
			if f.TrafficBindings[i].Role == wantRole && strings.TrimSpace(f.TrafficBindings[i].Snapshot.URL) != "" {
				return &f.TrafficBindings[i]
			}
		}
	}
	for i := range f.TrafficBindings {
		if strings.TrimSpace(f.TrafficBindings[i].Snapshot.URL) != "" {
			return &f.TrafficBindings[i]
		}
	}
	return nil
}

// FindingsSARIF renders a batch of findings as a SARIF 2.1.0 JSON document.
func FindingsSARIF(fs []*db.DBFinding, version string, generatedAt time.Time) []byte {
	items := append([]*db.DBFinding(nil), fs...)
	sortFindingsForExport(items)

	ruleIndex := map[string]int{}
	rules := make([]sarifRule, 0)
	results := make([]sarifResult, 0, len(items))

	for _, f := range items {
		ruleID := sarifRuleID(f)
		cwe := InferCWE(f.VulnClass, f.Name)
		level := sarifLevel(f.Severity)

		if _, exists := ruleIndex[ruleID]; !exists {
			tags := []string{"security"}
			if cwe != "" {
				tags = append(tags, "external/cwe/"+strings.ToLower(cwe))
			}
			ruleProps := map[string]any{
				"tags":              tags,
				"security-severity": sarifSecuritySeverity(f.Severity),
			}
			ruleIndex[ruleID] = len(rules)
			rules = append(rules, sarifRule{
				ID:               ruleID,
				Name:             nz(f.VulnClass, findingTitle(f)),
				ShortDescription: sarifMessage{Text: findingTitle(f)},
				DefaultConfig:    &sarifDefaultCfg{Level: level},
				Properties:       ruleProps,
			})
		}

		var msg strings.Builder
		fmt.Fprintf(&msg, "[%s] %s", strings.ToUpper(nz(f.Severity, "info")), findingTitle(f))
		if s := strings.TrimSpace(f.Summary); s != "" {
			fmt.Fprintf(&msg, ": %s", s)
		}

		uri := "larva://finding/" + fmt.Sprint(f.ID)
		if b := primaryTrafficBinding(f); b != nil {
			uri = b.Snapshot.URL
		}

		props := map[string]any{
			"finding_id":          f.ID,
			"severity":            nz(f.Severity, "info"),
			"status":              nz(f.Status, "pending"),
			"report_state":        nz(f.ReportState, "none"),
			"poe_level":           f.PoELevel,
			"verification_status": nz(f.VerificationStatus, "not_assessed"),
			"security-severity":   sarifSecuritySeverity(f.Severity),
		}
		if cwe != "" {
			props["cwe"] = cwe
		}
		if e := strings.TrimSpace(f.Evidence); e != "" {
			props["evidence"] = e
		}
		if desc := strings.TrimSpace(f.TaskDescription); desc != "" {
			props["task"] = desc
		}

		results = append(results, sarifResult{
			RuleID:  ruleID,
			Level:   level,
			Message: sarifMessage{Text: msg.String()},
			Locations: []sarifLocation{
				{
					PhysicalLocation: sarifPhysicalLocation{
						ArtifactLocation: sarifArtifactLocation{URI: uri},
					},
				},
			},
			PartialFingerprints: map[string]string{
				"larva/v1": fmt.Sprintf("%s|%s|%d", ruleID, uri, f.ID),
			},
			Properties: props,
		})
	}

	doc := sarifLog{
		Schema:  sarifSchema,
		Version: sarifVersion,
		Runs: []sarifRun{
			{
				Tool: sarifTool{
					Driver: sarifDriver{
						Name:    "LARVA",
						Version: nz(version, "dev"),
						Rules:   rules,
					},
				},
				Invocations: []sarifInvocation{
					{
						ExecutionSuccessful: true,
						EndTimeUTC:          generatedAt.UTC().Format(time.RFC3339),
					},
				},
				Results: results,
			},
		},
	}
	b, _ := json.MarshalIndent(doc, "", "  ")
	return append(b, '\n')
}
