package report

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"larva/db"
)

func TestFindingsSARIF(t *testing.T) {
	now := time.Date(2026, 12, 2, 18, 0, 0, 0, time.UTC)
	fs := []*db.DBFinding{
		{
			ID:                 42,
			VulnClass:          "sqli",
			Name:               "Boolean-based SQL Injection in /api/orders",
			Severity:           "critical",
			Status:             db.FindingConfirmed,
			VerificationStatus: "verified",
			PoELevel:           3,
			Summary:            "The id query parameter is concatenated into SQL.",
			Evidence:           "id=1' AND 1=1-- returns 200; AND 1=2-- returns empty",
			TrafficBindings: []db.FindingTrafficBinding{
				{
					ID:   7,
					Role: "proof",
					Snapshot: db.TrafficEvidenceSnapshot{
						Method: "GET",
						URL:    "https://target.example/api/orders?id=1'",
						Status: 500,
					},
				},
			},
		},
		{
			ID:        43,
			VulnClass: "cwe-639",
			Name:      "IDOR on invoice download",
			Severity:  "medium",
			Status:    db.FindingPending,
			Summary:   "Other tenant invoice downloadable.",
		},
	}

	raw := FindingsSARIF(fs, "v2.5.0", now)
	var doc sarifLog
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("invalid sarif json: %v\n%s", err, raw)
	}
	if doc.Version != "2.1.0" {
		t.Fatalf("version = %q, want 2.1.0", doc.Version)
	}
	if len(doc.Runs) != 1 || doc.Runs[0].Tool.Driver.Name != "LARVA" {
		t.Fatalf("unexpected tool driver: %+v", doc.Runs)
	}
	run := doc.Runs[0]
	if len(run.Results) != 2 {
		t.Fatalf("results = %d, want 2", len(run.Results))
	}
	if run.Results[0].RuleID != "LARVA/CWE-89" || run.Results[0].Level != "error" {
		t.Fatalf("first result = %+v", run.Results[0])
	}
	if run.Results[0].Locations[0].PhysicalLocation.ArtifactLocation.URI != "https://target.example/api/orders?id=1'" {
		t.Fatalf("unexpected uri: %+v", run.Results[0].Locations)
	}
	if run.Results[1].RuleID != "LARVA/CWE-639" || run.Results[1].Level != "warning" {
		t.Fatalf("second result = %+v", run.Results[1])
	}
}

func TestBuildCurlPoCAndBountyMarkdown(t *testing.T) {
	now := time.Date(2026, 12, 2, 18, 0, 0, 0, time.UTC)
	snap := db.TrafficEvidenceSnapshot{
		Method: "POST",
		URL:    "https://api.example.com/v1/profile?id=42",
		Status: 200,
		ReqLen: 27,
		ReqHead: "POST /v1/profile?id=42 HTTP/1.1\r\n" +
			"Host: api.example.com\r\n" +
			"Authorization: Bearer tok'en\r\n" +
			"Content-Type: application/json\r\n" +
			"Content-Length: 27\r\n",
	}
	cmd := BuildCurlPoC(snap)
	if !strings.Contains(cmd, "-X 'POST'") {
		t.Fatalf("missing POST method: %s", cmd)
	}
	if !strings.Contains(cmd, `-H 'Authorization: Bearer tok'\''en'`) {
		t.Fatalf("header quoting wrong: %s", cmd)
	}
	if strings.Contains(cmd, "Content-Length") || strings.Contains(cmd, "Host:") {
		t.Fatalf("hop-by-hop header should be skipped: %s", cmd)
	}
	if !strings.Contains(cmd, "--data-raw") {
		t.Fatalf("expected body placeholder when ReqLen > 0: %s", cmd)
	}

	md := FindingsBountyMarkdown([]*db.DBFinding{
		{
			ID:        10,
			VulnClass: "ssrf",
			Name:      "SSRF to cloud metadata",
			Severity:  "high",
			Summary:   "Webhook fetches 169.254.169.254.",
			Evidence:  "Returned IAM role credentials",
			TrafficBindings: []db.FindingTrafficBinding{
				{ID: 3, Role: "proof", Snapshot: snap},
			},
		},
	}, now)
	for _, want := range []string{"CWE-918", "CVSS:3.1/", "curl -i -s -k", "SSRF to cloud metadata"} {
		if !strings.Contains(md, want) {
			t.Fatalf("bounty markdown missing %q:\n%s", want, md)
		}
	}
}
