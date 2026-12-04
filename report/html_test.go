package report

import (
	"strings"
	"testing"
	"time"

	"larva/db"
)

func TestFindingsExecutiveHTMLAndEscaping(t *testing.T) {
	now := time.Date(2026, 12, 2, 20, 0, 0, 0, time.UTC)
	fs := []*db.DBFinding{
		{
			ID:                 99,
			VulnClass:          "xss",
			Name:               `Reflected XSS <script>alert(1)</script>`,
			Severity:           "high",
			Status:             db.FindingConfirmed,
			VerificationStatus: "verified",
			PoELevel:           3,
			Summary:            "Unsanitized query reflection.",
			Evidence:           `<img src=x onerror=alert(1)>`,
			TrafficBindings: []db.FindingTrafficBinding{
				{
					ID:   5,
					Role: "proof",
					Snapshot: db.TrafficEvidenceSnapshot{
						Method: "GET",
						URL:    "https://target.example/search?q=%3Cscript%3E",
						Status: 200,
					},
				},
			},
		},
	}

	out := string(FindingsExecutiveHTML(fs, now))
	if strings.Contains(out, "<script>alert(1)</script>") {
		t.Fatal("untrusted finding title was not HTML-escaped!")
	}
	if strings.Contains(out, "<img src=x onerror=alert(1)>") {
		t.Fatal("untrusted evidence was not HTML-escaped!")
	}
	for _, want := range []string{"LARVA Executive Security Assessment Report", "CWE-79", "Print / Save PDF", "curl -i -s -k", "&lt;script&gt;alert(1)&lt;/script&gt;"} {
		if !strings.Contains(out, want) {
			t.Fatalf("missing %q in executive HTML output", want)
		}
	}
}
