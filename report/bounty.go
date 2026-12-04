package report

import (
	"fmt"
	"regexp"
	"strings"
	"time"

	"larva/db"
)

// Bug-bounty & Strix-style submission Markdown renderer:
// Produces structured, triage-ready vulnerability writeups with CWE mapping,
// CVSS v3.1 vector/score, proof strength, reproducible curl PoCs synthesized
// from captured MITM traffic, and remediation guidance.

var cvssVectorPattern = regexp.MustCompile(`CVSS:3\.[01]/[A-Za-z0-9:/._-]+`)

// estimateCVSS returns a CVSS v3.1 vector and score hint: if the finding report
// or summary already specifies a CVSS vector, it preserves it verbatim;
// otherwise it provides a clear baseline estimate tagged as estimated.
func estimateCVSS(f *db.DBFinding) (score, vector string, estimated bool) {
	for _, text := range []string{f.Report, f.Summary, f.Evidence} {
		if m := cvssVectorPattern.FindString(text); m != "" {
			return "", m, false
		}
	}
	switch strings.ToLower(strings.TrimSpace(f.Severity)) {
	case "critical":
		return "9.8", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", true
	case "high":
		return "8.1", "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N", true
	case "medium":
		return "5.4", "CVSS:3.1/AV:N/AC:L/PR:L/UI:R/S:C/C:L/I:L/A:N", true
	case "low":
		return "3.1", "CVSS:3.1/AV:N/AC:H/PR:L/UI:N/S:U/C:L/I:N/A:N", true
	default:
		return "0.0", "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:N/I:N/A:N", true
	}
}

func shellSingleQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

var skipCurlHeaders = map[string]bool{
	"host":              true,
	"content-length":    true,
	"connection":        true,
	"accept-encoding":   true,
	"transfer-encoding": true,
	"proxy-connection":  true,
}

// BuildCurlPoC turns a captured HTTP traffic snapshot into a safe, copy-paste
// curl command using its method, URL, and recorded request headers.
func BuildCurlPoC(snap db.TrafficEvidenceSnapshot) string {
	url := strings.TrimSpace(snap.URL)
	if url == "" {
		return ""
	}
	method := strings.ToUpper(strings.TrimSpace(snap.Method))
	if method == "" {
		method = "GET"
	}

	var parts []string
	parts = append(parts, "curl -i -s -k")
	if method != "GET" {
		parts = append(parts, "-X "+shellSingleQuote(method))
	}

	if head := strings.TrimSpace(snap.ReqHead); head != "" {
		lines := strings.Split(strings.ReplaceAll(head, "\r\n", "\n"), "\n")
		for i, line := range lines {
			if i == 0 {
				continue // skip HTTP request line (METHOD /path HTTP/1.1)
			}
			line = strings.TrimSpace(line)
			if line == "" {
				break
			}
			k, v, ok := strings.Cut(line, ":")
			if !ok {
				continue
			}
			kLower := strings.ToLower(strings.TrimSpace(k))
			if skipCurlHeaders[kLower] {
				continue
			}
			parts = append(parts, "-H "+shellSingleQuote(strings.TrimSpace(k)+": "+strings.TrimSpace(v)))
		}
	}

	if snap.ReqLen > 0 && method != "GET" && method != "HEAD" {
		parts = append(parts, "--data-raw '<REQUEST_BODY_FROM_CAPTURED_TRAFFIC>'")
	}
	parts = append(parts, shellSingleQuote(url))
	return strings.Join(parts, " \\\n  ")
}

// FindingsBountyMarkdown renders findings in a bug-bounty / pentest triage
// submission format (HackerOne / Bugcrowd / Intigriti compatible).
func FindingsBountyMarkdown(fs []*db.DBFinding, generatedAt time.Time) string {
	items := append([]*db.DBFinding(nil), fs...)
	sortFindingsForExport(items)

	var b strings.Builder
	b.WriteString("# LARVA Vulnerability Submission Pack\n\n")
	fmt.Fprintf(&b, "- **Generated at**: %s\n", generatedAt.UTC().Format(time.RFC3339))
	fmt.Fprintf(&b, "- **Total findings**: %d\n\n", len(items))

	if len(items) == 0 {
		b.WriteString("_No matching vulnerabilities._\n")
		return b.String()
	}

	for i, f := range items {
		sev := strings.ToUpper(nz(f.Severity, "info"))
		cwe := InferCWE(f.VulnClass, f.Name)
		score, vector, estimated := estimateCVSS(f)
		q := qualityFromDBFinding(f)

		fmt.Fprintf(&b, "## %d. [%s] %s\n\n", i+1, sev, findingTitle(f))
		b.WriteString("### Metadata\n\n")
		fmt.Fprintf(&b, "- **Finding ID**: `#%d`\n", f.ID)
		fmt.Fprintf(&b, "- **Severity**: %s\n", sev)
		if cwe != "" {
			fmt.Fprintf(&b, "- **Weakness (CWE)**: %s\n", cwe)
		}
		if f.VulnClass != "" {
			fmt.Fprintf(&b, "- **Vulnerability Class**: %s\n", f.VulnClass)
		}
		if estimated {
			fmt.Fprintf(&b, "- **CVSS v3.1 (estimated baseline)**: `%s` (%s — verify before final submission)\n", score, vector)
		} else {
			fmt.Fprintf(&b, "- **CVSS v3.1**: `%s`\n", vector)
		}
		fmt.Fprintf(&b, "- **Triage Status**: %s · **Report State**: %s\n", nz(f.Status, "pending"), nz(f.ReportState, "none"))
		if desc := strings.TrimSpace(f.TaskDescription); desc != "" {
			fmt.Fprintf(&b, "- **Engagement / Task**: %s\n", desc)
		}
		if pb := primaryTrafficBinding(f); pb != nil {
			fmt.Fprintf(&b, "- **Affected Endpoint**: `%s %s` (HTTP %d)\n", pb.Snapshot.Method, pb.Snapshot.URL, pb.Snapshot.Status)
		}
		b.WriteString("\n")
		b.WriteString(qualityBullets(q, false))

		b.WriteString("### Summary\n\n")
		fmt.Fprintf(&b, "%s\n\n", nz(f.Summary, "_No summary provided._"))

		b.WriteString("### Steps to Reproduce & Proof of Concept\n\n")
		if pb := primaryTrafficBinding(f); pb != nil {
			if curlCmd := BuildCurlPoC(pb.Snapshot); curlCmd != "" {
				fmt.Fprintf(&b, "**Reproducible `curl` (from Evidence #%d · %s):**\n\n```bash\n%s\n```\n\n", pb.ID, pb.Role, curlCmd)
			}
		}
		if e := strings.TrimSpace(f.Evidence); e != "" {
			fmt.Fprintf(&b, "**Observed Proof / Evidence:**\n\n```\n%s\n```\n\n", e)
		} else if primaryTrafficBinding(f) == nil {
			b.WriteString("_Attach captured HTTP traffic or PoC script before submission._\n\n")
		}

		if nar := qualityNarrative(q); nar != "" {
			b.WriteString("### Verification & Confidence Notes\n\n")
			b.WriteString(nar)
		}

		if rep := strings.TrimSpace(f.Report); rep != "" {
			b.WriteString("### Technical Analysis & Remediation\n\n")
			b.WriteString(rep)
			b.WriteString("\n\n")
		}

		b.WriteString(findingTrafficMarkdown(f, false))
		b.WriteString("---\n\n")
	}
	return b.String()
}
