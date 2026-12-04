package report

import (
	"bytes"
	"html/template"
	"strings"
	"time"

	"larva/db"
)

// Executive HTML/Print-to-PDF report renderer:
// Self-contained single-file HTML (zero external network/CDN dependencies,
// XSS-safe via html/template auto-escaping) with severity KPI cards, visual
// distribution chart, summary table, CWE/CVSS badges, and reproducible curl PoCs.

type htmlFindingRow struct {
	Index     int
	ID        int64
	Severity  string
	SevLabel  string
	Title     string
	VulnClass string
	CWE       string
	CVSS      string
	Status    string
	VerStatus string
	PoELevel  int
	Task      string
	FoundAt   string
	Endpoint  string
	Summary   string
	CurlPoC   string
	Evidence  string
	Report    string
	CounterEv string
	Rationale string
}

type htmlSevBar struct {
	Key   string
	Label string
	Count int
	Pct   int
}

type htmlReportData struct {
	GeneratedAt string
	Total       int
	Counts      map[string]int
	Bars        []htmlSevBar
	Findings    []htmlFindingRow
}

var executiveHTMLTmpl = template.Must(template.New("larva-exec-report").Parse(`<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<title>LARVA Executive Security Report</title>
<style>
  :root {
    --bg: #f8fafc; --card: #ffffff; --ink: #0f172a; --muted: #475569; --border: #e2e8f0;
    --crit: #dc2626; --high: #ea580c; --med: #ca8a04; --low: #2563eb; --info: #64748b;
  }
  * { box-sizing: border-box; }
  body { margin: 0; font-family: ui-sans-serif, system-ui, -apple-system, Segoe UI, Roboto, sans-serif; background: var(--bg); color: var(--ink); line-height: 1.55; }
  .wrap { max-width: 1020px; margin: 0 auto; padding: 32px 24px 64px; }
  header { display: flex; justify-content: space-between; align-items: flex-start; gap: 16px; border-bottom: 2px solid var(--ink); padding-bottom: 16px; margin-bottom: 24px; }
  header h1 { margin: 0; font-size: 24px; letter-spacing: -0.02em; }
  header p { margin: 4px 0 0; color: var(--muted); font-size: 13px; }
  .print-btn { background: var(--ink); color: #fff; border: 0; border-radius: 6px; padding: 8px 14px; font-size: 13px; cursor: pointer; font-weight: 500; }
  .print-btn:hover { opacity: 0.9; }
  .kpi-grid { display: grid; grid-template-columns: repeat(5, 1fr); gap: 12px; margin-bottom: 20px; }
  .kpi { background: var(--card); border: 1px solid var(--border); border-radius: 10px; padding: 14px 16px; }
  .kpi .num { font-size: 26px; font-weight: 700; line-height: 1.1; }
  .kpi .lbl { font-size: 12px; color: var(--muted); margin-top: 4px; text-transform: uppercase; letter-spacing: 0.04em; }
  .kpi.critical .num { color: var(--crit); }
  .kpi.high .num { color: var(--high); }
  .kpi.medium .num { color: var(--med); }
  .kpi.low .num { color: var(--low); }
  .card { background: var(--card); border: 1px solid var(--border); border-radius: 10px; padding: 18px 20px; margin-bottom: 18px; page-break-inside: avoid; }
  .card h2 { margin: 0 0 12px; font-size: 16px; }
  .bar-row { display: flex; align-items: center; gap: 12px; margin: 8px 0; font-size: 13px; }
  .bar-lbl { width: 76px; font-weight: 600; }
  .bar-track { flex: 1; height: 10px; background: #e2e8f0; border-radius: 999px; overflow: hidden; }
  .bar-fill { height: 100%; border-radius: 999px; }
  .bar-fill.critical { background: var(--crit); }
  .bar-fill.high { background: var(--high); }
  .bar-fill.medium { background: var(--med); }
  .bar-fill.low { background: var(--low); }
  .bar-cnt { width: 42px; text-align: right; color: var(--muted); font-variant-numeric: tabular-nums; }
  table { width: 100%; border-collapse: collapse; font-size: 13px; }
  th, td { text-align: left; padding: 8px 10px; border-bottom: 1px solid var(--border); vertical-align: top; }
  th { color: var(--muted); font-weight: 600; font-size: 11px; text-transform: uppercase; letter-spacing: 0.04em; }
  .badge { display: inline-block; padding: 2px 8px; border-radius: 999px; font-size: 11px; font-weight: 600; text-transform: uppercase; }
  .badge.critical { background: #fee2e2; color: #991b1b; }
  .badge.high { background: #ffedd5; color: #9a3412; }
  .badge.medium { background: #fef9c3; color: #854d0e; }
  .badge.low { background: #dbeafe; color: #1e40af; }
  .badge.info { background: #f1f5f9; color: #334155; }
  .tag { display: inline-block; padding: 2px 7px; border-radius: 4px; background: #f1f5f9; color: #334155; font-family: ui-monospace, monospace; font-size: 11px; margin-right: 6px; }
  .meta { display: flex; flex-wrap: wrap; gap: 6px 14px; font-size: 12px; color: var(--muted); margin: 8px 0 12px; }
  pre { background: #0f172a; color: #e2e8f0; padding: 12px 14px; border-radius: 8px; overflow-x: auto; font-size: 12px; line-height: 1.45; white-space: pre-wrap; word-break: break-word; }
  .section-lbl { font-size: 12px; font-weight: 700; text-transform: uppercase; letter-spacing: 0.04em; color: var(--muted); margin: 14px 0 6px; }
  .prose { white-space: pre-wrap; word-break: break-word; font-size: 13.5px; margin: 0; }
  @media print {
    body { background: #fff; }
    .wrap { padding: 0; max-width: none; }
    .print-btn { display: none; }
    .card { break-inside: avoid; box-shadow: none; }
    pre { background: #f1f5f9; color: #0f172a; border: 1px solid #cbd5e1; }
  }
</style>
</head>
<body>
<div class="wrap">
  <header>
    <div>
      <h1>LARVA Executive Security Assessment Report</h1>
      <p>Generated {{.GeneratedAt}} · Total findings: {{.Total}}</p>
    </div>
    <button class="print-btn" onclick="window.print()">Print / Save PDF</button>
  </header>

  <section class="kpi-grid">
    <div class="kpi"><div class="num">{{.Total}}</div><div class="lbl">Total</div></div>
    <div class="kpi critical"><div class="num">{{index .Counts "critical"}}</div><div class="lbl">Critical</div></div>
    <div class="kpi high"><div class="num">{{index .Counts "high"}}</div><div class="lbl">High</div></div>
    <div class="kpi medium"><div class="num">{{index .Counts "medium"}}</div><div class="lbl">Medium</div></div>
    <div class="kpi low"><div class="num">{{index .Counts "low"}}</div><div class="lbl">Low</div></div>
  </section>

  <section class="card">
    <h2>Severity Distribution</h2>
    {{range .Bars}}
    <div class="bar-row">
      <div class="bar-lbl">{{.Label}}</div>
      <div class="bar-track"><div class="bar-fill {{.Key}}" style="width: {{.Pct}}%"></div></div>
      <div class="bar-cnt">{{.Count}}</div>
    </div>
    {{end}}
  </section>

  <section class="card">
    <h2>Findings Summary</h2>
    {{if eq .Total 0}}
      <p class="prose">No matching vulnerabilities were recorded.</p>
    {{else}}
      <table>
        <thead>
          <tr><th>#</th><th>Severity</th><th>Vulnerability</th><th>CWE / CVSS</th><th>Status</th><th>Proof</th></tr>
        </thead>
        <tbody>
          {{range .Findings}}
          <tr>
            <td>{{.Index}}</td>
            <td><span class="badge {{.Severity}}">{{.SevLabel}}</span></td>
            <td><strong>{{.Title}}</strong>{{if .Endpoint}}<div style="font-family:monospace;font-size:11px;color:#475569;margin-top:2px;">{{.Endpoint}}</div>{{end}}</td>
            <td>{{if .CWE}}<span class="tag">{{.CWE}}</span>{{end}}{{if .CVSS}}<div style="font-family:monospace;font-size:11px;color:#475569;margin-top:2px;">{{.CVSS}}</div>{{end}}</td>
            <td>{{.Status}}</td>
            <td>{{.VerStatus}}{{if gt .PoELevel 0}} (L{{.PoELevel}}){{end}}</td>
          </tr>
          {{end}}
        </tbody>
      </table>
    {{end}}
  </section>

  {{range .Findings}}
  <article class="card">
    <div style="display:flex;align-items:center;gap:10px;flex-wrap:wrap;">
      <span class="badge {{.Severity}}">{{.SevLabel}}</span>
      <h2 style="margin:0;">{{.Index}}. {{.Title}}</h2>
      <span style="margin-left:auto;font-family:monospace;font-size:12px;color:#64748b;">#{{.ID}}</span>
    </div>
    <div class="meta">
      {{if .CWE}}<span><strong>CWE:</strong> {{.CWE}}</span>{{end}}
      {{if .CVSS}}<span><strong>CVSS:</strong> <code>{{.CVSS}}</code></span>{{end}}
      <span><strong>Status:</strong> {{.Status}}</span>
      <span><strong>Verification:</strong> {{.VerStatus}}{{if gt .PoELevel 0}} · PoE L{{.PoELevel}}{{end}}</span>
      <span><strong>Found:</strong> {{.FoundAt}}</span>
      {{if .Task}}<span><strong>Task:</strong> {{.Task}}</span>{{end}}
    </div>
    {{if .Endpoint}}<div class="section-lbl">Affected Endpoint</div><p class="prose"><code>{{.Endpoint}}</code></p>{{end}}
    {{if .Summary}}<div class="section-lbl">Summary</div><p class="prose">{{.Summary}}</p>{{end}}
    {{if .CurlPoC}}<div class="section-lbl">Reproducible cURL PoC</div><pre>{{.CurlPoC}}</pre>{{end}}
    {{if .Evidence}}<div class="section-lbl">Captured Proof &amp; Evidence</div><pre>{{.Evidence}}</pre>{{end}}
    {{if .Rationale}}<div class="section-lbl">Confidence Rationale</div><p class="prose">{{.Rationale}}</p>{{end}}
    {{if .CounterEv}}<div class="section-lbl">Counterevidence Tested</div><p class="prose">{{.CounterEv}}</p>{{end}}
    {{if .Report}}<div class="section-lbl">Technical Analysis &amp; Remediation</div><p class="prose">{{.Report}}</p>{{end}}
  </article>
  {{end}}
</div>
</body>
</html>
`))

// FindingsExecutiveHTML renders a standalone, print-to-PDF-ready executive HTML report.
func FindingsExecutiveHTML(fs []*db.DBFinding, generatedAt time.Time) []byte {
	items := append([]*db.DBFinding(nil), fs...)
	sortFindingsForExport(items)

	counts := map[string]int{"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
	rows := make([]htmlFindingRow, 0, len(items))

	for i, f := range items {
		sev := strings.ToLower(strings.TrimSpace(f.Severity))
		switch sev {
		case "critical", "high", "medium", "low":
		default:
			sev = "info"
		}
		counts[sev]++

		cwe := InferCWE(f.VulnClass, f.Name)
		score, vec, est := estimateCVSS(f)
		cvssText := vec
		if est && score != "" {
			cvssText = score + " (est.)"
		}

		endpoint := ""
		curlPoC := ""
		if pb := primaryTrafficBinding(f); pb != nil {
			endpoint = pb.Snapshot.Method + " " + pb.Snapshot.URL
			curlPoC = BuildCurlPoC(pb.Snapshot)
		}

		rows = append(rows, htmlFindingRow{
			Index:     i + 1,
			ID:        f.ID,
			Severity:  sev,
			SevLabel:  strings.ToUpper(sev),
			Title:     findingTitle(f),
			VulnClass: f.VulnClass,
			CWE:       cwe,
			CVSS:      cvssText,
			Status:    nz(f.Status, "pending"),
			VerStatus: nz(f.VerificationStatus, "not_assessed"),
			PoELevel:  f.PoELevel,
			Task:      strings.TrimSpace(f.TaskDescription),
			FoundAt:   f.CreatedAt.Format("2006-01-02 15:04"),
			Endpoint:  endpoint,
			Summary:   strings.TrimSpace(f.Summary),
			CurlPoC:   curlPoC,
			Evidence:  strings.TrimSpace(f.Evidence),
			Report:    strings.TrimSpace(f.Report),
			CounterEv: strings.TrimSpace(f.Counterevidence),
			Rationale: strings.TrimSpace(f.ConfidenceRationale),
		})
	}

	maxCount := 1
	for _, k := range []string{"critical", "high", "medium", "low"} {
		if counts[k] > maxCount {
			maxCount = counts[k]
		}
	}
	bars := []htmlSevBar{
		{Key: "critical", Label: "Critical", Count: counts["critical"], Pct: counts["critical"] * 100 / maxCount},
		{Key: "high", Label: "High", Count: counts["high"], Pct: counts["high"] * 100 / maxCount},
		{Key: "medium", Label: "Medium", Count: counts["medium"], Pct: counts["medium"] * 100 / maxCount},
		{Key: "low", Label: "Low", Count: counts["low"], Pct: counts["low"] * 100 / maxCount},
	}

	var buf bytes.Buffer
	_ = executiveHTMLTmpl.Execute(&buf, htmlReportData{
		GeneratedAt: generatedAt.UTC().Format("2006-01-02 15:04 UTC"),
		Total:       len(rows),
		Counts:      counts,
		Bars:        bars,
		Findings:    rows,
	})
	return buf.Bytes()
}
