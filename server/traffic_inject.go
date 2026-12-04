package server

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"

	"larva/db"
)

type injectTrafficFactReq struct {
	TaskID         string `json:"task_id"`
	ExchangeID     string `json:"exchange_id"`
	Summary        string `json:"summary"`
	Note           string `json:"note"`
	IncludeHeaders *bool  `json:"include_headers"`
	IncludeBody    *bool  `json:"include_body"`
	WakePlanner    *bool  `json:"wake_planner"`
}

// injectTrafficFact turns a captured HTTP exchange into a structured,
// operator-verified fact node inside the chosen task's exploration graph so
// planners and workers can build directly on real observed traffic.
func (s *Server) injectTrafficFact(w http.ResponseWriter, r *http.Request) {
	tr := s.m.Traffic()
	if tr == nil {
		writeErr(w, 404, "traffic disabled")
		return
	}
	var in injectTrafficFactReq
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&in); err != nil {
		writeErr(w, 400, "invalid json: "+err.Error())
		return
	}
	in.TaskID = strings.TrimSpace(in.TaskID)
	in.ExchangeID = strings.TrimSpace(in.ExchangeID)
	if in.TaskID == "" || in.ExchangeID == "" {
		writeErr(w, 400, "task_id and exchange_id are required")
		return
	}
	task, ok := s.m.Task(in.TaskID)
	if !ok || task == nil || task.Store == nil {
		writeErr(w, 404, "task not found")
		return
	}
	rawReq, rawResp, err := tr.Get(in.ExchangeID)
	if err != nil {
		writeErr(w, 404, fmt.Sprintf("traffic exchange not found: %v", err))
		return
	}
	incHeaders := in.IncludeHeaders == nil || *in.IncludeHeaders
	incBody := in.IncludeBody == nil || *in.IncludeBody
	wake := in.WakePlanner == nil || *in.WakePlanner

	summary, detail, evidence := buildTrafficFactContent(in.ExchangeID, rawReq, rawResp, in.Summary, in.Note, incHeaders, incBody)
	payload := map[string]any{
		"summary":     summary,
		"source":      "operator_input",
		"confidence":  "observed",
		"detail":      detail,
		"evidence":    evidence,
		"traffic_ref": in.ExchangeID,
	}
	nodeID, err := task.Store.AddNode(db.KindFact, payload, 5, "confirmed", "operator", nil)
	if err != nil {
		writeErr(w, 500, fmt.Sprintf("write fact: %v", err))
		return
	}
	if wake {
		task.NotifyHint("human", []string{"Injected real traffic evidence: " + summary})
	}
	writeJSON(w, 200, map[string]any{
		"ok":       true,
		"node_id":  nodeID,
		"task_id":  task.ID,
		"summary":  summary,
		"evidence": evidence,
	})
}

func buildTrafficFactContent(exchangeID, rawReq, rawResp, customSummary, note string, incHeaders, incBody bool) (summary, detail, evidence string) {
	reqHead, reqBody := splitHTTPHeadBody(rawReq)
	respHead, respBody := splitHTTPHeadBody(rawResp)

	reqLine := firstHTTPLine(reqHead)
	respLine := firstHTTPLine(respHead)
	host := extractHeaderValue(reqHead, "Host")

	method, target := "HTTP", ""
	if parts := strings.Fields(reqLine); len(parts) >= 2 {
		method, target = parts[0], parts[1]
	}
	if host != "" && strings.HasPrefix(target, "/") {
		target = host + target
	}
	status := ""
	if parts := strings.Fields(respLine); len(parts) >= 2 {
		status = strings.Join(parts[1:], " ")
	}

	evidence = strings.TrimSpace(fmt.Sprintf("traffic#%s %s %s -> %s", exchangeID, method, target, status))
	summary = strings.TrimSpace(customSummary)
	if summary == "" {
		summary = fmt.Sprintf("Observed real HTTP %s %s (%s)", method, target, status)
	}

	var b strings.Builder
	if n := strings.TrimSpace(note); n != "" {
		b.WriteString("Operator note: ")
		b.WriteString(n)
		b.WriteString("\n\n")
	}
	b.WriteString("Exchange ID: ")
	b.WriteString(exchangeID)
	b.WriteString("\n")
	if incHeaders && reqHead != "" {
		b.WriteString("\n--- Request Headers ---\n")
		b.WriteString(redactSensitiveHeaders(truncateText(reqHead, 1600)))
		b.WriteString("\n")
	}
	if incBody && strings.TrimSpace(reqBody) != "" {
		b.WriteString("\n--- Request Body ---\n")
		b.WriteString(truncateText(strings.TrimSpace(reqBody), 1600))
		b.WriteString("\n")
	}
	if incHeaders && respHead != "" {
		b.WriteString("\n--- Response Headers ---\n")
		b.WriteString(truncateText(respHead, 1600))
		b.WriteString("\n")
	}
	if incBody && strings.TrimSpace(respBody) != "" {
		b.WriteString("\n--- Response Body (snippet) ---\n")
		b.WriteString(truncateText(strings.TrimSpace(respBody), 2400))
		b.WriteString("\n")
	}
	return summary, strings.TrimSpace(b.String()), evidence
}

func splitHTTPHeadBody(raw string) (string, string) {
	norm := strings.ReplaceAll(raw, "\r\n", "\n")
	if idx := strings.Index(norm, "\n\n"); idx >= 0 {
		return strings.TrimSpace(norm[:idx]), norm[idx+2:]
	}
	return strings.TrimSpace(norm), ""
}

func firstHTTPLine(s string) string {
	if idx := strings.IndexByte(s, '\n'); idx >= 0 {
		return strings.TrimSpace(s[:idx])
	}
	return strings.TrimSpace(s)
}

func extractHeaderValue(head, name string) string {
	lower := strings.ToLower(name) + ":"
	for _, line := range strings.Split(head, "\n") {
		if strings.HasPrefix(strings.ToLower(strings.TrimSpace(line)), lower) {
			if idx := strings.IndexByte(line, ':'); idx >= 0 {
				return strings.TrimSpace(line[idx+1:])
			}
		}
	}
	return ""
}

// redactSensitiveHeaders masks raw Authorization / Cookie secrets only minimally
// by keeping header presence + prefix so facts stay useful without dumping
// full long-lived session tokens into plain graph text unless noted.
func redactSensitiveHeaders(head string) string {
	lines := strings.Split(head, "\n")
	for i, line := range lines {
		colon := strings.IndexByte(line, ':')
		if colon <= 0 {
			continue
		}
		k := strings.ToLower(strings.TrimSpace(line[:colon]))
		if k == "cookie" || k == "authorization" {
			val := strings.TrimSpace(line[colon+1:])
			if len(val) > 48 {
				lines[i] = fmt.Sprintf("%s: %s… [truncated %d chars]", line[:colon], val[:48], len(val)-48)
			}
		}
	}
	return strings.Join(lines, "\n")
}

func truncateText(s string, max int) string {
	if len(s) <= max {
		return s
	}
	return s[:max] + "\n… [truncated]"
}
