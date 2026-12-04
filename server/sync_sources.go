package server

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os/exec"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"larva/db"
	"larva/traffic"
)

var validDomainRe = regexp.MustCompile(`^[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?(?:\.[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)+$`)

func normalizeSyncDomain(raw string) string {
	s := strings.ToLower(strings.TrimSpace(raw))
	s = strings.TrimPrefix(s, "https://")
	s = strings.TrimPrefix(s, "http://")
	if idx := strings.IndexAny(s, "/:?#"); idx >= 0 {
		s = s[:idx]
	}
	s = strings.TrimPrefix(s, "*.")
	s = strings.TrimSuffix(s, ".")
	if !validDomainRe.MatchString(s) {
		return ""
	}
	return s
}

// ── 1. Passive Recon Sync (crt.sh + subfinder + optional httpx) ─────────────────────────

type syncPassiveReq struct {
	Domain       string `json:"domain"`
	UseCrtsh     *bool  `json:"use_crtsh"`
	UseSubfinder *bool  `json:"use_subfinder"`
	ProbeHTTPX   *bool  `json:"probe_httpx"`
}

type syncPassiveResp struct {
	Domain      string   `json:"domain"`
	RootDomains int      `json:"root_domains"`
	Subdomains  int      `json:"subdomains"`
	Services    int      `json:"services"`
	IPs         int      `json:"ips"`
	Sample      []string `json:"sample"`
	Warnings    []string `json:"warnings,omitempty"`
}

func (s *Server) syncPassiveRecon(w http.ResponseWriter, r *http.Request) {
	if s.pg(w) == nil {
		return
	}
	as := s.assetStore()
	if as == nil {
		writeErr(w, 503, "database unavailable")
		return
	}
	var in syncPassiveReq
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&in); err != nil {
		writeErr(w, 400, "invalid json: "+err.Error())
		return
	}
	domain := normalizeSyncDomain(in.Domain)
	if domain == "" {
		writeErr(w, 400, "invalid domain (example: example.com)")
		return
	}
	useCrtsh := in.UseCrtsh == nil || *in.UseCrtsh
	useSubfinder := in.UseSubfinder == nil || *in.UseSubfinder
	probeHTTPX := in.ProbeHTTPX == nil || *in.ProbeHTTPX
	if !useCrtsh && !useSubfinder {
		writeErr(w, 400, "enable at least one discovery source (crt.sh or subfinder)")
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), 3*time.Minute)
	defer cancel()

	subSet := map[string]struct{}{}
	var warnings []string

	if useCrtsh {
		found, err := fetchCrtshSubdomains(ctx, domain)
		if err != nil {
			warnings = append(warnings, fmt.Sprintf("crt.sh: %v", err))
		} else {
			for _, h := range found {
				subSet[h] = struct{}{}
			}
		}
	}

	if useSubfinder {
		if path, err := exec.LookPath("subfinder"); err != nil {
			warnings = append(warnings, "subfinder binary not found in PATH")
		} else {
			sfCtx, sfCancel := context.WithTimeout(ctx, 90*time.Second)
			cmd := exec.CommandContext(sfCtx, path, "-d", domain, "-silent")
			out, err := cmd.Output()
			sfCancel()
			if err != nil && len(out) == 0 {
				warnings = append(warnings, fmt.Sprintf("subfinder: %v", err))
			}
			for _, line := range strings.Split(string(out), "\n") {
				if h := normalizeSyncDomain(line); h != "" && (h == domain || strings.HasSuffix(h, "."+domain)) {
					subSet[h] = struct{}{}
				}
			}
		}
	}

	// Always include the root domain itself
	subSet[domain] = struct{}{}

	subs := make([]string, 0, len(subSet))
	for h := range subSet {
		subs = append(subs, h)
	}
	sort.Strings(subs)

	resp := syncPassiveResp{Domain: domain, Sample: []string{}}
	if _, err := as.UpsertRootDomain(db.UpsertRootDomainReq{Domain: domain}); err == nil {
		resp.RootDomains = 1
	}
	for _, h := range subs {
		if _, err := as.UpsertSubdomain(db.UpsertSubdomainReq{Domain: h}); err == nil {
			resp.Subdomains++
		}
	}
	if len(subs) > 25 {
		resp.Sample = subs[:25]
	} else {
		resp.Sample = subs
	}

	if probeHTTPX && len(subs) > 0 {
		if path, err := exec.LookPath("httpx"); err != nil {
			warnings = append(warnings, "httpx binary not found in PATH; skipped live HTTP probing")
		} else {
			probeList := subs
			if len(probeList) > 400 {
				probeList = probeList[:400]
				warnings = append(warnings, fmt.Sprintf("capped httpx probe to first 400 of %d subdomains", len(subs)))
			}
			hxCtx, hxCancel := context.WithTimeout(ctx, 90*time.Second)
			cmd := exec.CommandContext(hxCtx, path, "-silent", "-json", "-title", "-tech-detect", "-status-code", "-ip", "-timeout", "6", "-threads", "25")
			cmd.Stdin = strings.NewReader(strings.Join(probeList, "\n") + "\n")
			out, err := cmd.Output()
			hxCancel()
			if err != nil && len(out) == 0 {
				warnings = append(warnings, fmt.Sprintf("httpx: %v", err))
			}
			parsed := parseJSONLAssets(string(out))
			seenIPs := map[string]struct{}{}
			for _, svc := range parsed.httpServices {
				if _, err := as.UpsertHTTPService(svc); err == nil {
					resp.Services++
				}
				if svc.IP != "" {
					seenIPs[svc.IP] = struct{}{}
				}
			}
			for ip := range seenIPs {
				if _, err := as.UpsertIP(db.UpsertIPReq{IP: ip}); err == nil {
					resp.IPs++
				}
			}
		}
	}

	resp.Warnings = warnings
	writeJSON(w, 200, resp)
}

func fetchCrtshSubdomains(ctx context.Context, domain string) ([]string, error) {
	reqCtx, cancel := context.WithTimeout(ctx, 25*time.Second)
	defer cancel()
	u := "https://crt.sh/?q=%25." + url.QueryEscape(domain) + "&output=json"
	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, u, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "LARVA-AssetSync/1.0")
	req.Header.Set("Accept", "application/json")
	resp, err := (&http.Client{Timeout: 25 * time.Second}).Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return nil, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	if err != nil {
		return nil, err
	}
	return parseCrtshJSON(body, domain)
}

func parseCrtshJSON(raw []byte, domain string) ([]string, error) {
	var entries []struct {
		NameValue string `json:"name_value"`
	}
	if err := json.Unmarshal(raw, &entries); err != nil {
		return nil, err
	}
	seen := map[string]struct{}{}
	for _, e := range entries {
		for _, line := range strings.Split(e.NameValue, "\n") {
			h := normalizeSyncDomain(line)
			if h != "" && (h == domain || strings.HasSuffix(h, "."+domain)) {
				seen[h] = struct{}{}
			}
		}
	}
	out := make([]string, 0, len(seen))
	for h := range seen {
		out = append(out, h)
	}
	sort.Strings(out)
	return out, nil
}

// ── 2. Universal Scan / OpenAPI / List Importer ─────────────────────────────────────────

type syncImportReq struct {
	Format  string `json:"format"`   // auto | nmap_xml | openapi | jsonl | text
	Content string `json:"content"`  // raw XML / JSON / JSONL / line-separated text
	BaseURL string `json:"base_url"` // optional override for OpenAPI relative servers
}

type syncImportResp struct {
	DetectedFormat string   `json:"detected_format"`
	Subdomains     int      `json:"subdomains"`
	IPs            int      `json:"ips"`
	Services       int      `json:"services"`
	Endpoints      int      `json:"endpoints"`
	Skipped        int      `json:"skipped"`
	Warnings       []string `json:"warnings,omitempty"`
}

type parsedAssetBundle struct {
	subdomains    []db.UpsertSubdomainReq
	ips           []db.UpsertIPReq
	httpServices  []db.UpsertHTTPServiceReq
	otherServices []db.UpsertOtherServiceReq
	endpoints     []db.UpsertEndpointReq
	skipped       int
	warnings      []string
}

func (s *Server) syncImportAssets(w http.ResponseWriter, r *http.Request) {
	if s.pg(w) == nil {
		return
	}
	as := s.assetStore()
	if as == nil {
		writeErr(w, 503, "database unavailable")
		return
	}
	var in syncImportReq
	// Allow up to 16 MB for large Nmap XML / OpenAPI / httpx JSONL imports
	if err := json.NewDecoder(io.LimitReader(r.Body, 16<<20)).Decode(&in); err != nil {
		writeErr(w, 400, "invalid json: "+err.Error())
		return
	}
	content := strings.TrimSpace(in.Content)
	if content == "" {
		writeErr(w, 400, "content is required")
		return
	}
	format := strings.ToLower(strings.TrimSpace(in.Format))
	if format == "" || format == "auto" {
		format = detectImportFormat(content)
	}

	var bundle parsedAssetBundle
	var err error
	switch format {
	case "nmap_xml", "nmap":
		format = "nmap_xml"
		bundle, err = parseNmapXMLAssets(content)
	case "openapi", "swagger":
		format = "openapi"
		bundle, err = parseOpenAPIAssets(content, in.BaseURL)
	case "jsonl":
		bundle = parseJSONLAssets(content)
	case "text", "list":
		format = "text"
		bundle = parseTextListAssets(content)
	default:
		writeErr(w, 400, "unsupported format (use auto, nmap_xml, openapi, jsonl, or text)")
		return
	}
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}

	out := syncImportResp{
		DetectedFormat: format,
		Skipped:        bundle.skipped,
		Warnings:       bundle.warnings,
	}
	for _, sub := range bundle.subdomains {
		if _, uerr := as.UpsertSubdomain(sub); uerr == nil {
			out.Subdomains++
		} else {
			out.Skipped++
		}
	}
	for _, ip := range bundle.ips {
		if _, uerr := as.UpsertIP(ip); uerr == nil {
			out.IPs++
		} else {
			out.Skipped++
		}
	}
	for _, svc := range bundle.httpServices {
		if _, uerr := as.UpsertHTTPService(svc); uerr == nil {
			out.Services++
		} else {
			out.Skipped++
		}
	}
	for _, osvc := range bundle.otherServices {
		if _, uerr := as.UpsertOtherService(osvc); uerr == nil {
			out.Services++
		} else {
			out.Skipped++
		}
	}
	for _, ep := range bundle.endpoints {
		if _, uerr := as.UpsertEndpoint(ep); uerr == nil {
			out.Endpoints++
		} else {
			out.Skipped++
		}
	}
	writeJSON(w, 200, out)
}

func detectImportFormat(content string) string {
	trimmed := strings.TrimSpace(content)
	if strings.HasPrefix(trimmed, "<?xml") || strings.Contains(trimmed[:min(len(trimmed), 400)], "<nmaprun") {
		return "nmap_xml"
	}
	if strings.HasPrefix(trimmed, "{") {
		var probe map[string]json.RawMessage
		if json.Unmarshal([]byte(trimmed), &probe) == nil {
			if _, ok := probe["openapi"]; ok {
				return "openapi"
			}
			if _, ok := probe["swagger"]; ok {
				return "openapi"
			}
			if _, ok := probe["paths"]; ok {
				return "openapi"
			}
		}
		return "jsonl"
	}
	return "text"
}

// ── Nmap XML parser ─────────────────────────────────────────────────────────────────────

type nmapRunXML struct {
	Hosts []struct {
		Addresses []struct {
			Addr     string `xml:"addr,attr"`
			AddrType string `xml:"addrtype,attr"`
		} `xml:"address"`
		Hostnames []struct {
			Name string `xml:"name,attr"`
		} `xml:"hostnames>hostname"`
		Ports []struct {
			PortID int `xml:"portid,attr"`
			State  struct {
				State string `xml:"state,attr"`
			} `xml:"state"`
			Service struct {
				Name    string `xml:"name,attr"`
				Product string `xml:"product,attr"`
				Version string `xml:"version,attr"`
				Tunnel  string `xml:"tunnel,attr"`
			} `xml:"service"`
		} `xml:"ports>port"`
	} `xml:"host"`
}

func parseNmapXMLAssets(content string) (parsedAssetBundle, error) {
	var run nmapRunXML
	if err := xml.Unmarshal([]byte(content), &run); err != nil {
		return parsedAssetBundle{}, fmt.Errorf("invalid Nmap XML: %w", err)
	}
	var b parsedAssetBundle
	for _, h := range run.Hosts {
		var ip string
		for _, a := range h.Addresses {
			if a.AddrType == "ipv4" || a.AddrType == "ipv6" {
				ip = strings.TrimSpace(a.Addr)
				break
			}
		}
		var names []string
		for _, hn := range h.Hostnames {
			if d := normalizeSyncDomain(hn.Name); d != "" {
				names = append(names, d)
				b.subdomains = append(b.subdomains, db.UpsertSubdomainReq{Domain: d})
			}
		}
		var openPorts []db.PortService
		primaryHost := ip
		if len(names) > 0 {
			primaryHost = names[0]
		}
		for _, p := range h.Ports {
			if !strings.EqualFold(p.State.State, "open") || p.PortID <= 0 {
				continue
			}
			svcName := strings.TrimSpace(p.Service.Name)
			if svcName == "" {
				svcName = "tcp"
			}
			openPorts = append(openPorts, db.PortService{Port: p.PortID, Service: svcName})

			isHTTP := strings.Contains(strings.ToLower(svcName), "http") || p.PortID == 80 || p.PortID == 443 || p.PortID == 8080 || p.PortID == 8443
			if isHTTP && primaryHost != "" {
				scheme := "http"
				if strings.Contains(strings.ToLower(svcName), "https") || strings.EqualFold(p.Service.Tunnel, "ssl") || p.PortID == 443 || p.PortID == 8443 {
					scheme = "https"
				}
				u := fmt.Sprintf("%s://%s", scheme, formatHostPort(primaryHost, p.PortID, scheme))
				var tech []string
				if prod := strings.TrimSpace(p.Service.Product + " " + p.Service.Version); prod != "" {
					tech = append(tech, prod)
				}
				b.httpServices = append(b.httpServices, db.UpsertHTTPServiceReq{
					URL:          u,
					Technologies: tech,
					IP:           ip,
				})
			} else if primaryHost != "" {
				b.otherServices = append(b.otherServices, db.UpsertOtherServiceReq{
					Domain:      firstOrEmpty(names),
					IP:          ip,
					Port:        p.PortID,
					ServiceName: svcName,
				})
			}
		}
		if ip != "" {
			b.ips = append(b.ips, db.UpsertIPReq{
				IP:           ip,
				BoundDomains: names,
				OpenPorts:    openPorts,
			})
		}
	}
	return b, nil
}

// ── OpenAPI / Swagger JSON parser ───────────────────────────────────────────────────────

func parseOpenAPIAssets(content, baseOverride string) (parsedAssetBundle, error) {
	var spec struct {
		Servers []struct {
			URL string `json:"url"`
		} `json:"servers"`
		Host     string                                `json:"host"`
		BasePath string                                `json:"basePath"`
		Schemes  []string                              `json:"schemes"`
		Paths    map[string]map[string]json.RawMessage `json:"paths"`
	}
	if err := json.Unmarshal([]byte(content), &spec); err != nil {
		return parsedAssetBundle{}, fmt.Errorf("invalid OpenAPI/Swagger JSON: %w", err)
	}
	if len(spec.Paths) == 0 {
		return parsedAssetBundle{}, fmt.Errorf("OpenAPI spec contains no paths")
	}

	base := strings.TrimRight(strings.TrimSpace(baseOverride), "/")
	if base == "" && len(spec.Servers) > 0 {
		cand := strings.TrimRight(strings.TrimSpace(spec.Servers[0].URL), "/")
		if strings.HasPrefix(cand, "http://") || strings.HasPrefix(cand, "https://") {
			base = cand
		}
	}
	if base == "" && spec.Host != "" {
		scheme := "https"
		if len(spec.Schemes) > 0 && strings.TrimSpace(spec.Schemes[0]) != "" {
			scheme = strings.TrimSpace(spec.Schemes[0])
		}
		base = strings.TrimRight(fmt.Sprintf("%s://%s%s", scheme, strings.TrimSpace(spec.Host), strings.TrimSpace(spec.BasePath)), "/")
	}
	if base == "" {
		return parsedAssetBundle{}, fmt.Errorf("OpenAPI spec has relative servers only — provide Base URL (e.g. https://api.example.com)")
	}

	var b parsedAssetBundle
	b.httpServices = append(b.httpServices, db.UpsertHTTPServiceReq{URL: base})
	if u, err := url.Parse(base); err == nil {
		if d := normalizeSyncDomain(u.Hostname()); d != "" {
			b.subdomains = append(b.subdomains, db.UpsertSubdomainReq{Domain: d})
		}
	}

	validMethods := map[string]bool{"get": true, "post": true, "put": true, "patch": true, "delete": true, "head": true, "options": true}
	paths := make([]string, 0, len(spec.Paths))
	for p := range spec.Paths {
		paths = append(paths, p)
	}
	sort.Strings(paths)

	for _, p := range paths {
		ops := spec.Paths[p]
		for m, rawOp := range ops {
			lm := strings.ToLower(m)
			if !validMethods[lm] {
				continue
			}
			var op struct {
				Parameters []struct {
					Name string `json:"name"`
					In   string `json:"in"`
				} `json:"parameters"`
			}
			_ = json.Unmarshal(rawOp, &op)
			var params []map[string]any
			for _, pr := range op.Parameters {
				if pr.Name != "" {
					params = append(params, map[string]any{"name": pr.Name, "in": pr.In})
				}
			}
			fullURL := base + "/" + strings.TrimLeft(p, "/")
			b.endpoints = append(b.endpoints, db.UpsertEndpointReq{
				URL:    fullURL,
				Method: strings.ToUpper(lm),
				Params: params,
			})
		}
	}
	return b, nil
}

// ── JSONL parser (httpx / subfinder / katana / nuclei) ──────────────────────────────────

func parseJSONLAssets(content string) parsedAssetBundle {
	var b parsedAssetBundle
	sc := bufio.NewScanner(strings.NewReader(content))
	sc.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || !strings.HasPrefix(line, "{") {
			continue
		}
		var obj struct {
			URL        string   `json:"url"`
			MatchedAt  string   `json:"matched-at"`
			Endpoint   string   `json:"endpoint"`
			Host       string   `json:"host"`
			Input      string   `json:"input"`
			Method     string   `json:"method"`
			Title      string   `json:"title"`
			StatusCode int      `json:"status_code"`
			Tech       []string `json:"tech"`
			HostIP     string   `json:"host_ip"`
			IP         string   `json:"ip"`
			A          []string `json:"a"`
			Request    struct {
				Endpoint string `json:"endpoint"`
				Method   string `json:"method"`
			} `json:"request"`
		}
		if json.Unmarshal([]byte(line), &obj) != nil {
			b.skipped++
			continue
		}
		ip := firstNonEmpty(obj.HostIP, obj.IP, firstOrEmpty(obj.A))
		if ip != "" && net.ParseIP(ip) == nil {
			ip = ""
		}

		// Katana nested request.endpoint
		epURL := firstNonEmpty(obj.Request.Endpoint, obj.Endpoint)
		if epURL != "" && (strings.HasPrefix(epURL, "http://") || strings.HasPrefix(epURL, "https://")) {
			b.endpoints = append(b.endpoints, db.UpsertEndpointReq{
				URL:    epURL,
				Method: firstNonEmpty(strings.ToUpper(obj.Request.Method), strings.ToUpper(obj.Method), "GET"),
				IP:     ip,
			})
			continue
		}

		targetURL := firstNonEmpty(obj.URL, obj.MatchedAt)
		if targetURL != "" && (strings.HasPrefix(targetURL, "http://") || strings.HasPrefix(targetURL, "https://")) {
			u, err := url.Parse(targetURL)
			if err == nil {
				if d := normalizeSyncDomain(u.Hostname()); d != "" {
					b.subdomains = append(b.subdomains, db.UpsertSubdomainReq{Domain: d})
				}
				var scPtr *int
				if obj.StatusCode > 0 {
					v := obj.StatusCode
					scPtr = &v
				}
				b.httpServices = append(b.httpServices, db.UpsertHTTPServiceReq{
					URL:          targetURL,
					Technologies: obj.Tech,
					StatusCode:   scPtr,
					PageTitle:    strings.TrimSpace(obj.Title),
					IP:           ip,
				})
				if u.Path != "" && u.Path != "/" {
					b.endpoints = append(b.endpoints, db.UpsertEndpointReq{
						URL:    targetURL,
						Method: firstNonEmpty(strings.ToUpper(obj.Method), "GET"),
						IP:     ip,
					})
				}
			}
			continue
		}

		host := firstNonEmpty(obj.Host, obj.Input)
		if host != "" {
			if net.ParseIP(host) != nil {
				b.ips = append(b.ips, db.UpsertIPReq{IP: host})
			} else if d := normalizeSyncDomain(host); d != "" {
				b.subdomains = append(b.subdomains, db.UpsertSubdomainReq{Domain: d})
			} else {
				b.skipped++
			}
		} else {
			b.skipped++
		}
	}
	return b
}

// ── Plain Text list parser (URLs, IPs, host:port, domains) ──────────────────────────────

func parseTextListAssets(content string) parsedAssetBundle {
	var b parsedAssetBundle
	seen := map[string]struct{}{}
	for _, raw := range strings.Split(content, "\n") {
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if _, dup := seen[line]; dup {
			continue
		}
		seen[line] = struct{}{}

		if strings.HasPrefix(line, "http://") || strings.HasPrefix(line, "https://") {
			u, err := url.Parse(line)
			if err != nil || u.Hostname() == "" {
				b.skipped++
				continue
			}
			if net.ParseIP(u.Hostname()) != nil {
				b.ips = append(b.ips, db.UpsertIPReq{IP: u.Hostname()})
			} else if d := normalizeSyncDomain(u.Hostname()); d != "" {
				b.subdomains = append(b.subdomains, db.UpsertSubdomainReq{Domain: d})
			}
			base := fmt.Sprintf("%s://%s", u.Scheme, u.Host)
			b.httpServices = append(b.httpServices, db.UpsertHTTPServiceReq{URL: base})
			if u.Path != "" && u.Path != "/" {
				b.endpoints = append(b.endpoints, db.UpsertEndpointReq{URL: line, Method: "GET"})
			}
			continue
		}

		if net.ParseIP(line) != nil {
			b.ips = append(b.ips, db.UpsertIPReq{IP: line})
			continue
		}

		if h, portStr, err := net.SplitHostPort(line); err == nil {
			if port, perr := strconv.Atoi(portStr); perr == nil && port > 0 && port <= 65535 {
				var dom, ip string
				if net.ParseIP(h) != nil {
					ip = h
					b.ips = append(b.ips, db.UpsertIPReq{IP: ip, OpenPorts: []db.PortService{{Port: port}}})
				} else if d := normalizeSyncDomain(h); d != "" {
					dom = d
					b.subdomains = append(b.subdomains, db.UpsertSubdomainReq{Domain: d})
				}
				if dom != "" || ip != "" {
					b.otherServices = append(b.otherServices, db.UpsertOtherServiceReq{Domain: dom, IP: ip, Port: port, ServiceName: "tcp"})
					continue
				}
			}
		}

		if d := normalizeSyncDomain(line); d != "" {
			b.subdomains = append(b.subdomains, db.UpsertSubdomainReq{Domain: d})
			continue
		}
		b.skipped++
	}
	return b
}

// ── 3. Sync Assets Directly from LARVA MITM Traffic ─────────────────────────────────────

type syncTrafficReq struct {
	HostFilter       string `json:"host_filter"`
	SkipStatic       *bool  `json:"skip_static"`
	SkipTelemetry    *bool  `json:"skip_telemetry"`
	IncludeEndpoints *bool  `json:"include_endpoints"`
	Limit            int    `json:"limit"`
}

type syncTrafficResp struct {
	Scanned      int `json:"scanned"`
	Subdomains   int `json:"subdomains"`
	IPs          int `json:"ips"`
	Services     int `json:"services"`
	Endpoints    int `json:"endpoints"`
	SkippedNoise int `json:"skipped_noise"`
}

func (s *Server) syncFromTraffic(w http.ResponseWriter, r *http.Request) {
	if s.pg(w) == nil {
		return
	}
	tr := s.m.Traffic()
	as := s.assetStore()
	if tr == nil || as == nil {
		writeErr(w, 503, "traffic recorder or database unavailable")
		return
	}
	var in syncTrafficReq
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&in); err != nil && err != io.EOF {
		writeErr(w, 400, "invalid json: "+err.Error())
		return
	}
	skipStatic := in.SkipStatic == nil || *in.SkipStatic
	skipTelemetry := in.SkipTelemetry == nil || *in.SkipTelemetry
	includeEndpoints := in.IncludeEndpoints == nil || *in.IncludeEndpoints
	limit := in.Limit
	if limit <= 0 {
		limit = 1000
	}
	if limit > 5000 {
		limit = 5000
	}

	out := syncTrafficResp{}
	seenHosts := map[string]struct{}{}
	seenServices := map[string]struct{}{}
	seenEndpoints := map[string]struct{}{}

	pageSize := 250
	for page := 0; out.Scanned < limit; page++ {
		rows, _, err := tr.Page(traffic.PageQuery{
			Host:    strings.TrimSpace(in.HostFilter),
			RespMin: -1,
			RespMax: -1,
		}, page, pageSize)
		if err != nil {
			writeErr(w, 500, fmt.Sprintf("read traffic: %v", err))
			return
		}
		if len(rows) == 0 {
			break
		}
		for _, ex := range rows {
			if out.Scanned >= limit {
				break
			}
			out.Scanned++
			if skipTelemetry && isTelemetryHost(ex.Host) {
				out.SkippedNoise++
				continue
			}
			if skipStatic && isStaticTrafficExchange(ex.URL, ex.ContentType) {
				out.SkippedNoise++
				continue
			}
			u, err := url.Parse(ex.URL)
			if err != nil || u.Hostname() == "" {
				continue
			}
			host := strings.ToLower(u.Hostname())
			if _, seen := seenHosts[host]; !seen {
				seenHosts[host] = struct{}{}
				if net.ParseIP(host) != nil {
					if _, err := as.UpsertIP(db.UpsertIPReq{IP: host}); err == nil {
						out.IPs++
					}
				} else if d := normalizeSyncDomain(host); d != "" {
					if _, err := as.UpsertSubdomain(db.UpsertSubdomainReq{Domain: d}); err == nil {
						out.Subdomains++
					}
				}
			}
			origin := fmt.Sprintf("%s://%s", u.Scheme, u.Host)
			if _, seen := seenServices[origin]; !seen {
				seenServices[origin] = struct{}{}
				var sc *int
				if ex.Status > 0 {
					v := ex.Status
					sc = &v
				}
				if _, err := as.UpsertHTTPService(db.UpsertHTTPServiceReq{URL: origin, StatusCode: sc}); err == nil {
					out.Services++
				}
			}
			if includeEndpoints && u.Path != "" && u.Path != "/" {
				method := strings.ToUpper(strings.TrimSpace(ex.Method))
				if method == "" {
					method = "GET"
				}
				cleanURL := origin + u.Path
				key := method + " " + cleanURL
				if _, seen := seenEndpoints[key]; !seen {
					seenEndpoints[key] = struct{}{}
					var params []map[string]any
					for k := range u.Query() {
						params = append(params, map[string]any{"name": k, "in": "query"})
					}
					if _, err := as.UpsertEndpoint(db.UpsertEndpointReq{URL: cleanURL, Method: method, Params: params}); err == nil {
						out.Endpoints++
					}
				}
			}
		}
		if len(rows) < pageSize {
			break
		}
	}

	writeJSON(w, 200, out)
}

func isTelemetryHost(host string) bool {
	h := strings.ToLower(strings.TrimSpace(host))
	for _, pat := range []string{
		"google-analytics.com", "googletagmanager.com", "doubleclick.net", "googlesyndication.com",
		"facebook.com", "connect.facebook.net", "hotjar.com", "sentry.io", "datadoghq.com",
		"segment.io", "segment.com", "mixpanel.com", "amplitude.com", "intercom.io",
		"clarity.ms", "newrelic.com", "nr-data.net", "fonts.googleapis.com", "fonts.gstatic.com",
		"cdnjs.cloudflare.com", "unpkg.com", "jsdelivr.net",
	} {
		if h == pat || strings.HasSuffix(h, "."+pat) {
			return true
		}
	}
	return false
}

func isStaticTrafficExchange(rawURL, contentType string) bool {
	ct := strings.ToLower(contentType)
	for _, pref := range []string{"image/", "font/", "audio/", "video/", "text/css"} {
		if strings.HasPrefix(ct, pref) {
			return true
		}
	}
	u, err := url.Parse(rawURL)
	if err != nil {
		return false
	}
	p := strings.ToLower(u.Path)
	for _, ext := range []string{
		".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico", ".webp",
		".css", ".woff", ".woff2", ".ttf", ".eot", ".otf", ".map", ".mp4", ".webm", ".mp3",
	} {
		if strings.HasSuffix(p, ext) {
			return true
		}
	}
	return false
}

func formatHostPort(host string, port int, scheme string) string {
	if (scheme == "http" && port == 80) || (scheme == "https" && port == 443) {
		return host
	}
	return net.JoinHostPort(host, strconv.Itoa(port))
}

func firstOrEmpty(s []string) string {
	if len(s) == 0 {
		return ""
	}
	return s[0]
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if t := strings.TrimSpace(v); t != "" {
			return t
		}
	}
	return ""
}

// Unused bytes import guard removed if not needed
var _ = bytes.NewReader
