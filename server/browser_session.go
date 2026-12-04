package server

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

type playwrightCookie struct {
	Name     string  `json:"name"`
	Value    string  `json:"value"`
	Domain   string  `json:"domain"`
	Path     string  `json:"path"`
	Expires  float64 `json:"expires"`
	HTTPOnly bool    `json:"httpOnly"`
	Secure   bool    `json:"secure"`
	SameSite string  `json:"sameSite"`
}

type playwrightOrigin struct {
	Origin       string            `json:"origin"`
	LocalStorage []json.RawMessage `json:"localStorage"`
}

type playwrightStorageState struct {
	Cookies []playwrightCookie `json:"cookies"`
	Origins []playwrightOrigin `json:"origins"`
}

type browserSessionSummary struct {
	Configured  bool     `json:"configured"`
	CookieCount int      `json:"cookie_count"`
	Domains     []string `json:"domains"`
	Origins     []string `json:"origins"`
	UpdatedAt   string   `json:"updated_at,omitempty"`
	FileSize    int64    `json:"file_size"`
}

func (s *Server) browserAuthPath() string {
	return filepath.Join(s.m.dir, "browser-auth.json")
}

// getBrowserSession returns metadata about data/browser-auth.json (never raw cookie values).
func (s *Server) getBrowserSession(w http.ResponseWriter, r *http.Request) {
	sum, err := summarizeBrowserAuthFile(s.browserAuthPath())
	if err != nil {
		writeErr(w, 500, fmt.Sprintf("read browser session: %v", err))
		return
	}
	writeJSON(w, 200, sum)
}

type saveBrowserSessionReq struct {
	Mode         string `json:"mode"`          // "cookie_header" | "storage_state" | "har"
	URL          string `json:"url"`           // required for cookie_header
	CookieHeader string `json:"cookie_header"` // raw Cookie: header value
	Payload      string `json:"payload"`       // raw JSON for storage_state or har
	Merge        bool   `json:"merge"`         // merge with existing cookies instead of replacing
}

// saveBrowserSession imports an authenticated browser session (Cookie header,
// Playwright storageState JSON, or HAR export) into data/browser-auth.json (0600)
// and immediately reconciles the seeded browser MCP server args.
func (s *Server) saveBrowserSession(w http.ResponseWriter, r *http.Request) {
	var in saveBrowserSessionReq
	// Allow up to 16 MB for HAR exports from Firefox/Chrome
	if err := json.NewDecoder(io.LimitReader(r.Body, 16<<20)).Decode(&in); err != nil {
		writeErr(w, 400, "invalid json: "+err.Error())
		return
	}
	mode := strings.ToLower(strings.TrimSpace(in.Mode))
	var incoming playwrightStorageState
	var err error
	switch mode {
	case "cookie_header", "cookie":
		incoming, err = parseCookieHeaderToPlaywright(in.URL, in.CookieHeader)
	case "storage_state", "json":
		incoming, err = parseStorageStateJSON(in.Payload)
	case "har":
		incoming, err = parseHARToPlaywright(in.Payload)
	default:
		writeErr(w, 400, "mode must be cookie_header, storage_state, or har")
		return
	}
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	if len(incoming.Cookies) == 0 && len(incoming.Origins) == 0 {
		writeErr(w, 400, "no cookies or origins found in input")
		return
	}

	path := s.browserAuthPath()
	finalState := incoming
	if in.Merge {
		if raw, rerr := os.ReadFile(path); rerr == nil {
			if existing, perr := parseStorageStateJSON(string(raw)); perr == nil {
				finalState = mergeStorageStates(existing, incoming)
			}
		}
	}
	if finalState.Cookies == nil {
		finalState.Cookies = []playwrightCookie{}
	}
	if finalState.Origins == nil {
		finalState.Origins = []playwrightOrigin{}
	}
	data, err := json.MarshalIndent(finalState, "", "  ")
	if err != nil {
		writeErr(w, 500, fmt.Sprintf("encode storage state: %v", err))
		return
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		writeErr(w, 500, fmt.Sprintf("mkdir: %v", err))
		return
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		writeErr(w, 500, fmt.Sprintf("write browser session: %v", err))
		return
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		writeErr(w, 500, fmt.Sprintf("commit browser session: %v", err))
		return
	}
	s.m.syncBrowserMCPProxy()
	sum, _ := summarizeBrowserAuthFile(path)
	writeJSON(w, 200, sum)
}

// deleteBrowserSession removes data/browser-auth.json and refreshes browser MCP args.
func (s *Server) deleteBrowserSession(w http.ResponseWriter, r *http.Request) {
	path := s.browserAuthPath()
	if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
		writeErr(w, 500, fmt.Sprintf("remove browser session: %v", err))
		return
	}
	s.m.syncBrowserMCPProxy()
	writeJSON(w, 200, browserSessionSummary{Configured: false, Domains: []string{}, Origins: []string{}})
}

func summarizeBrowserAuthFile(path string) (browserSessionSummary, error) {
	sum := browserSessionSummary{Domains: []string{}, Origins: []string{}}
	st, err := os.Stat(path)
	if err != nil {
		if os.IsNotExist(err) {
			return sum, nil
		}
		return sum, err
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return sum, err
	}
	parsed, err := parseStorageStateJSON(string(raw))
	if err != nil {
		return sum, err
	}
	domSet := map[string]struct{}{}
	for _, c := range parsed.Cookies {
		d := strings.TrimPrefix(strings.TrimSpace(c.Domain), ".")
		if d != "" {
			domSet[d] = struct{}{}
		}
	}
	origSet := map[string]struct{}{}
	for _, o := range parsed.Origins {
		if u := strings.TrimSpace(o.Origin); u != "" {
			origSet[u] = struct{}{}
		}
	}
	for d := range domSet {
		sum.Domains = append(sum.Domains, d)
	}
	for o := range origSet {
		sum.Origins = append(sum.Origins, o)
	}
	sort.Strings(sum.Domains)
	sort.Strings(sum.Origins)
	sum.Configured = true
	sum.CookieCount = len(parsed.Cookies)
	sum.UpdatedAt = st.ModTime().UTC().Format(time.RFC3339)
	sum.FileSize = st.Size()
	return sum, nil
}

func parseCookieHeaderToPlaywright(rawURL, header string) (playwrightStorageState, error) {
	uStr := strings.TrimSpace(rawURL)
	if uStr == "" {
		return playwrightStorageState{}, fmt.Errorf("target url is required (e.g. https://app.example.com)")
	}
	if !strings.Contains(uStr, "://") {
		uStr = "https://" + uStr
	}
	u, err := url.Parse(uStr)
	if err != nil || u.Hostname() == "" {
		return playwrightStorageState{}, fmt.Errorf("invalid target url: %q", rawURL)
	}
	h := strings.TrimSpace(header)
	if strings.HasPrefix(strings.ToLower(h), "cookie:") {
		h = strings.TrimSpace(h[len("cookie:"):])
	}
	if h == "" {
		return playwrightStorageState{}, fmt.Errorf("cookie_header is empty")
	}
	secure := strings.EqualFold(u.Scheme, "https")
	var cookies []playwrightCookie
	for _, pair := range strings.Split(h, ";") {
		pair = strings.TrimSpace(pair)
		eq := strings.IndexByte(pair, '=')
		if eq <= 0 {
			continue
		}
		name := strings.TrimSpace(pair[:eq])
		val := strings.TrimSpace(pair[eq+1:])
		if name == "" {
			continue
		}
		cookies = append(cookies, playwrightCookie{
			Name:     name,
			Value:    val,
			Domain:   u.Hostname(),
			Path:     "/",
			Expires:  -1,
			HTTPOnly: false,
			Secure:   secure,
			SameSite: "Lax",
		})
	}
	return playwrightStorageState{Cookies: cookies, Origins: []playwrightOrigin{}}, nil
}

func parseStorageStateJSON(raw string) (playwrightStorageState, error) {
	var st playwrightStorageState
	if err := json.Unmarshal([]byte(strings.TrimSpace(raw)), &st); err != nil {
		return playwrightStorageState{}, fmt.Errorf("invalid storage_state JSON: %w", err)
	}
	for i := range st.Cookies {
		if st.Cookies[i].Path == "" {
			st.Cookies[i].Path = "/"
		}
		if st.Cookies[i].SameSite == "" {
			st.Cookies[i].SameSite = "Lax"
		}
	}
	return st, nil
}

func parseHARToPlaywright(raw string) (playwrightStorageState, error) {
	var doc struct {
		Log struct {
			Entries []struct {
				Request struct {
					URL     string `json:"url"`
					Cookies []struct {
						Name  string `json:"name"`
						Value string `json:"value"`
					} `json:"cookies"`
					Headers []struct {
						Name  string `json:"name"`
						Value string `json:"value"`
					} `json:"headers"`
				} `json:"request"`
			} `json:"entries"`
		} `json:"log"`
	}
	if err := json.Unmarshal([]byte(strings.TrimSpace(raw)), &doc); err != nil {
		return playwrightStorageState{}, fmt.Errorf("invalid HAR JSON: %w", err)
	}
	seen := map[string]playwrightCookie{}
	for _, e := range doc.Log.Entries {
		u, err := url.Parse(e.Request.URL)
		if err != nil || u.Hostname() == "" {
			continue
		}
		host := u.Hostname()
		secure := strings.EqualFold(u.Scheme, "https")
		for _, c := range e.Request.Cookies {
			if c.Name == "" {
				continue
			}
			key := host + "\x00" + c.Name
			seen[key] = playwrightCookie{
				Name: c.Name, Value: c.Value, Domain: host, Path: "/",
				Expires: -1, Secure: secure, SameSite: "Lax",
			}
		}
		for _, h := range e.Request.Headers {
			if !strings.EqualFold(h.Name, "cookie") {
				continue
			}
			st, err := parseCookieHeaderToPlaywright(e.Request.URL, h.Value)
			if err != nil {
				continue
			}
			for _, c := range st.Cookies {
				seen[c.Domain+"\x00"+c.Name] = c
			}
		}
	}
	cookies := make([]playwrightCookie, 0, len(seen))
	for _, c := range seen {
		cookies = append(cookies, c)
	}
	sort.Slice(cookies, func(i, j int) bool {
		if cookies[i].Domain != cookies[j].Domain {
			return cookies[i].Domain < cookies[j].Domain
		}
		return cookies[i].Name < cookies[j].Name
	})
	return playwrightStorageState{Cookies: cookies, Origins: []playwrightOrigin{}}, nil
}

func mergeStorageStates(base, add playwrightStorageState) playwrightStorageState {
	byKey := map[string]playwrightCookie{}
	for _, c := range base.Cookies {
		byKey[c.Domain+"\x00"+c.Path+"\x00"+c.Name] = c
	}
	for _, c := range add.Cookies {
		byKey[c.Domain+"\x00"+c.Path+"\x00"+c.Name] = c
	}
	outCookies := make([]playwrightCookie, 0, len(byKey))
	for _, c := range byKey {
		outCookies = append(outCookies, c)
	}
	sort.Slice(outCookies, func(i, j int) bool {
		if outCookies[i].Domain != outCookies[j].Domain {
			return outCookies[i].Domain < outCookies[j].Domain
		}
		return outCookies[i].Name < outCookies[j].Name
	})
	origByURL := map[string]playwrightOrigin{}
	for _, o := range base.Origins {
		origByURL[o.Origin] = o
	}
	for _, o := range add.Origins {
		origByURL[o.Origin] = o
	}
	outOrigins := make([]playwrightOrigin, 0, len(origByURL))
	for _, o := range origByURL {
		outOrigins = append(outOrigins, o)
	}
	return playwrightStorageState{Cookies: outCookies, Origins: outOrigins}
}
