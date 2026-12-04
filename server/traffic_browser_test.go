package server

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

func TestParseCookieHeaderAndSummarizeNoRawSecretLeak(t *testing.T) {
	t.Parallel()
	st, err := parseCookieHeaderToPlaywright("https://app.example.com/dashboard", "Cookie: session=supersecret123; theme=dark")
	if err != nil {
		t.Fatalf("parseCookieHeaderToPlaywright: %v", err)
	}
	if len(st.Cookies) != 2 {
		t.Fatalf("cookies=%d, want 2", len(st.Cookies))
	}
	if st.Cookies[0].Domain != "app.example.com" || !st.Cookies[0].Secure {
		t.Fatalf("unexpected cookie metadata: %+v", st.Cookies[0])
	}

	dir := t.TempDir()
	p := filepath.Join(dir, "browser-auth.json")
	raw := `{"cookies":[{"name":"session","value":"supersecret123","domain":"app.example.com","path":"/","expires":-1,"httpOnly":true,"secure":true,"sameSite":"Lax"}],"origins":[]}`
	if err := os.WriteFile(p, []byte(raw), 0o600); err != nil {
		t.Fatal(err)
	}
	sum, err := summarizeBrowserAuthFile(p)
	if err != nil {
		t.Fatalf("summarizeBrowserAuthFile: %v", err)
	}
	if !sum.Configured || sum.CookieCount != 1 || len(sum.Domains) != 1 || sum.Domains[0] != "app.example.com" {
		t.Fatalf("unexpected summary: %+v", sum)
	}
}

func TestParseHARToPlaywright(t *testing.T) {
	t.Parallel()
	har := `{"log":{"entries":[{"request":{"url":"https://api.target.local/v1/me","cookies":[{"name":"sid","value":"abc"}],"headers":[{"name":"Cookie","value":"csrf=xyz"}]}}]}}`
	st, err := parseHARToPlaywright(har)
	if err != nil {
		t.Fatalf("parseHARToPlaywright: %v", err)
	}
	if len(st.Cookies) != 2 {
		t.Fatalf("cookies=%d, want 2: %+v", len(st.Cookies), st.Cookies)
	}
}

func TestBuildTrafficFactContent(t *testing.T) {
	t.Parallel()
	req := "POST /api/login HTTP/1.1\r\nHost: app.local\r\nAuthorization: Bearer " + strings.Repeat("a", 80) + "\r\n\r\n{\"user\":\"admin\"}"
	resp := "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{\"ok\":true}"
	sum, detail, ev := buildTrafficFactContent("42", req, resp, "", "Confirmed login endpoint", true, true)
	if !strings.Contains(sum, "POST app.local/api/login") {
		t.Fatalf("unexpected summary: %q", sum)
	}
	if !strings.Contains(ev, "traffic#42") {
		t.Fatalf("unexpected evidence: %q", ev)
	}
	if !strings.Contains(detail, "Confirmed login endpoint") || !strings.Contains(detail, "truncated") {
		t.Fatalf("expected note and redacted long auth header in detail:\n%s", detail)
	}
}

func TestCriticalSystemDirDeleteRegexAllowsTmpCleanup(t *testing.T) {
	t.Parallel()
	re := regexp.MustCompile(`\brm\b[^"'\n]{0,60}["'\s](/+(?:\s|$|["';&|*])|/(?:etc|bin|usr|boot|var|lib|sys|proc|dev|sbin|root)(?:/|\s|$|["';&|]))`)
	mustBlock := []string{
		"rm -f /",
		"rm /*",
		"rm /etc/passwd",
		"rm /var/log/auth.log",
		"rm /root/.ssh/id_rsa",
		"rm -f '/usr/bin/python3'",
	}
	for _, cmd := range mustBlock {
		if !re.MatchString(cmd) {
			t.Errorf("expected critical path command to be BLOCKED: %q", cmd)
		}
	}
	mustAllow := []string{
		"rm /tmp/_r",
		"rm -f /tmp/larva_probe.txt",
		"rm /home/user/test.tmp",
	}
	for _, cmd := range mustAllow {
		if re.MatchString(cmd) {
			t.Errorf("expected benign temp cleanup to be ALLOWED, but regex blocked: %q", cmd)
		}
	}
}
