package server

import (
	"testing"
)

func TestNormalizeSyncDomain(t *testing.T) {
	t.Parallel()
	cases := map[string]string{
		"https://API.Example.COM/v1": "api.example.com",
		"*.sub.target.org":           "sub.target.org",
		"example.com:8443":           "example.com",
		"bad;rm -rf /":               "",
		"localhost":                  "",
	}
	for in, want := range cases {
		if got := normalizeSyncDomain(in); got != want {
			t.Errorf("normalizeSyncDomain(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestParseCrtshJSON(t *testing.T) {
	t.Parallel()
	raw := []byte(`[{"name_value":"*.api.example.com\nadmin.example.com"},{"name_value":"unrelated.other.com"}]`)
	got, err := parseCrtshJSON(raw, "example.com")
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || got[0] != "admin.example.com" || got[1] != "api.example.com" {
		t.Fatalf("got %v, want [admin.example.com api.example.com]", got)
	}
}

func TestParseNmapXMLAssets(t *testing.T) {
	t.Parallel()
	xmlDoc := `<?xml version="1.0"?>
<nmaprun>
  <host>
    <address addr="10.10.0.5" addrtype="ipv4"/>
    <hostnames><hostname name="app.lab.local"/></hostnames>
    <ports>
      <port protocol="tcp" portid="443"><state state="open"/><service name="https" product="nginx" version="1.25"/></port>
      <port protocol="tcp" portid="22"><state state="open"/><service name="ssh"/></port>
      <port protocol="tcp" portid="8081"><state state="closed"/><service name="http"/></port>
    </ports>
  </host>
</nmaprun>`
	if got := detectImportFormat(xmlDoc); got != "nmap_xml" {
		t.Fatalf("detectImportFormat = %q, want nmap_xml", got)
	}
	b, err := parseNmapXMLAssets(xmlDoc)
	if err != nil {
		t.Fatal(err)
	}
	if len(b.ips) != 1 || len(b.ips[0].OpenPorts) != 2 {
		t.Fatalf("unexpected ips: %+v", b.ips)
	}
	if len(b.httpServices) != 1 || b.httpServices[0].URL != "https://app.lab.local" {
		t.Fatalf("unexpected httpServices: %+v", b.httpServices)
	}
	if len(b.otherServices) != 1 || b.otherServices[0].Port != 22 {
		t.Fatalf("unexpected otherServices: %+v", b.otherServices)
	}
}

func TestParseOpenAPIAssets(t *testing.T) {
	t.Parallel()
	spec := `{"openapi":"3.0.0","servers":[{"url":"https://api.target.io/v1"}],"paths":{"/users/{id}":{"get":{"parameters":[{"name":"id","in":"path"}]},"post":{}}}}`
	if got := detectImportFormat(spec); got != "openapi" {
		t.Fatalf("detectImportFormat = %q, want openapi", got)
	}
	b, err := parseOpenAPIAssets(spec, "")
	if err != nil {
		t.Fatal(err)
	}
	if len(b.endpoints) != 2 {
		t.Fatalf("endpoints=%d, want 2: %+v", len(b.endpoints), b.endpoints)
	}
}

func TestParseJSONLAndTextAssets(t *testing.T) {
	t.Parallel()
	jsonl := "{\"url\":\"https://portal.example.com/login\",\"status_code\":200,\"title\":\"Login\",\"tech\":[\"Next.js\"],\"host_ip\":\"1.2.3.4\"}\n{\"request\":{\"endpoint\":\"https://portal.example.com/api/v2/me\",\"method\":\"POST\"}}"
	b := parseJSONLAssets(jsonl)
	if len(b.httpServices) != 1 || len(b.endpoints) != 2 {
		t.Fatalf("jsonl parsed http=%d ep=%d", len(b.httpServices), len(b.endpoints))
	}

	txt := "# comment\nhttps://app.example.com/admin\n192.168.1.10\ndb.example.com:5432\nmail.example.com\n"
	tb := parseTextListAssets(txt)
	if len(tb.httpServices) != 1 || len(tb.endpoints) != 1 || len(tb.ips) != 1 || len(tb.otherServices) != 1 || len(tb.subdomains) != 3 {
		t.Fatalf("text parsed: http=%d ep=%d ips=%d other=%d subs=%d", len(tb.httpServices), len(tb.endpoints), len(tb.ips), len(tb.otherServices), len(tb.subdomains))
	}
}

func TestTrafficNoiseFilters(t *testing.T) {
	t.Parallel()
	if !isTelemetryHost("www.google-analytics.com") || isTelemetryHost("api.target.com") {
		t.Fatal("telemetry host filter mismatch")
	}
	if !isStaticTrafficExchange("https://app.target.com/static/logo.png", "image/png") {
		t.Fatal("static asset should be filtered")
	}
	if isStaticTrafficExchange("https://app.target.com/api/v1/users", "application/json") {
		t.Fatal("API JSON endpoint must not be filtered as static")
	}
}
