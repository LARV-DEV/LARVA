"use client";

import * as React from "react";
import { FileUpIcon, GlobeIcon, Loader2Icon, RadioTowerIcon, SparklesIcon } from "lucide-react";
import { toast } from "sonner";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Checkbox } from "@/components/ui/checkbox";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Textarea } from "@/components/ui/textarea";
import { api } from "@/lib/api";

// ── 1. Passive Recon Panel (crt.sh + subfinder + httpx) ────────────────────────────────

export function PassiveReconPanel() {
  const [domain, setDomain] = React.useState("");
  const [useCrtsh, setUseCrtsh] = React.useState(true);
  const [useSubfinder, setUseSubfinder] = React.useState(true);
  const [probeHttpx, setProbeHttpx] = React.useState(true);
  const [running, setRunning] = React.useState(false);
  const [result, setResult] = React.useState<{
    domain: string;
    root_domains: number;
    subdomains: number;
    services: number;
    ips: number;
    sample: string[];
    warnings?: string[];
  } | null>(null);

  async function run(e: React.FormEvent) {
    e.preventDefault();
    if (!domain.trim()) {
      toast.error("Enter a root domain (e.g. example.com)");
      return;
    }
    setRunning(true);
    try {
      const res = await api.syncPassive({
        domain: domain.trim(),
        use_crtsh: useCrtsh,
        use_subfinder: useSubfinder,
        probe_httpx: probeHttpx,
      });
      setResult(res);
      toast.success(`Synced ${res.subdomains} subdomain(s) and ${res.services} live HTTP service(s) for ${res.domain}`);
    } catch (err) {
      toast.error((err as Error).message || "Passive sync failed");
    } finally {
      setRunning(false);
    }
  }

  return (
    <Card>
      <CardHeader>
        <CardTitle className="flex items-center gap-2 text-base">
          <GlobeIcon className="size-4" />
          Passive Subdomain Discovery &amp; Live HTTP Probing
        </CardTitle>
        <CardDescription>
          Zero API key required. Discovers subdomains via Certificate Transparency (<code>crt.sh</code>) and{" "}
          <code>subfinder</code>, optionally probes live web apps with <code>httpx</code> (status, title, tech stack,
          IP), and deduplicates everything directly into <strong>Assets</strong>.
        </CardDescription>
      </CardHeader>
      <CardContent className="space-y-4">
        <form onSubmit={run} className="space-y-4">
          <div className="flex flex-wrap items-end gap-3">
            <div className="min-w-[16rem] flex-1 space-y-1.5">
              <Label htmlFor="sync-passive-domain">Target Root Domain</Label>
              <Input
                id="sync-passive-domain"
                placeholder="example.com"
                value={domain}
                onChange={(e) => setDomain(e.target.value)}
                className="font-mono"
              />
            </div>
            <Button type="submit" disabled={running}>
              {running ? <Loader2Icon className="size-4 animate-spin" /> : <SparklesIcon className="size-4" />}
              {running ? "Discovering…" : "Run Passive Sync"}
            </Button>
          </div>

          <div className="flex flex-wrap gap-5 text-sm">
            <label className="flex cursor-pointer items-center gap-2">
              <Checkbox checked={useCrtsh} onCheckedChange={(v) => setUseCrtsh(v === true)} />
              <span>crt.sh (Certificate Transparency)</span>
            </label>
            <label className="flex cursor-pointer items-center gap-2">
              <Checkbox checked={useSubfinder} onCheckedChange={(v) => setUseSubfinder(v === true)} />
              <span>subfinder (passive sources)</span>
            </label>
            <label className="flex cursor-pointer items-center gap-2">
              <Checkbox checked={probeHttpx} onCheckedChange={(v) => setProbeHttpx(v === true)} />
              <span>Probe live HTTP/HTTPS with httpx (title + tech + IP)</span>
            </label>
          </div>
        </form>

        {result && (
          <div className="space-y-3 rounded-lg border bg-muted/30 p-4">
            <div className="flex flex-wrap items-center gap-2">
              <Badge variant="outline" className="font-mono">
                {result.domain}
              </Badge>
              <Badge variant="secondary">{result.subdomains} subdomains</Badge>
              <Badge variant="secondary">{result.services} live HTTP services</Badge>
              <Badge variant="secondary">{result.ips} IPs</Badge>
            </div>
            {result.warnings && result.warnings.length > 0 && (
              <div className="space-y-1 text-xs text-amber-600 dark:text-amber-400">
                {result.warnings.map((w, i) => (
                  <div key={i}>Warning: {w}</div>
                ))}
              </div>
            )}
            {result.sample.length > 0 && (
              <div className="space-y-1">
                <div className="text-xs font-medium text-muted-foreground">
                  Sample discovered hosts (first {result.sample.length})
                </div>
                <div className="flex flex-wrap gap-1.5">
                  {result.sample.map((h) => (
                    <Badge key={h} variant="outline" className="font-mono text-[11px]">
                      {h}
                    </Badge>
                  ))}
                </div>
              </div>
            )}
          </div>
        )}
      </CardContent>
    </Card>
  );
}

// ── 2. Universal Scan / OpenAPI / List Importer ────────────────────────────────────────

export function ImportAssetsPanel() {
  const [format, setFormat] = React.useState("auto");
  const [baseUrl, setBaseUrl] = React.useState("");
  const [content, setContent] = React.useState("");
  const [importing, setImporting] = React.useState(false);
  const [result, setResult] = React.useState<{
    detected_format: string;
    subdomains: number;
    ips: number;
    services: number;
    endpoints: number;
    skipped: number;
    warnings?: string[];
  } | null>(null);

  async function onFileChange(e: React.ChangeEvent<HTMLInputElement>) {
    const file = e.target.files?.[0];
    if (!file) return;
    try {
      const txt = await file.text();
      setContent(txt);
      toast.success(`Loaded ${file.name} (${(file.size / 1024).toFixed(1)} KB)`);
    } catch {
      toast.error("Failed to read file");
    }
  }

  async function run(e: React.FormEvent) {
    e.preventDefault();
    if (!content.trim()) {
      toast.error("Paste scan output, OpenAPI JSON, or a list of targets first");
      return;
    }
    setImporting(true);
    try {
      const res = await api.syncImport({
        format,
        content,
        base_url: baseUrl.trim() || undefined,
      });
      setResult(res);
      toast.success(
        `Imported (${res.detected_format}): ${res.subdomains} subdomains, ${res.ips} IPs, ${res.services} services, ${res.endpoints} endpoints`,
      );
    } catch (err) {
      toast.error((err as Error).message || "Import failed");
    } finally {
      setImporting(false);
    }
  }

  return (
    <Card>
      <CardHeader>
        <CardTitle className="flex items-center gap-2 text-base">
          <FileUpIcon className="size-4" />
          Import Scans, OpenAPI / Swagger &amp; Target Lists
        </CardTitle>
        <CardDescription>
          Auto-detects <strong>Nmap XML</strong> (<code>nmap -oX</code>), <strong>OpenAPI / Swagger JSON</strong>{" "}
          (imports all API endpoints + parameters), <strong>httpx / subfinder / katana JSONL</strong>, or plain
          line-separated URLs, domains, IPs, and <code>host:port</code> entries.
        </CardDescription>
      </CardHeader>
      <CardContent className="space-y-4">
        <form onSubmit={run} className="space-y-4">
          <div className="grid grid-cols-1 gap-3 md:grid-cols-3">
            <div className="space-y-1.5">
              <Label>Format</Label>
              <Select value={format} onValueChange={setFormat}>
                <SelectTrigger>
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="auto">Auto-detect</SelectItem>
                  <SelectItem value="nmap_xml">Nmap XML (-oX)</SelectItem>
                  <SelectItem value="openapi">OpenAPI / Swagger JSON</SelectItem>
                  <SelectItem value="jsonl">httpx / katana / subfinder JSONL</SelectItem>
                  <SelectItem value="text">Plain text (URLs / domains / IPs)</SelectItem>
                </SelectContent>
              </Select>
            </div>

            <div className="space-y-1.5">
              <Label htmlFor="sync-import-file">Upload file (optional)</Label>
              <Input
                id="sync-import-file"
                type="file"
                accept=".xml,.json,.jsonl,.txt,.csv,.list"
                onChange={onFileChange}
              />
            </div>

            <div className="space-y-1.5">
              <Label htmlFor="sync-import-base">Base URL override (for OpenAPI)</Label>
              <Input
                id="sync-import-base"
                placeholder="https://api.example.com"
                value={baseUrl}
                onChange={(e) => setBaseUrl(e.target.value)}
                className="font-mono"
              />
            </div>
          </div>

          <div className="space-y-1.5">
            <Label htmlFor="sync-import-content">Paste Nmap XML / OpenAPI JSON / JSONL / Target List</Label>
            <Textarea
              id="sync-import-content"
              rows={9}
              className="font-mono text-xs"
              placeholder={
                "Examples:\nhttps://api.example.com/v1/users\n10.10.0.5\napp.example.com:8443\n— or paste Nmap XML / OpenAPI JSON / httpx JSONL —"
              }
              value={content}
              onChange={(e) => setContent(e.target.value)}
            />
          </div>

          <div className="flex justify-end">
            <Button type="submit" disabled={importing}>
              {importing ? <Loader2Icon className="size-4 animate-spin" /> : <FileUpIcon className="size-4" />}
              {importing ? "Importing…" : "Import into Assets"}
            </Button>
          </div>
        </form>

        {result && (
          <div className="flex flex-wrap items-center gap-2 rounded-lg border bg-muted/30 p-3">
            <Badge variant="outline" className="font-mono">
              format: {result.detected_format}
            </Badge>
            <Badge variant="secondary">{result.subdomains} subdomains</Badge>
            <Badge variant="secondary">{result.ips} IPs</Badge>
            <Badge variant="secondary">{result.services} services</Badge>
            <Badge variant="secondary">{result.endpoints} endpoints</Badge>
            {result.skipped > 0 && <Badge variant="outline">{result.skipped} skipped</Badge>}
          </div>
        )}
      </CardContent>
    </Card>
  );
}

// ── 3. Sync Assets Directly from MITM Traffic Recorder ─────────────────────────────────

export function TrafficSyncPanel() {
  const [hostFilter, setHostFilter] = React.useState("");
  const [skipStatic, setSkipStatic] = React.useState(true);
  const [skipTelemetry, setSkipTelemetry] = React.useState(true);
  const [includeEndpoints, setIncludeEndpoints] = React.useState(true);
  const [limit, setLimit] = React.useState("1000");
  const [running, setRunning] = React.useState(false);
  const [result, setResult] = React.useState<{
    scanned: number;
    subdomains: number;
    ips: number;
    services: number;
    endpoints: number;
    skipped_noise: number;
  } | null>(null);

  async function run(e: React.FormEvent) {
    e.preventDefault();
    setRunning(true);
    try {
      const res = await api.syncTraffic({
        host_filter: hostFilter.trim() || undefined,
        skip_static: skipStatic,
        skip_telemetry: skipTelemetry,
        include_endpoints: includeEndpoints,
        limit: Number(limit) || 1000,
      });
      setResult(res);
      toast.success(
        `Synced from ${res.scanned} traffic exchanges: ${res.subdomains} subdomains, ${res.services} services, ${res.endpoints} endpoints`,
      );
    } catch (err) {
      toast.error((err as Error).message || "Traffic sync failed");
    } finally {
      setRunning(false);
    }
  }

  return (
    <Card>
      <CardHeader>
        <CardTitle className="flex items-center gap-2 text-base">
          <RadioTowerIcon className="size-4" />
          Sync Real Assets from Captured Traffic
        </CardTitle>
        <CardDescription>
          Extracts real hosts, live HTTP services, and API endpoints observed in LARVA&apos;s MITM proxy (for example
          from your logged-in Firefox or Browser MCP exploration) while filtering out static files and third-party
          analytics.
        </CardDescription>
      </CardHeader>
      <CardContent className="space-y-4">
        <form onSubmit={run} className="space-y-4">
          <div className="flex flex-wrap items-end gap-3">
            <div className="min-w-[14rem] flex-1 space-y-1.5">
              <Label htmlFor="sync-traffic-host">Host filter (optional substring)</Label>
              <Input
                id="sync-traffic-host"
                placeholder="Leave blank for all hosts, or e.g. target.com"
                value={hostFilter}
                onChange={(e) => setHostFilter(e.target.value)}
                className="font-mono"
              />
            </div>
            <div className="w-32 space-y-1.5">
              <Label htmlFor="sync-traffic-limit">Max exchanges</Label>
              <Input
                id="sync-traffic-limit"
                type="number"
                min={50}
                max={5000}
                value={limit}
                onChange={(e) => setLimit(e.target.value)}
              />
            </div>
            <Button type="submit" disabled={running}>
              {running ? <Loader2Icon className="size-4 animate-spin" /> : <RadioTowerIcon className="size-4" />}
              {running ? "Syncing…" : "Sync from Traffic"}
            </Button>
          </div>

          <div className="flex flex-wrap gap-5 text-sm">
            <label className="flex cursor-pointer items-center gap-2">
              <Checkbox checked={skipStatic} onCheckedChange={(v) => setSkipStatic(v === true)} />
              <span>Skip static files (.css, images, fonts, source maps)</span>
            </label>
            <label className="flex cursor-pointer items-center gap-2">
              <Checkbox checked={skipTelemetry} onCheckedChange={(v) => setSkipTelemetry(v === true)} />
              <span>Skip third-party telemetry &amp; CDNs</span>
            </label>
            <label className="flex cursor-pointer items-center gap-2">
              <Checkbox checked={includeEndpoints} onCheckedChange={(v) => setIncludeEndpoints(v === true)} />
              <span>Extract API / application endpoints &amp; query params</span>
            </label>
          </div>
        </form>

        {result && (
          <div className="flex flex-wrap items-center gap-2 rounded-lg border bg-muted/30 p-3">
            <Badge variant="outline">{result.scanned} scanned</Badge>
            <Badge variant="secondary">{result.subdomains} subdomains</Badge>
            <Badge variant="secondary">{result.ips} IPs</Badge>
            <Badge variant="secondary">{result.services} services</Badge>
            <Badge variant="secondary">{result.endpoints} endpoints</Badge>
            <Badge variant="outline">{result.skipped_noise} noise skipped</Badge>
          </div>
        )}
      </CardContent>
    </Card>
  );
}
