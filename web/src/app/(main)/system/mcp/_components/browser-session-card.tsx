"use client";

import * as React from "react";
import { CookieIcon, ShieldCheckIcon, Trash2Icon, UploadIcon } from "lucide-react";
import { toast } from "sonner";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent } from "@/components/ui/card";
import { Checkbox } from "@/components/ui/checkbox";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { Textarea } from "@/components/ui/textarea";
import { api } from "@/lib/api";
import type { BrowserSessionSummary } from "@/lib/types";

export function BrowserSessionCard({ onChanged }: { onChanged?: () => void }) {
  const [summary, setSummary] = React.useState<BrowserSessionSummary | null>(null);
  const [open, setOpen] = React.useState(false);
  const [tab, setTab] = React.useState<"cookie_header" | "har" | "storage_state">("cookie_header");
  const [url, setUrl] = React.useState("");
  const [cookieHeader, setCookieHeader] = React.useState("");
  const [payload, setPayload] = React.useState("");
  const [merge, setMerge] = React.useState(true);
  const [saving, setSaving] = React.useState(false);

  const load = React.useCallback(() => {
    api
      .browserSession()
      .then(setSummary)
      .catch(() => {});
  }, []);

  React.useEffect(() => {
    load();
  }, [load]);

  async function onFileSelect(e: React.ChangeEvent<HTMLInputElement>) {
    const file = e.target.files?.[0];
    if (!file) return;
    try {
      const text = await file.text();
      setPayload(text);
      if (file.name.toLowerCase().endsWith(".har")) {
        setTab("har");
      } else {
        setTab("storage_state");
      }
      toast.success(`Loaded ${file.name}`);
    } catch {
      toast.error("Failed to read file");
    }
  }

  async function save() {
    setSaving(true);
    try {
      const res = await api.saveBrowserSession({
        mode: tab,
        url: tab === "cookie_header" ? url : undefined,
        cookie_header: tab === "cookie_header" ? cookieHeader : undefined,
        payload: tab !== "cookie_header" ? payload : undefined,
        merge,
      });
      setSummary(res);
      setOpen(false);
      setCookieHeader("");
      setPayload("");
      toast.success(`Browser session active (${res.cookie_count} cookies across ${res.domains.length} domain(s))`);
      onChanged?.();
    } catch (e) {
      toast.error((e as Error).message || "Failed to save browser session");
    } finally {
      setSaving(false);
    }
  }

  async function clear() {
    if (!confirm("Remove the saved authenticated browser session (data/browser-auth.json)?")) return;
    try {
      const res = await api.deleteBrowserSession();
      setSummary(res);
      toast.success("Browser auth session cleared");
      onChanged?.();
    } catch (e) {
      toast.error((e as Error).message || "Failed to clear session");
    }
  }

  return (
    <>
      <Card className="border-dashed">
        <CardContent className="flex flex-wrap items-center justify-between gap-3 py-3">
          <div className="flex min-w-0 items-center gap-3">
            <div className="flex size-8 shrink-0 items-center justify-center rounded-md bg-muted">
              {summary?.configured ? (
                <ShieldCheckIcon className="size-4 text-emerald-500" />
              ) : (
                <CookieIcon className="size-4 text-muted-foreground" />
              )}
            </div>
            <div className="min-w-0">
              <div className="flex flex-wrap items-center gap-2">
                <span className="text-sm font-medium">Authenticated Browser Session (Firefox / HAR / Cookies)</span>
                {summary?.configured ? (
                  <Badge variant="outline" className="border-emerald-500/40 bg-emerald-500/10 text-[10px] text-emerald-600 dark:text-emerald-400">
                    {summary.cookie_count} cookies · {summary.domains.length} domain(s)
                  </Badge>
                ) : (
                  <Badge variant="secondary" className="text-[10px]">
                    Not configured
                  </Badge>
                )}
              </div>
              <p className="mt-0.5 truncate text-xs text-muted-foreground">
                {summary?.configured && summary.domains.length > 0
                  ? `Auto-mounted in Playwright Browser MCP for: ${summary.domains.slice(0, 6).join(", ")}${summary.domains.length > 6 ? ` +${summary.domains.length - 6}` : ""}`
                  : "Import cookies from your logged-in Firefox session or HAR export so Browser MCP explores authenticated endpoints."}
              </p>
            </div>
          </div>
          <div className="flex shrink-0 items-center gap-2">
            <Button size="sm" variant="outline" onClick={() => setOpen(true)}>
              <UploadIcon className="size-3.5" />
              {summary?.configured ? "Update Session" : "Import Session"}
            </Button>
            {summary?.configured && (
              <Button size="sm" variant="ghost" className="text-destructive hover:text-destructive" onClick={clear}>
                <Trash2Icon className="size-3.5" />
              </Button>
            )}
          </div>
        </CardContent>
      </Card>

      <Dialog open={open} onOpenChange={setOpen}>
        <DialogContent className="sm:max-w-xl">
          <DialogHeader>
            <DialogTitle>Import Authenticated Browser Session</DialogTitle>
            <DialogDescription>
              Saves cookies to <code className="font-mono text-xs">data/browser-auth.json</code> (mode 0600) and
              automatically attaches <code className="font-mono text-xs">--storage-state</code> to Playwright Browser MCP.
            </DialogDescription>
          </DialogHeader>

          <Tabs value={tab} onValueChange={(v) => setTab(v as typeof tab)}>
            <TabsList className="grid w-full grid-cols-3">
              <TabsTrigger value="cookie_header">Cookie Header</TabsTrigger>
              <TabsTrigger value="har">HAR Export</TabsTrigger>
              <TabsTrigger value="storage_state">storageState JSON</TabsTrigger>
            </TabsList>

            <TabsContent value="cookie_header" className="mt-3 space-y-3">
              <div className="space-y-1.5">
                <Label htmlFor="bs-url">Target URL</Label>
                <Input
                  id="bs-url"
                  placeholder="https://app.example.com"
                  value={url}
                  onChange={(e) => setUrl(e.target.value)}
                />
              </div>
              <div className="space-y-1.5">
                <Label htmlFor="bs-cookie">Cookie Header (from Firefox DevTools → Network → Request Headers)</Label>
                <Textarea
                  id="bs-cookie"
                  rows={5}
                  className="font-mono text-xs"
                  placeholder="session_id=abc123; csrftoken=xyz789; ..."
                  value={cookieHeader}
                  onChange={(e) => setCookieHeader(e.target.value)}
                />
              </div>
            </TabsContent>

            <TabsContent value="har" className="mt-3 space-y-3">
              <div className="space-y-1.5">
                <Label htmlFor="bs-file-har">Upload .har file (Firefox/Chrome Network → Save All As HAR)</Label>
                <Input id="bs-file-har" type="file" accept=".har,.json" onChange={onFileSelect} />
              </div>
              <div className="space-y-1.5">
                <Label htmlFor="bs-har-raw">Or paste HAR JSON</Label>
                <Textarea
                  id="bs-har-raw"
                  rows={5}
                  className="font-mono text-xs"
                  placeholder='{"log":{"entries":[...]}}'
                  value={payload}
                  onChange={(e) => setPayload(e.target.value)}
                />
              </div>
            </TabsContent>

            <TabsContent value="storage_state" className="mt-3 space-y-3">
              <div className="space-y-1.5">
                <Label htmlFor="bs-file-json">Upload browser-auth.json (e.g. from scripts/export_browser_session.py)</Label>
                <Input id="bs-file-json" type="file" accept=".json" onChange={onFileSelect} />
              </div>
              <div className="space-y-1.5">
                <Label htmlFor="bs-json-raw">Or paste Playwright storageState JSON</Label>
                <Textarea
                  id="bs-json-raw"
                  rows={5}
                  className="font-mono text-xs"
                  placeholder='{"cookies":[...],"origins":[]}'
                  value={payload}
                  onChange={(e) => setPayload(e.target.value)}
                />
              </div>
            </TabsContent>
          </Tabs>

          <label className="flex cursor-pointer items-center gap-2 text-xs text-muted-foreground">
            <Checkbox checked={merge} onCheckedChange={(v) => setMerge(v === true)} />
            Merge with existing cookies (uncheck to replace entire session)
          </label>

          <DialogFooter>
            <Button variant="outline" onClick={() => setOpen(false)}>
              Cancel
            </Button>
            <Button onClick={save} disabled={saving}>
              {saving ? "Saving…" : "Save & Attach to Browser MCP"}
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </>
  );
}
