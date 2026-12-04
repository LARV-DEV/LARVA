"use client";

import * as React from "react";
import { PlusIcon, ShieldAlertIcon, Trash2Icon } from "lucide-react";
import { toast } from "sonner";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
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
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Switch } from "@/components/ui/switch";
import { api } from "@/lib/api";
import type { TrafficRewriteAction, TrafficRewriteRule } from "@/lib/types";

const ACTION_TYPES: { value: TrafficRewriteAction["type"]; label: string; phase?: "request" | "response" }[] = [
  { value: "set_header", label: "Set header (auth / cookie / custom)" },
  { value: "delete_header", label: "Delete header" },
  { value: "replace_header", label: "Replace header (regex)" },
  { value: "replace_body", label: "Replace body (regex)" },
  { value: "set_body", label: "Set body" },
  { value: "replace_url", label: "Replace URL path/query (regex)", phase: "request" },
  { value: "set_status", label: "Set HTTP status", phase: "response" },
];

export function RewriteRulesDialog({
  open,
  onOpenChange,
}: {
  open: boolean;
  onOpenChange: (open: boolean) => void;
}) {
  const [rules, setRules] = React.useState<TrafficRewriteRule[]>([]);
  const [loading, setLoading] = React.useState(false);
  const [busy, setBusy] = React.useState(false);

  // Quick-create form state
  const [name, setName] = React.useState("");
  const [phase, setPhase] = React.useState<"request" | "response">("request");
  const [host, setHost] = React.useState("");
  const [urlRegex, setUrlRegex] = React.useState("");
  const [actionType, setActionType] = React.useState<TrafficRewriteAction["type"]>("set_header");
  const [headerName, setHeaderName] = React.useState("Authorization");
  const [regex, setRegex] = React.useState("");
  const [value, setValue] = React.useState("");
  const [sensitive, setSensitive] = React.useState(true);
  const [enableNow, setEnableNow] = React.useState(true);

  const load = React.useCallback(async () => {
    setLoading(true);
    try {
      const res = await api.listRewriteRules();
      setRules(res.rules ?? []);
    } catch (e) {
      toast.error(`Failed to load rewrite rules: ${(e as Error).message}`);
    } finally {
      setLoading(false);
    }
  }, []);

  React.useEffect(() => {
    if (open) void load();
  }, [open, load]);

  const needsHeader = actionType === "set_header" || actionType === "delete_header" || actionType === "replace_header";
  const needsRegex = actionType === "replace_header" || actionType === "replace_body" || actionType === "replace_url";
  const needsValue = actionType !== "delete_header";

  async function handleCreate(e: React.FormEvent) {
    e.preventDefault();
    if (!name.trim()) {
      toast.error("Rule name is required");
      return;
    }
    const action: TrafficRewriteAction = {
      type: actionType,
      ...(needsHeader ? { name: headerName.trim() } : {}),
      ...(needsRegex ? { regex } : {}),
      ...(needsValue ? { value } : {}),
      ...(needsValue ? { sensitive } : {}),
    };
    setBusy(true);
    try {
      const created = await api.createRewriteRule({
        name: name.trim(),
        phase,
        priority: 100,
        matchers: {
          ...(host.trim() ? { host: host.trim() } : {}),
          ...(urlRegex.trim() ? { url_regex: urlRegex.trim() } : {}),
        },
        actions: [action],
        note: "",
      });
      if (enableNow) {
        await api.toggleRewriteRule(created.id, true);
      }
      toast.success(`Rewrite rule "${created.name}" created${enableNow ? " & enabled" : ""}`);
      setName("");
      setValue("");
      setRegex("");
      await load();
    } catch (err) {
      toast.error((err as Error).message);
    } finally {
      setBusy(false);
    }
  }

  async function handleToggle(r: TrafficRewriteRule) {
    setBusy(true);
    try {
      await api.toggleRewriteRule(r.id, !r.enabled);
      await load();
    } catch (err) {
      toast.error((err as Error).message);
    } finally {
      setBusy(false);
    }
  }

  async function handleDelete(r: TrafficRewriteRule) {
    setBusy(true);
    try {
      await api.deleteRewriteRule(r.id);
      toast.success(`Deleted "${r.name}"`);
      await load();
    } catch (err) {
      toast.error((err as Error).message);
    } finally {
      setBusy(false);
    }
  }

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent className="flex max-h-[85vh] flex-col sm:max-w-2xl">
        <DialogHeader>
          <DialogTitle>MITM Proxy Rewrite Rules</DialogTitle>
          <DialogDescription>
            Automatically inject auth headers, rotate session cookies, or modify requests/responses flowing through
            LARVA&apos;s recording proxy. Sensitive values are encrypted and never echoed back.
          </DialogDescription>
        </DialogHeader>

        <div className="flex min-h-0 flex-1 flex-col gap-4 overflow-y-auto pr-1">
          {/* Existing rules */}
          <div className="space-y-2">
            <div className="text-muted-foreground text-xs font-medium">
              Configured rules ({rules.length})
            </div>
            {loading ? (
              <p className="text-muted-foreground text-xs">Loading…</p>
            ) : rules.length === 0 ? (
              <p className="text-muted-foreground rounded-md border border-dashed p-3 text-center text-xs">
                No rewrite rules yet. Create one below to auto-inject headers or rewrite traffic.
              </p>
            ) : (
              <div className="space-y-1.5">
                {rules.map((r) => (
                  <div key={r.id} className="flex items-start justify-between gap-3 rounded-md border p-2.5 text-xs">
                    <div className="min-w-0 flex-1 space-y-1">
                      <div className="flex flex-wrap items-center gap-1.5">
                        <span className="font-medium">{r.name}</span>
                        <Badge variant="outline" className="text-[10px]">
                          {r.phase}
                        </Badge>
                        {r.matchers.host && (
                          <code className="bg-muted rounded px-1 py-0.5 text-[11px]">{r.matchers.host}</code>
                        )}
                        {r.matchers.url_regex && (
                          <code className="bg-muted rounded px-1 py-0.5 text-[11px]">/{r.matchers.url_regex}/</code>
                        )}
                      </div>
                      <div className="text-muted-foreground flex flex-wrap gap-2">
                        {r.actions.map((a, idx) => (
                          <span key={idx}>
                            <code>{a.type}</code>
                            {a.name ? ` ${a.name}` : ""}
                            {a.sensitive ? " (secret)" : a.value ? ` = ${a.value}` : ""}
                          </span>
                        ))}
                      </div>
                      {(r.load_error || r.last_error) && (
                        <div className="flex items-center gap-1 text-red-500">
                          <ShieldAlertIcon className="size-3 shrink-0" />
                          <span>{r.load_error || r.last_error?.message}</span>
                        </div>
                      )}
                    </div>
                    <div className="flex shrink-0 items-center gap-2">
                      <Switch checked={r.enabled} disabled={busy} onCheckedChange={() => void handleToggle(r)} />
                      <Button
                        size="sm"
                        variant="ghost"
                        className="h-7 px-1.5"
                        disabled={busy}
                        onClick={() => void handleDelete(r)}
                      >
                        <Trash2Icon className="size-3.5 text-red-500" />
                      </Button>
                    </div>
                  </div>
                ))}
              </div>
            )}
          </div>

          {/* Add new rule */}
          <form onSubmit={(e) => void handleCreate(e)} className="space-y-3 rounded-md border p-3">
            <div className="text-xs font-medium">Add new rewrite rule</div>
            <div className="grid grid-cols-1 gap-2.5 sm:grid-cols-2">
              <div className="space-y-1">
                <Label className="text-xs">Rule name</Label>
                <Input
                  className="h-8 text-xs"
                  placeholder="Inject Staging Bearer Token"
                  value={name}
                  onChange={(e) => setName(e.target.value)}
                />
              </div>
              <div className="space-y-1">
                <Label className="text-xs">Phase</Label>
                <Select value={phase} onValueChange={(v) => setPhase(v as "request" | "response")}>
                  <SelectTrigger className="h-8 text-xs">
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectItem value="request">request</SelectItem>
                    <SelectItem value="response">response</SelectItem>
                  </SelectContent>
                </Select>
              </div>
              <div className="space-y-1">
                <Label className="text-xs">Host matcher (exact or *.domain.com)</Label>
                <Input
                  className="h-8 font-mono text-xs"
                  placeholder="api.example.com"
                  value={host}
                  onChange={(e) => setHost(e.target.value)}
                />
              </div>
              <div className="space-y-1">
                <Label className="text-xs">URL regex (optional)</Label>
                <Input
                  className="h-8 font-mono text-xs"
                  placeholder="^/api/v1/"
                  value={urlRegex}
                  onChange={(e) => setUrlRegex(e.target.value)}
                />
              </div>
              <div className="space-y-1">
                <Label className="text-xs">Action</Label>
                <Select
                  value={actionType}
                  onValueChange={(v) => setActionType(v as TrafficRewriteAction["type"])}
                >
                  <SelectTrigger className="h-8 text-xs">
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    {ACTION_TYPES.filter((t) => !t.phase || t.phase === phase).map((t) => (
                      <SelectItem key={t.value} value={t.value}>
                        {t.label}
                      </SelectItem>
                    ))}
                  </SelectContent>
                </Select>
              </div>
              {needsHeader && (
                <div className="space-y-1">
                  <Label className="text-xs">Header name</Label>
                  <Input
                    className="h-8 font-mono text-xs"
                    placeholder="Authorization"
                    value={headerName}
                    onChange={(e) => setHeaderName(e.target.value)}
                  />
                </div>
              )}
              {needsRegex && (
                <div className="space-y-1">
                  <Label className="text-xs">Match regex</Label>
                  <Input
                    className="h-8 font-mono text-xs"
                    placeholder="old-pattern"
                    value={regex}
                    onChange={(e) => setRegex(e.target.value)}
                  />
                </div>
              )}
              {needsValue && (
                <div className="space-y-1 sm:col-span-2">
                  <Label className="text-xs">Value / Replacement</Label>
                  <Input
                    className="h-8 font-mono text-xs"
                    type={sensitive ? "password" : "text"}
                    placeholder="Bearer eyJhbGciOi..."
                    value={value}
                    onChange={(e) => setValue(e.target.value)}
                  />
                </div>
              )}
            </div>

            <div className="flex flex-wrap items-center justify-between gap-3 pt-1">
              <div className="flex items-center gap-4">
                {needsValue && (
                  <label className="flex items-center gap-2 text-xs">
                    <Switch checked={sensitive} onCheckedChange={setSensitive} />
                    <span>Sensitive (mask &amp; hide in traces)</span>
                  </label>
                )}
                <label className="flex items-center gap-2 text-xs">
                  <Switch checked={enableNow} onCheckedChange={setEnableNow} />
                  <span>Enable immediately</span>
                </label>
              </div>
              <Button size="sm" type="submit" disabled={busy || !name.trim()}>
                <PlusIcon className="size-3.5" /> Add rule
              </Button>
            </div>
          </form>
        </div>

        <DialogFooter>
          <Button variant="outline" onClick={() => onOpenChange(false)}>
            Close
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}
