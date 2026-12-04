"use client";

import * as React from "react";
import { HistoryIcon, PlusIcon, RefreshCwIcon, ShieldCheckIcon, Trash2Icon } from "lucide-react";
import { toast } from "sonner";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { api } from "@/lib/api";
import type { TargetExemption, TargetExemptionChange } from "@/lib/types";

export function TargetGateCard() {
  const [exemptions, setExemptions] = React.useState<TargetExemption[]>([]);
  const [derived, setDerived] = React.useState<TargetExemption[]>([]);
  const [history, setHistory] = React.useState<TargetExemptionChange[]>([]);
  const [showHistory, setShowHistory] = React.useState(false);
  const [loading, setLoading] = React.useState(false);
  const [saving, setSaving] = React.useState(false);

  const [host, setHost] = React.useState("");
  const [port, setPort] = React.useState("443");
  const [note, setNote] = React.useState("");

  const load = React.useCallback(() => {
    setLoading(true);
    api
      .targetGateExemptions()
      .then((res) => {
        setExemptions(res.exemptions ?? []);
        setDerived(res.derived ?? []);
      })
      .catch((e) => toast.error(`Failed to load target-gate exemptions: ${(e as Error).message}`))
      .finally(() => setLoading(false));
  }, []);

  React.useEffect(() => {
    load();
  }, [load]);

  const loadHistory = React.useCallback(() => {
    api
      .targetGateExemptionHistory()
      .then((res) => setHistory(res.changes ?? []))
      .catch(() => {});
  }, []);

  async function saveList(next: TargetExemption[], successMsg: string) {
    setSaving(true);
    try {
      const res = await api.setTargetGateExemptions(next);
      setExemptions(res.exemptions ?? []);
      toast.success(successMsg);
      if (showHistory) loadHistory();
    } catch (e) {
      toast.error((e as Error).message || "Failed to update exemptions");
    } finally {
      setSaving(false);
    }
  }

  function addExemption(e: React.FormEvent) {
    e.preventDefault();
    const h = host.trim();
    const p = Number(port);
    if (!h || !Number.isInteger(p) || p < 1 || p > 65535) {
      toast.error("Enter a valid host and port (1–65535)");
      return;
    }
    const next = [...exemptions, { host: h, port: p, note: note.trim() || undefined }];
    saveList(next, `Added exemption ${h}:${p}`).then(() => {
      setHost("");
      setNote("");
    });
  }

  function removeAt(idx: number) {
    const removed = exemptions[idx];
    const next = exemptions.filter((_, i) => i !== idx);
    saveList(next, `Removed exemption ${removed.host}:${removed.port}`);
  }

  return (
    <Card className="mb-4 break-inside-avoid md:mb-6">
      <CardHeader>
        <div className="flex items-center justify-between gap-2">
          <CardTitle className="flex items-center gap-2 text-base">
            <ShieldCheckIcon className="size-4" />
            Target Gate Exemptions
          </CardTitle>
          <div className="flex items-center gap-1.5">
            <Button
              variant="ghost"
              size="sm"
              className="h-7 px-2 text-xs"
              onClick={() => {
                const next = !showHistory;
                setShowHistory(next);
                if (next) loadHistory();
              }}
            >
              <HistoryIcon className="size-3.5" />
              History
            </Button>
            <Button variant="outline" size="sm" className="h-7 px-2" onClick={load} disabled={loading}>
              <RefreshCwIcon className={`size-3.5 ${loading ? "animate-spin" : ""}`} />
            </Button>
          </div>
        </div>
        <CardDescription>
          Exact <code className="font-mono text-xs">host:port</code> endpoints exempt from Target Gate approval prompts
          (for example lab proxies, OOB/Interactsh servers, or internal tooling). Every change is audit-logged.
        </CardDescription>
      </CardHeader>

      <CardContent className="flex flex-col gap-4">
        {derived.length > 0 && (
          <div className="space-y-1.5">
            <div className="text-xs font-medium text-muted-foreground">Auto-derived (LLM / proxy infrastructure)</div>
            <div className="flex flex-wrap gap-1.5">
              {derived.map((d) => (
                <Badge key={`${d.host}:${d.port}`} variant="secondary" className="font-mono text-[11px]">
                  {d.host}:{d.port}
                </Badge>
              ))}
            </div>
          </div>
        )}

        <form onSubmit={addExemption} className="grid grid-cols-1 gap-2 sm:grid-cols-[1fr_5.5rem_1fr_auto]">
          <Input
            placeholder="host (e.g. oast.pro)"
            value={host}
            onChange={(e) => setHost(e.target.value)}
            className="h-8 font-mono text-xs"
          />
          <Input
            placeholder="port"
            type="number"
            min={1}
            max={65535}
            value={port}
            onChange={(e) => setPort(e.target.value)}
            className="h-8 font-mono text-xs"
          />
          <Input
            placeholder="note (optional)"
            value={note}
            onChange={(e) => setNote(e.target.value)}
            className="h-8 text-xs"
          />
          <Button type="submit" size="sm" className="h-8" disabled={saving}>
            <PlusIcon className="size-3.5" /> Add
          </Button>
        </form>

        {exemptions.length > 0 ? (
          <div className="divide-y rounded-md border">
            {exemptions.map((ex, i) => (
              <div key={`${ex.host}:${ex.port}-${i}`} className="flex items-center justify-between gap-2 px-3 py-2">
                <div className="min-w-0">
                  <div className="font-mono text-xs font-medium">
                    {ex.host}:{ex.port}
                  </div>
                  {ex.note && <div className="truncate text-xs text-muted-foreground">{ex.note}</div>}
                </div>
                <Button
                  variant="ghost"
                  size="icon"
                  className="size-7 shrink-0 text-muted-foreground hover:text-destructive"
                  disabled={saving}
                  onClick={() => removeAt(i)}
                  aria-label={`Remove ${ex.host}:${ex.port}`}
                >
                  <Trash2Icon className="size-3.5" />
                </Button>
              </div>
            ))}
          </div>
        ) : (
          <p className="text-xs text-muted-foreground">No custom Target Gate exemptions configured.</p>
        )}

        {showHistory && (
          <div className="space-y-1.5 border-t pt-3">
            <div className="text-xs font-medium text-muted-foreground">Recent audit log ({history.length})</div>
            {history.length === 0 ? (
              <p className="text-xs text-muted-foreground">No exemption changes recorded yet.</p>
            ) : (
              <div className="max-h-40 space-y-1 overflow-y-auto text-xs">
                {history.slice(0, 15).map((h) => (
                  <div key={h.id} className="flex items-center justify-between gap-2 rounded bg-muted/40 px-2 py-1">
                    <span className="font-mono text-[11px]">{h.changed_by || "system"}</span>
                    <span className="truncate font-mono text-[10px] text-muted-foreground">{h.digest.slice(0, 12)}</span>
                    <span className="shrink-0 tabular-nums text-[11px] text-muted-foreground">
                      {new Date(h.changed_at).toLocaleString()}
                    </span>
                  </div>
                ))}
              </div>
            )}
          </div>
        )}
      </CardContent>
    </Card>
  );
}
