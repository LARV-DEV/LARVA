"use client";

import * as React from "react";
import { SendIcon } from "lucide-react";
import { toast } from "sonner";

import { Button } from "@/components/ui/button";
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
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Textarea } from "@/components/ui/textarea";
import { api } from "@/lib/api";
import type { Task, TrafficExchange } from "@/lib/types";

export function InjectFactDialog({
  exchange,
  open,
  onOpenChange,
}: {
  exchange: TrafficExchange | null;
  open: boolean;
  onOpenChange: (open: boolean) => void;
}) {
  const [tasks, setTasks] = React.useState<Task[]>([]);
  const [taskId, setTaskId] = React.useState("");
  const [summary, setSummary] = React.useState("");
  const [note, setNote] = React.useState("");
  const [includeHeaders, setIncludeHeaders] = React.useState(true);
  const [includeBody, setIncludeBody] = React.useState(true);
  const [wakePlanner, setWakePlanner] = React.useState(true);
  const [saving, setSaving] = React.useState(false);

  React.useEffect(() => {
    if (!open || !exchange) return;
    setSummary(`Observed real HTTP ${exchange.method} ${exchange.host}${safePath(exchange.url)} (${exchange.status})`);
    setNote("");
    api
      .tasks()
      .then((res) => {
        const list = res.tasks ?? [];
        setTasks(list);
        if (list.length > 0 && !taskId) {
          const running = list.find((t) => t.status === "running") ?? list[0];
          setTaskId(running.id);
        }
      })
      .catch(() => {});
  }, [open, exchange]); // eslint-disable-line react-hooks/exhaustive-deps

  async function submit() {
    if (!exchange || !taskId) {
      toast.error("Select a target task first");
      return;
    }
    setSaving(true);
    try {
      const res = await api.injectTrafficFact({
        task_id: taskId,
        exchange_id: exchange.id,
        summary: summary.trim() || undefined,
        note: note.trim() || undefined,
        include_headers: includeHeaders,
        include_body: includeBody,
        wake_planner: wakePlanner,
      });
      toast.success(`Injected fact #${res.node_id} into task #${res.task_id}`);
      onOpenChange(false);
    } catch (e) {
      toast.error((e as Error).message || "Failed to inject evidence");
    } finally {
      setSaving(false);
    }
  }

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent className="sm:max-w-lg">
        <DialogHeader>
          <DialogTitle className="flex items-center gap-2">
            <SendIcon className="size-4" />
            Inject Real Traffic as Task Fact
          </DialogTitle>
          <DialogDescription>
            Adds this captured HTTP exchange to the task&apos;s exploration graph as a confirmed{" "}
            <code className="font-mono text-xs">operator_input</code> fact so the Planner &amp; Workers build on real
            observed endpoints.
          </DialogDescription>
        </DialogHeader>

        <div className="space-y-3">
          <div className="space-y-1.5">
            <Label>Target Task</Label>
            <Select value={taskId} onValueChange={setTaskId}>
              <SelectTrigger>
                <SelectValue placeholder="Choose a task…" />
              </SelectTrigger>
              <SelectContent>
                {tasks.map((t) => (
                  <SelectItem key={t.id} value={t.id}>
                    #{t.id} · {t.name || t.goal?.slice(0, 50) || "Untitled"} ({t.status})
                  </SelectItem>
                ))}
              </SelectContent>
            </Select>
          </div>

          <div className="space-y-1.5">
            <Label htmlFor="inject-summary">Fact Summary</Label>
            <Input
              id="inject-summary"
              value={summary}
              onChange={(e) => setSummary(e.target.value)}
              placeholder="One-sentence summary of this observed endpoint…"
            />
          </div>

          <div className="space-y-1.5">
            <Label htmlFor="inject-note">Operator Note / Guidance (optional)</Label>
            <Textarea
              id="inject-note"
              rows={3}
              value={note}
              onChange={(e) => setNote(e.target.value)}
              placeholder="e.g. Authenticated admin API endpoint captured from Firefox — test IDOR on user_id parameter"
            />
          </div>

          <div className="flex flex-wrap gap-4 pt-1 text-xs text-muted-foreground">
            <label className="flex cursor-pointer items-center gap-2">
              <Checkbox checked={includeHeaders} onCheckedChange={(v) => setIncludeHeaders(v === true)} />
              Include headers
            </label>
            <label className="flex cursor-pointer items-center gap-2">
              <Checkbox checked={includeBody} onCheckedChange={(v) => setIncludeBody(v === true)} />
              Include body snippet
            </label>
            <label className="flex cursor-pointer items-center gap-2">
              <Checkbox checked={wakePlanner} onCheckedChange={(v) => setWakePlanner(v === true)} />
              Wake planner immediately
            </label>
          </div>
        </div>

        <DialogFooter>
          <Button variant="outline" onClick={() => onOpenChange(false)}>
            Cancel
          </Button>
          <Button onClick={submit} disabled={saving || !taskId}>
            {saving ? "Injecting…" : "Inject Fact"}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}

function safePath(rawUrl: string): string {
  try {
    const u = new URL(rawUrl);
    return u.pathname + (u.search ? u.search.slice(0, 60) : "");
  } catch {
    return rawUrl;
  }
}
