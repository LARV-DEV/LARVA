"use client";

import * as React from "react";
import { BrainIcon, RefreshCwIcon, SparklesIcon } from "lucide-react";
import { toast } from "sonner";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { api } from "@/lib/api";
import type { TaskLessonsResponse, TaskOutcome } from "@/lib/types";

function fmtTokens(n: number): string {
  if (n >= 1_000_000) return `${(n / 1_000_000).toFixed(2)}M`;
  if (n >= 1_000) return `${(n / 1_000).toFixed(1)}k`;
  return String(n);
}

function fmtWall(sec: number): string {
  if (sec < 60) return `${sec}s`;
  const m = Math.floor(sec / 60);
  const s = sec % 60;
  if (m < 60) return `${m}m ${s}s`;
  const h = Math.floor(m / 60);
  return `${h}h ${m % 60}m`;
}

export function OutcomeLessonsCard({ taskId }: { taskId: string }) {
  const [outcome, setOutcome] = React.useState<TaskOutcome | null>(null);
  const [lessons, setLessons] = React.useState<TaskLessonsResponse | null>(null);
  const [extracting, setExtracting] = React.useState(false);

  const load = React.useCallback(async () => {
    const [oRes, lRes] = await Promise.allSettled([api.taskOutcome(taskId), api.taskLessons(taskId)]);
    if (oRes.status === "fulfilled") setOutcome(oRes.value);
    if (lRes.status === "fulfilled") setLessons(lRes.value);
  }, [taskId]);

  React.useEffect(() => {
    void load();
  }, [load]);

  async function handleExtract() {
    setExtracting(true);
    try {
      const res = await api.extractTaskLessons(taskId);
      toast.success(`Extracted ${res.extracted} lesson(s) from task #${taskId}`);
      await load();
    } catch (e) {
      toast.error(`Lesson extraction failed: ${(e as Error).message}`);
    } finally {
      setExtracting(false);
    }
  }

  if (!outcome && !lessons) return null;

  const totalTokens = outcome ? outcome.tokens.input_tokens + outcome.tokens.output_tokens : 0;
  const tokensPerConfirmed =
    outcome && outcome.findings.confirmed > 0 ? Math.round(totalTokens / outcome.findings.confirmed) : null;

  return (
    <Card>
      <CardHeader className="flex flex-row items-center justify-between gap-2 space-y-0">
        <CardTitle className="flex items-center gap-2 text-base">
          <BrainIcon className="size-4 text-primary" /> Outcome Scorecard &amp; RSI Lessons
          {lessons && (
            <Badge variant="outline" className="text-[10px] uppercase">
              RSI: {lessons.mode}
            </Badge>
          )}
        </CardTitle>
        <div className="flex items-center gap-1.5">
          <Button size="sm" variant="outline" className="h-7 text-xs" onClick={() => void load()}>
            <RefreshCwIcon className="size-3" /> Refresh
          </Button>
          <Button size="sm" variant="outline" className="h-7 text-xs" disabled={extracting} onClick={() => void handleExtract()}>
            <SparklesIcon className="size-3" /> {extracting ? "Extracting…" : "Extract lessons"}
          </Button>
        </div>
      </CardHeader>
      <CardContent className="space-y-4">
        {outcome && (
          <div className="grid grid-cols-2 gap-2.5 sm:grid-cols-5">
            <div className="rounded-md border p-2.5">
              <div className="text-muted-foreground text-[11px]">Confirmed / Total</div>
              <div className="text-base font-semibold tabular-nums">
                {outcome.findings.confirmed} / {outcome.findings.total}
              </div>
              <div className="text-muted-foreground text-[10px]">
                C:{outcome.findings.critical} H:{outcome.findings.high} M:{outcome.findings.medium} L:{outcome.findings.low}
              </div>
            </div>
            <div className="rounded-md border p-2.5">
              <div className="text-muted-foreground text-[11px]">Total Tokens</div>
              <div className="text-base font-semibold tabular-nums">{fmtTokens(totalTokens)}</div>
              <div className="text-muted-foreground text-[10px]">
                {tokensPerConfirmed ? `${fmtTokens(tokensPerConfirmed)} / confirmed` : "no confirmed yet"}
              </div>
            </div>
            <div className="rounded-md border p-2.5">
              <div className="text-muted-foreground text-[11px]">Tool Calls</div>
              <div className="text-base font-semibold tabular-nums">{outcome.tool_calls}</div>
              <div className="text-muted-foreground text-[10px]">Skill misses: {outcome.skill_misses}</div>
            </div>
            <div className="rounded-md border p-2.5">
              <div className="text-muted-foreground text-[11px]">Retests</div>
              <div className="text-base font-semibold tabular-nums">
                {outcome.retests.reproduced} rep / {outcome.retests.fixed} fix
              </div>
              <div className="text-muted-foreground text-[10px]">Inconclusive: {outcome.retests.inconclusive}</div>
            </div>
            <div className="rounded-md border p-2.5">
              <div className="text-muted-foreground text-[11px]">Wall Time</div>
              <div className="text-base font-semibold tabular-nums">{fmtWall(outcome.wall_seconds)}</div>
              <div className="text-muted-foreground text-[10px]">FP: {outcome.findings.false_positive} · Dup: {outcome.findings.duplicate}</div>
            </div>
          </div>
        )}

        {lessons && (
          <div className="space-y-2">
            <div className="text-muted-foreground text-xs font-medium">
              Visible cross-task lessons ({lessons.count})
            </div>
            {lessons.lessons.length === 0 ? (
              <p className="text-muted-foreground text-xs">
                No evidence-gated lessons visible yet. Once findings are triaged (confirmed / false positive / retested),
                click &ldquo;Extract lessons&rdquo; to populate cross-task memory.
              </p>
            ) : (
              <div className="space-y-1.5">
                {lessons.lessons.slice(0, 8).map((l) => (
                  <div key={l.id} className="rounded-md border p-2 text-xs">
                    <div className="flex flex-wrap items-center gap-1.5">
                      <Badge
                        variant="outline"
                        className={
                          l.kind === "positive"
                            ? "border-emerald-500/30 text-emerald-600 dark:text-emerald-400"
                            : l.kind === "negative"
                              ? "border-red-500/30 text-red-600 dark:text-red-400"
                              : "border-amber-500/30 text-amber-600 dark:text-amber-400"
                        }
                      >
                        {l.kind}
                      </Badge>
                      <span className="font-medium">{l.cue}</span>
                      <span className="text-muted-foreground ml-auto text-[11px]">
                        support={l.support} · {l.status}
                      </span>
                    </div>
                    <p className="text-muted-foreground mt-1">{l.action}</p>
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
