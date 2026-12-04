"use client";

import * as React from "react";
import { PinIcon, PinOffIcon, RefreshCwIcon } from "lucide-react";
import { toast } from "sonner";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { api } from "@/lib/api";
import type { TargetPin } from "@/lib/types";

export function TargetPinsCard({ taskId }: { taskId: string }) {
  const [pins, setPins] = React.useState<TargetPin[]>([]);
  const [loading, setLoading] = React.useState(false);
  const [revokingId, setRevokingId] = React.useState<number | null>(null);

  const load = React.useCallback(() => {
    setLoading(true);
    api
      .taskTargetPins(taskId)
      .then((res) => setPins(res.pins ?? []))
      .catch(() => {})
      .finally(() => setLoading(false));
  }, [taskId]);

  React.useEffect(() => {
    load();
  }, [load]);

  async function revoke(pin: TargetPin) {
    setRevokingId(pin.id);
    try {
      await api.revokeTaskTargetPin(taskId, pin.id);
      toast.success(`Revoked target pin for ${pin.host}:${pin.port}`);
      load();
    } catch (e) {
      toast.error((e as Error).message || "Failed to revoke pin");
    } finally {
      setRevokingId(null);
    }
  }

  return (
    <Card>
      <CardHeader className="flex flex-row items-center justify-between gap-2 pb-3">
        <div>
          <CardTitle className="flex items-center gap-2 text-base">
            <PinIcon className="size-4" />
            Target Pins ({pins.filter((p) => p.status === "active").length} active)
          </CardTitle>
          <CardDescription>
            Approved host-to-IP bindings pinned by Target Gate for this task. Revoking a pin requires fresh approval on
            the next outbound request to that host.
          </CardDescription>
        </div>
        <Button variant="outline" size="sm" onClick={load} disabled={loading}>
          <RefreshCwIcon className={`size-3.5 ${loading ? "animate-spin" : ""}`} />
          Refresh
        </Button>
      </CardHeader>
      <CardContent>
        {pins.length === 0 ? (
          <p className="text-xs text-muted-foreground">No target pins recorded for this task yet.</p>
        ) : (
          <div className="divide-y rounded-md border">
            {pins.map((p) => {
              const active = p.status === "active";
              return (
                <div key={p.id} className="flex flex-wrap items-center justify-between gap-2 px-3 py-2 text-xs">
                  <div className="min-w-0 space-y-0.5">
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="font-mono font-medium">
                        {p.host}:{p.port}
                      </span>
                      <Badge
                        variant={active ? "default" : "secondary"}
                        className="text-[10px] uppercase"
                      >
                        {p.status}
                      </Badge>
                      {p.name_only_effective && (
                        <Badge variant="outline" className="text-[10px]">
                          name-only (proxy)
                        </Badge>
                      )}
                    </div>
                    <div className="flex flex-wrap items-center gap-2 text-muted-foreground">
                      {p.pinned_ips?.length > 0 && (
                        <span className="font-mono">{p.pinned_ips.join(", ")}</span>
                      )}
                      <span>· by {p.decided_by || "system"}</span>
                      <span>· {new Date(p.resolved_at).toLocaleString()}</span>
                    </div>
                  </div>
                  {active && (
                    <Button
                      variant="outline"
                      size="sm"
                      className="h-7 px-2 text-xs text-destructive hover:text-destructive"
                      disabled={revokingId === p.id}
                      onClick={() => revoke(p)}
                    >
                      <PinOffIcon className="size-3" />
                      Revoke
                    </Button>
                  )}
                </div>
              );
            })}
          </div>
        )}
      </CardContent>
    </Card>
  );
}
