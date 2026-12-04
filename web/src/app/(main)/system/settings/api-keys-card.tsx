"use client";

import * as React from "react";
import { CopyIcon, KeyRoundIcon, PlusIcon, Trash2Icon } from "lucide-react";
import { toast } from "sonner";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { api } from "@/lib/api";
import type { APIKeyItem } from "@/lib/types";

function fmtDate(ts?: string) {
  if (!ts) return "—";
  return new Date(ts).toLocaleDateString();
}

export function APIKeysCard() {
  const [keys, setKeys] = React.useState<APIKeyItem[]>([]);
  const [name, setName] = React.useState("");
  const [days, setDays] = React.useState("90");
  const [busy, setBusy] = React.useState(false);
  const [freshToken, setFreshToken] = React.useState<string | null>(null);

  const load = React.useCallback(async () => {
    try {
      const res = await api.listAPIKeys();
      setKeys(res.keys ?? []);
    } catch {
      /* ignore */
    }
  }, []);

  React.useEffect(() => {
    void load();
  }, [load]);

  async function handleCreate(e: React.FormEvent) {
    e.preventDefault();
    if (!name.trim() || busy) return;
    setBusy(true);
    try {
      const res = await api.createAPIKey(name.trim(), Number(days) || 0);
      setFreshToken(res.token);
      setName("");
      toast.success(`API key "${res.key.name}" created — copy it now, it will not be shown again`);
      await load();
    } catch (err) {
      toast.error((err as Error).message);
    } finally {
      setBusy(false);
    }
  }

  async function handleRevoke(k: APIKeyItem) {
    setBusy(true);
    try {
      await api.revokeAPIKey(k.id);
      toast.success(`Revoked "${k.name}"`);
      await load();
    } catch (err) {
      toast.error((err as Error).message);
    } finally {
      setBusy(false);
    }
  }

  return (
    <Card className="mb-4 break-inside-avoid md:mb-6">
      <CardHeader>
        <CardTitle className="flex items-center gap-2 text-base">
          <KeyRoundIcon className="size-4" />
          API Keys (Personal Access Tokens)
        </CardTitle>
        <CardDescription>
          Tokens revocables para <code>larva_ci.py</code>, <code>strix_bridge.py</code>, <code>burp_ingest.py</code>, la
          extensión de navegador o Burp Suite sin exponer tu contraseña. Envíalos en{" "}
          <code>Authorization: Bearer lrv_…</code> o <code>X-API-Key: lrv_…</code>. Solo se almacenan como hash SHA-256
          y no pueden cambiar la contraseña ni gestionar otras claves.
        </CardDescription>
      </CardHeader>
      <CardContent className="space-y-4">
        <form onSubmit={(e) => void handleCreate(e)} className="flex flex-wrap items-center gap-2">
          <Input
            className="h-8 min-w-44 flex-1 text-sm"
            placeholder="Nombre (ej. Burp Suite, GitHub CI, Chrome Ext)"
            value={name}
            onChange={(e) => setName(e.target.value)}
            disabled={busy}
          />
          <Select value={days} onValueChange={setDays}>
            <SelectTrigger className="h-8 w-36 text-xs">
              <SelectValue />
            </SelectTrigger>
            <SelectContent>
              <SelectItem value="30">Expires in 30d</SelectItem>
              <SelectItem value="90">Expires in 90d</SelectItem>
              <SelectItem value="365">Expires in 1y</SelectItem>
              <SelectItem value="0">No expiration</SelectItem>
            </SelectContent>
          </Select>
          <Button type="submit" size="sm" className="h-8" disabled={busy || !name.trim()}>
            <PlusIcon className="size-3.5" /> Generate key
          </Button>
        </form>

        {freshToken && (
          <div className="space-y-2 rounded-md border border-emerald-500/40 bg-emerald-500/10 p-3 text-xs">
            <div className="font-medium text-emerald-700 dark:text-emerald-300">
              New API key (shown once — copy it now):
            </div>
            <div className="flex items-center gap-2">
              <code className="min-w-0 flex-1 break-all rounded bg-background/80 px-2 py-1 font-mono text-[11px]">
                {freshToken}
              </code>
              <Button
                type="button"
                size="sm"
                variant="outline"
                className="h-7 shrink-0"
                onClick={() => {
                  navigator.clipboard
                    .writeText(freshToken)
                    .then(() => toast.success("Copied API key"))
                    .catch(() => toast.error("Copy failed"));
                }}
              >
                <CopyIcon className="size-3.5" /> Copy
              </Button>
            </div>
            <div className="text-muted-foreground font-mono text-[11px]">
              export LARVA_TOKEN=&quot;{freshToken}&quot;
            </div>
          </div>
        )}

        {keys.length === 0 ? (
          <p className="text-muted-foreground text-xs">No API keys created yet.</p>
        ) : (
          <div className="space-y-1.5">
            {keys.map((k) => {
              const revoked = Boolean(k.revoked_at);
              const expired = !revoked && Boolean(k.expires_at) && new Date(k.expires_at!).getTime() < Date.now();
              return (
                <div
                  key={k.id}
                  className={`flex items-center justify-between gap-2 rounded-md border px-2.5 py-2 text-xs ${
                    revoked || expired ? "opacity-55" : ""
                  }`}
                >
                  <div className="min-w-0 flex-1">
                    <div className="flex flex-wrap items-center gap-1.5">
                      <span className="font-medium">{k.name}</span>
                      <code className="bg-muted rounded px-1 py-0.5 font-mono text-[11px]">{k.prefix}…</code>
                      {revoked ? (
                        <Badge variant="outline" className="text-[10px] text-red-500">
                          revoked
                        </Badge>
                      ) : expired ? (
                        <Badge variant="outline" className="text-[10px] text-amber-500">
                          expired
                        </Badge>
                      ) : (
                        <Badge variant="outline" className="border-emerald-500/30 text-[10px] text-emerald-600 dark:text-emerald-400">
                          active
                        </Badge>
                      )}
                    </div>
                    <div className="text-muted-foreground mt-0.5 text-[11px]">
                      Created {fmtDate(k.created_at)} · Last used {fmtDate(k.last_used_at)} ·{" "}
                      {k.expires_at ? `Expires ${fmtDate(k.expires_at)}` : "Never expires"}
                    </div>
                  </div>
                  {!revoked && (
                    <Button
                      size="sm"
                      variant="ghost"
                      className="h-7 px-2 text-red-500 hover:text-red-600"
                      disabled={busy}
                      onClick={() => void handleRevoke(k)}
                    >
                      <Trash2Icon className="size-3.5" /> Revoke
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
