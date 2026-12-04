"use client";

import * as React from "react";
import { UploadIcon } from "lucide-react";
import { toast } from "sonner";
import { Button } from "@/components/ui/button";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { api } from "@/lib/api";
import type { ExternalTrafficExchange } from "@/lib/types";

const MAX_BODY_BYTES = 256 * 1024;
const BATCH_SIZE = 50;

function decodeBase64UTF8(b64: string): string {
  const clean = b64.replace(/\s+/g, "");
  const bin = atob(clean);
  const bytes = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
  return new TextDecoder("utf-8", { fatal: false }).decode(bytes);
}

function splitRawHTTP(raw: string): { headers: Record<string, string>; body: string } {
  if (!raw) return { headers: {}, body: "" };
  const idx = raw.indexOf("\r\n\r\n");
  const sepLen = idx >= 0 ? 4 : 2;
  const splitAt = idx >= 0 ? idx : raw.indexOf("\n\n");
  const headPart = splitAt >= 0 ? raw.slice(0, splitAt) : raw;
  const body = splitAt >= 0 ? raw.slice(splitAt + sepLen) : "";
  const headers: Record<string, string> = {};
  const lines = headPart.split(/\r?\n/).slice(1);
  for (const line of lines) {
    const colon = line.indexOf(":");
    if (colon <= 0) continue;
    headers[line.slice(0, colon).trim().toLowerCase()] = line.slice(colon + 1).trim();
  }
  return { headers, body: body.slice(0, MAX_BODY_BYTES) };
}

function parseBurpXML(text: string): ExternalTrafficExchange[] {
  const doc = new DOMParser().parseFromString(text, "application/xml");
  if (doc.querySelector("parsererror")) {
    throw new Error("Invalid Burp XML file");
  }
  const items = Array.from(doc.querySelectorAll("item"));
  const out: ExternalTrafficExchange[] = [];
  for (const item of items) {
    const url = item.querySelector("url")?.textContent?.trim() ?? "";
    if (!url) continue;
    const method = item.querySelector("method")?.textContent?.trim() || "GET";
    const status = Number.parseInt(item.querySelector("status")?.textContent?.trim() || "200", 10) || 200;

    const reqEl = item.querySelector("request");
    const reqRaw = reqEl?.textContent
      ? reqEl.getAttribute("base64") === "true"
        ? decodeBase64UTF8(reqEl.textContent)
        : reqEl.textContent
      : "";
    const respEl = item.querySelector("response");
    const respRaw = respEl?.textContent
      ? respEl.getAttribute("base64") === "true"
        ? decodeBase64UTF8(respEl.textContent)
        : respEl.textContent
      : "";

    const req = splitRawHTTP(reqRaw);
    const resp = splitRawHTTP(respRaw);
    out.push({
      method,
      url,
      status,
      requestHeaders: req.headers,
      requestBody: req.body,
      responseHeaders: resp.headers,
      responseBody: resp.body,
    });
  }
  return out;
}

function parseHAR(text: string): ExternalTrafficExchange[] {
  const parsed = JSON.parse(text) as {
    log?: {
      entries?: Array<{
        request?: {
          method?: string;
          url?: string;
          headers?: Array<{ name?: string; value?: string }>;
          postData?: { text?: string };
        };
        response?: {
          status?: number;
          headers?: Array<{ name?: string; value?: string }>;
          content?: { text?: string; encoding?: string };
        };
      }>;
    };
  };
  const entries = parsed?.log?.entries;
  if (!Array.isArray(entries)) {
    throw new Error("Invalid HAR file: missing log.entries");
  }
  const out: ExternalTrafficExchange[] = [];
  for (const e of entries) {
    const url = e.request?.url?.trim() ?? "";
    if (!url || (!url.startsWith("http://") && !url.startsWith("https://"))) continue;
    const reqHeaders: Record<string, string> = {};
    for (const h of e.request?.headers ?? []) {
      if (h.name) reqHeaders[h.name.toLowerCase()] = h.value ?? "";
    }
    const respHeaders: Record<string, string> = {};
    for (const h of e.response?.headers ?? []) {
      if (h.name) respHeaders[h.name.toLowerCase()] = h.value ?? "";
    }
    let respBody = e.response?.content?.text ?? "";
    if (respBody && e.response?.content?.encoding === "base64") {
      try {
        respBody = decodeBase64UTF8(respBody);
      } catch {
        respBody = "";
      }
    }
    out.push({
      method: (e.request?.method || "GET").toUpperCase(),
      url,
      status: e.response?.status ?? 200,
      requestHeaders: reqHeaders,
      requestBody: (e.request?.postData?.text ?? "").slice(0, MAX_BODY_BYTES),
      responseHeaders: respHeaders,
      responseBody: respBody.slice(0, MAX_BODY_BYTES),
    });
  }
  return out;
}

export function TrafficImportDialog({
  open,
  onOpenChange,
  onImported,
}: {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  onImported: () => void;
}) {
  const [busy, setBusy] = React.useState(false);
  const [dragging, setDragging] = React.useState(false);
  const [progress, setProgress] = React.useState<string>("");
  const inputRef = React.useRef<HTMLInputElement | null>(null);

  async function handleFile(file: File) {
    setBusy(true);
    setProgress(`Reading ${file.name}…`);
    try {
      const text = await file.text();
      const trimmed = text.trimStart();
      const exchanges =
        trimmed.startsWith("<") || file.name.toLowerCase().endsWith(".xml")
          ? parseBurpXML(text)
          : parseHAR(text);

      if (exchanges.length === 0) {
        toast.error("No HTTP exchanges found in file");
        return;
      }

      let ingested = 0;
      let failed = 0;
      const totalBatches = Math.ceil(exchanges.length / BATCH_SIZE);
      for (let i = 0; i < exchanges.length; i += BATCH_SIZE) {
        const batchNum = Math.floor(i / BATCH_SIZE) + 1;
        setProgress(`Uploading batch ${batchNum}/${totalBatches} (${ingested}/${exchanges.length})…`);
        const res = await api.ingestTraffic(exchanges.slice(i, i + BATCH_SIZE));
        ingested += res.ingested;
        failed += res.failed;
      }

      toast.success(`Imported ${ingested} HTTP exchange(s)${failed > 0 ? ` (${failed} failed)` : ""}`);
      onImported();
      onOpenChange(false);
    } catch (e) {
      toast.error(`Import failed: ${(e as Error).message}`);
    } finally {
      setBusy(false);
      setProgress("");
    }
  }

  return (
    <Dialog open={open} onOpenChange={(v) => !busy && onOpenChange(v)}>
      <DialogContent className="sm:max-w-md">
        <DialogHeader>
          <DialogTitle>Import Burp XML or HAR</DialogTitle>
          <DialogDescription>
            Drop a Burp Suite XML export (Save items with Base64 enabled) or a browser DevTools HAR file to ingest
            requests directly into LARVA&apos;s traffic store.
          </DialogDescription>
        </DialogHeader>

        <div
          onDragOver={(e) => {
            e.preventDefault();
            setDragging(true);
          }}
          onDragLeave={() => setDragging(false)}
          onDrop={(e) => {
            e.preventDefault();
            setDragging(false);
            const f = e.dataTransfer.files?.[0];
            if (f && !busy) void handleFile(f);
          }}
          onClick={() => !busy && inputRef.current?.click()}
          className={`flex cursor-pointer flex-col items-center justify-center gap-2 rounded-lg border-2 border-dashed p-8 text-center transition-colors ${
            dragging ? "border-primary bg-primary/5" : "border-muted-foreground/25 hover:border-primary/50"
          }`}
        >
          <UploadIcon className="text-muted-foreground size-7" />
          <p className="text-sm font-medium">{busy ? progress : "Drop .xml or .har file here, or click to browse"}</p>
          <p className="text-muted-foreground text-xs">
            Bodies are capped at 256 KiB and ingested in batches of {BATCH_SIZE}.
          </p>
          <input
            ref={inputRef}
            type="file"
            accept=".xml,.har,.json"
            className="hidden"
            disabled={busy}
            onChange={(e) => {
              const f = e.target.files?.[0];
              if (f) void handleFile(f);
              e.target.value = "";
            }}
          />
        </div>

        <DialogFooter>
          <Button variant="outline" onClick={() => onOpenChange(false)} disabled={busy}>
            Close
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}
