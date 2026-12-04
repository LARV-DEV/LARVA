import type { TrafficExchange } from "@/lib/types";

export type TrafficCategory = "auth" | "admin" | "graphql" | "upload" | "api" | "page" | "telemetry" | "static";

export interface TrafficClassification {
  category: TrafficCategory;
  label: string;
  badgeClass: string;
  pathname: string;
  search: string;
  isNoise: boolean;
  isMutation: boolean;
}

const TELEMETRY_HOST_RE =
  /(posthog|sentry|google-analytics|googletagmanager|doubleclick|segment\.(io|com)|mixpanel|amplitude|datadoghq|hotjar|clarity\.ms|intercom|bugsnag|newrelic|fullstory|heap|branch\.io|facebook\.net|connect\.facebook)/i;

const TELEMETRY_PATH_RE = /\/(analytics|telemetry|beacon|collect|ingest\/events|e\/\?ip=|capture\/|rum\/|pixel|metrics\/client)/i;

const STATIC_EXT_RE =
  /\.(js|mjs|cjs|css|map|png|jpe?g|gif|webp|avif|svg|ico|woff2?|ttf|eot|otf|mp4|webm|mp3|wav|pdf|wasm)(\?|$)/i;

const STATIC_CT_RE = /(image\/|font\/|text\/css|javascript|ecmascript|audio\/|video\/|application\/font|octet-stream)/i;

const AUTH_RE =
  /\/(login|signin|sign-in|logout|signout|auth|oauth|oauth2|oidc|sso|saml|token|tokens|refresh|session|sessions|jwks|mfa|2fa|otp|passkey|webauthn|loginid|register|signup|password|reset-password|forgot-password|me\b)/i;

const ADMIN_RE =
  /\/(admin|internal|debug|swagger|openapi|api-docs|actuator|metrics|console|manage|staff|backoffice|superuser|config|env|healthz|graphql-playground|graphiql)/i;

const GRAPHQL_RE = /\/(graphql|gql)(\/|\?|$)/i;

const UPLOAD_RE = /\/(upload|uploads|import|attachment|attachments|file|files|media)(\/|\?|$)/i;

const API_RE = /\/(api|v1|v2|v3|v4|rest|rpc|trpc|json|rpc|service|services|core)\//i;

export const CATEGORY_META: Record<TrafficCategory, { label: string; badgeClass: string }> = {
  auth: {
    label: "AUTH",
    badgeClass: "border-violet-500/30 bg-violet-500/15 text-violet-600 dark:text-violet-300",
  },
  admin: {
    label: "ADMIN",
    badgeClass: "border-rose-500/30 bg-rose-500/15 text-rose-600 dark:text-rose-300",
  },
  graphql: {
    label: "GQL",
    badgeClass: "border-fuchsia-500/30 bg-fuchsia-500/15 text-fuchsia-600 dark:text-fuchsia-300",
  },
  upload: {
    label: "UPLOAD",
    badgeClass: "border-orange-500/30 bg-orange-500/15 text-orange-600 dark:text-orange-300",
  },
  api: {
    label: "API",
    badgeClass: "border-sky-500/30 bg-sky-500/15 text-sky-600 dark:text-sky-300",
  },
  page: {
    label: "HTML",
    badgeClass: "border-emerald-500/30 bg-emerald-500/15 text-emerald-600 dark:text-emerald-300",
  },
  telemetry: {
    label: "TELEMETRY",
    badgeClass: "border-zinc-500/25 bg-zinc-500/10 text-zinc-500 dark:text-zinc-400",
  },
  static: {
    label: "STATIC",
    badgeClass: "border-zinc-500/20 bg-muted text-muted-foreground",
  },
};

export function splitUrlParts(rawUrl: string): { pathname: string; search: string } {
  try {
    const u = new URL(rawUrl);
    return { pathname: u.pathname || "/", search: u.search || "" };
  } catch {
    const qIdx = rawUrl.indexOf("?");
    if (qIdx >= 0) {
      return { pathname: rawUrl.slice(0, qIdx) || "/", search: rawUrl.slice(qIdx) };
    }
    return { pathname: rawUrl || "/", search: "" };
  }
}

export function classifyExchange(e: TrafficExchange): TrafficClassification {
  const { pathname, search } = splitUrlParts(e.url);
  const host = e.host || "";
  const ct = (e.content_type || "").toLowerCase();
  const method = (e.method || "GET").toUpperCase();
  const isMutation = method === "POST" || method === "PUT" || method === "PATCH" || method === "DELETE";

  let category: TrafficCategory = "page";

  if (TELEMETRY_HOST_RE.test(host) || TELEMETRY_PATH_RE.test(pathname + search)) {
    category = "telemetry";
  } else if (STATIC_EXT_RE.test(pathname) || (STATIC_CT_RE.test(ct) && !isMutation)) {
    category = "static";
  } else if (GRAPHQL_RE.test(pathname)) {
    category = "graphql";
  } else if (AUTH_RE.test(pathname) || AUTH_RE.test(host)) {
    category = "auth";
  } else if (ADMIN_RE.test(pathname)) {
    category = "admin";
  } else if (UPLOAD_RE.test(pathname) && isMutation) {
    category = "upload";
  } else if (
    API_RE.test(pathname) ||
    host.toLowerCase().startsWith("api.") ||
    host.toLowerCase().includes("api-") ||
    ct.includes("application/json") ||
    ct.includes("application/problem+json") ||
    ct.includes("application/xml") ||
    ct.includes("grpc")
  ) {
    category = "api";
  } else if (ct.includes("text/html")) {
    category = "page";
  } else if (isMutation) {
    category = "api";
  }

  const meta = CATEGORY_META[category];
  return {
    category,
    label: meta.label,
    badgeClass: meta.badgeClass,
    pathname,
    search,
    isNoise: category === "static" || category === "telemetry",
    isMutation,
  };
}

export function methodBadgeClass(method: string): string {
  switch (method.toUpperCase()) {
    case "GET":
      return "border-sky-500/30 bg-sky-500/15 text-sky-700 dark:text-sky-300";
    case "POST":
      return "border-emerald-500/30 bg-emerald-500/15 text-emerald-700 dark:text-emerald-300";
    case "PUT":
    case "PATCH":
      return "border-amber-500/30 bg-amber-500/15 text-amber-700 dark:text-amber-300";
    case "DELETE":
      return "border-red-500/30 bg-red-500/15 text-red-700 dark:text-red-300";
    default:
      return "border-zinc-500/25 bg-muted text-muted-foreground";
  }
}

function shQuote(s: string): string {
  return `'${s.replace(/'/g, `'\\''`)}'`;
}

const SKIP_CURL_HEADERS = new Set([
  "host",
  "content-length",
  "connection",
  "accept-encoding",
  "transfer-encoding",
  "proxy-connection",
]);

export function buildCurlFromRaw(rawReq: string, e: TrafficExchange): string {
  const parts: string[] = ["curl -i -s -k"];
  const method = (e.method || "GET").toUpperCase();
  if (method !== "GET") {
    parts.push(`-X ${shQuote(method)}`);
  }
  let body = "";
  if (rawReq) {
    const idx = rawReq.indexOf("\r\n\r\n");
    const splitAt = idx >= 0 ? idx : rawReq.indexOf("\n\n");
    const sepLen = idx >= 0 ? 4 : 2;
    const head = splitAt >= 0 ? rawReq.slice(0, splitAt) : rawReq;
    body = splitAt >= 0 ? rawReq.slice(splitAt + sepLen) : "";
    for (const line of head.split(/\r?\n/).slice(1)) {
      const colon = line.indexOf(":");
      if (colon <= 0) continue;
      const k = line.slice(0, colon).trim();
      const v = line.slice(colon + 1).trim();
      if (!k || SKIP_CURL_HEADERS.has(k.toLowerCase())) continue;
      parts.push(`-H ${shQuote(`${k}: ${v}`)}`);
    }
  }
  if (body && method !== "GET" && method !== "HEAD") {
    parts.push(`--data-raw ${shQuote(body)}`);
  }
  parts.push(shQuote(e.url));
  return parts.join(" \\\n  ");
}
