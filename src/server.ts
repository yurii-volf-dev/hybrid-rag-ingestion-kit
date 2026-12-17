import { createHash, timingSafeEqual } from "node:crypto";
import { readFileSync } from "node:fs";
import { createServer, type IncomingMessage, type Server, type ServerResponse } from "node:http";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { loadConfig, type RagConfig } from "./config.js";
import { type ContentType } from "./core/extractor.js";
import { HybridRagStore, seedDemoCorpus, type SearchMode } from "./core/hybridStore.js";
import { verifySealedSnapshot } from "./core/snapshot.js";

const MAX_BODY_BYTES = 512 * 1024;
const startTimeMs = Date.now();

class HttpPayloadTooLargeError extends Error {}
class HttpBadJsonError extends Error {}

export interface RagServerContext {
  readonly server: Server;
  readonly store: HybridRagStore;
  readonly config: RagConfig;
}

export interface CreateRagServerOptions {
  readonly config?: Partial<RagConfig>;
  readonly store?: HybridRagStore;
}

function resolvePublicHtmlPath(): string {
  const here = dirname(fileURLToPath(import.meta.url));
  const candidate = resolve(here, "../../public/index.html");
  try {
    readFileSync(candidate, "utf8");
    return candidate;
  } catch {
    return resolve(process.cwd(), "public/index.html");
  }
}

function applySecurityHeaders(res: ServerResponse): void {
  res.setHeader("X-Content-Type-Options", "nosniff");
  res.setHeader("X-Frame-Options", "DENY");
  res.setHeader("Referrer-Policy", "no-referrer");
  res.setHeader(
    "Content-Security-Policy",
    "default-src 'self'; style-src 'self' 'unsafe-inline'; script-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'"
  );
}

function sendJson(res: ServerResponse, statusCode: number, body: unknown): void {
  applySecurityHeaders(res);
  res.statusCode = statusCode;
  res.setHeader("Content-Type", "application/json; charset=utf-8");
  res.end(JSON.stringify(body));
}

function sendHtml(res: ServerResponse, html: string): void {
  applySecurityHeaders(res);
  res.statusCode = 200;
  res.setHeader("Content-Type", "text/html; charset=utf-8");
  res.end(html);
}

function hashToken(value: string): Buffer {
  return createHash("sha256").update(value, "utf8").digest();
}

function verifyApiKey(req: IncomingMessage, expectedKey: string): boolean {
  const authHeader = req.headers.authorization;
  const headerKey = req.headers["x-api-key"];

  let presented = "";
  if (typeof authHeader === "string" && authHeader.toLowerCase().startsWith("bearer ")) {
    presented = authHeader.slice(7).trim();
  } else if (typeof headerKey === "string") {
    presented = headerKey.trim();
  }

  if (!presented) {
    return false;
  }
  return timingSafeEqual(hashToken(presented), hashToken(expectedKey));
}

async function readJsonBody(req: IncomingMessage): Promise<Record<string, unknown>> {
  const chunks: Buffer[] = [];
  let totalBytes = 0;

  for await (const chunk of req) {
    const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
    totalBytes += buf.length;
    if (totalBytes > MAX_BODY_BYTES) {
      throw new HttpPayloadTooLargeError(`Request body exceeds ${MAX_BODY_BYTES} bytes limit`);
    }
    chunks.push(buf);
  }

  const raw = Buffer.concat(chunks).toString("utf8").trim();
  if (!raw) {
    return {};
  }
  let parsed: unknown;
  try {
    parsed = JSON.parse(raw);
  } catch {
    throw new HttpBadJsonError("Invalid JSON request body");
  }

  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
    throw new HttpBadJsonError("JSON request body must be an object");
  }
  return parsed as Record<string, unknown>;
}

class SlidingWindowRateLimiter {
  private readonly hits = new Map<string, number[]>();
  private readonly maxRequests: number;
  private readonly windowMs: number;

  constructor(maxRequests: number, windowMs: number) {
    this.maxRequests = maxRequests;
    this.windowMs = windowMs;
  }

  check(ip: string): { readonly allowed: boolean; readonly retryAfterSec: number } {
    const now = Date.now();
    const cutoff = now - this.windowMs;
    const prev = this.hits.get(ip) ?? [];
    const active = prev.filter((ts) => ts > cutoff);

    if (active.length >= this.maxRequests) {
      const oldest = active[0] ?? now;
      const retryAfterSec = Math.max(1, Math.ceil((oldest + this.windowMs - now) / 1000));
      this.hits.set(ip, active);
      return { allowed: false, retryAfterSec };
    }

    active.push(now);
    this.hits.set(ip, active);
    return { allowed: true, retryAfterSec: 0 };
  }
}

function asOptionalString(value: unknown): string | undefined {
  return typeof value === "string" && value.trim().length > 0 ? value.trim() : undefined;
}

function asContentType(value: unknown): ContentType | undefined {
  if (value === "markdown" || value === "html" || value === "text") {
    return value;
  }
  return undefined;
}

function asSearchMode(value: unknown): SearchMode | undefined {
  if (value === "hybrid" || value === "bm25" || value === "vector") {
    return value;
  }
  return undefined;
}

function asStringArray(value: unknown): readonly string[] | undefined {
  if (!Array.isArray(value)) {
    return undefined;
  }
  return value.filter((item): item is string => typeof item === "string");
}

function asOptionalNumber(value: unknown): number | undefined {
  return typeof value === "number" && Number.isFinite(value) ? value : undefined;
}

/**
 * Builds the hardened HTTP server and backing HybridRagStore without binding a socket yet.
 */
export function createRagServer(options: CreateRagServerOptions = {}): RagServerContext {
  const baseConfig = loadConfig();
  const config: RagConfig = {
    ...baseConfig,
    ...options.config,
  };

  const store =
    options.store ??
    new HybridRagStore({
      chunkMaxChars: config.chunkMaxChars,
      chunkOverlapChars: config.chunkOverlapChars,
    });

  if (!options.store && config.seedDemoDocs) {
    seedDemoCorpus(store);
  }

  const limiter = new SlidingWindowRateLimiter(config.rateLimitMax, config.rateLimitWindowMs);
  let cachedIndexHtml: string | null = null;

  const getIndexHtml = (): string => {
    if (cachedIndexHtml === null) {
      cachedIndexHtml = readFileSync(resolvePublicHtmlPath(), "utf8");
    }
    return cachedIndexHtml;
  };

  const server = createServer(async (req, res) => {
    const clientIp = req.socket.remoteAddress ?? "unknown";
    const rate = limiter.check(clientIp);
    if (!rate.allowed) {
      res.setHeader("Retry-After", String(rate.retryAfterSec));
      sendJson(res, 429, { error: "RATE_LIMIT_EXCEEDED", retryAfterSec: rate.retryAfterSec });
      return;
    }

    const method = req.method ?? "GET";
    const parsedUrl = new URL(req.url ?? "/", `http://${req.headers.host ?? "localhost"}`);
    const pathname = parsedUrl.pathname;

    try {
      if (method === "GET" && pathname === "/") {
        sendHtml(res, getIndexHtml());
        return;
      }

      if (method === "GET" && pathname === "/health") {
        const stats = store.getStats();
        sendJson(res, 200, {
          status: "ok",
          service: "hybrid-rag-ingestion-kit",
          uptimeSeconds: Math.floor((Date.now() - startTimeMs) / 1000),
          documents: stats.documents,
          chunks: stats.chunks,
        });
        return;
      }

      if (method === "GET" && pathname === "/api/stats") {
        sendJson(res, 200, store.getStats());
        return;
      }

      if (method === "GET" && pathname === "/api/documents") {
        sendJson(res, 200, { documents: store.listDocuments() });
        return;
      }

      if (method === "GET" && pathname === "/api/snapshot") {
        sendJson(res, 200, store.exportSnapshot());
        return;
      }

      if (method === "POST" && pathname === "/api/query") {
        const body = await readJsonBody(req);
        const query = asOptionalString(body["query"]) ?? "";
        const mode = asSearchMode(body["mode"]);
        const topK = asOptionalNumber(body["topK"]);
        const namespace = asOptionalString(body["namespace"]);
        const tags = asStringArray(body["tags"]);
        const rrfK = asOptionalNumber(body["rrfK"]);
        const lexicalWeight = asOptionalNumber(body["lexicalWeight"]);
        const vectorWeight = asOptionalNumber(body["vectorWeight"]);

        const result = store.query({
          query,
          ...(mode !== undefined ? { mode } : {}),
          ...(topK !== undefined ? { topK } : {}),
          ...(namespace !== undefined ? { namespace } : {}),
          ...(tags !== undefined ? { tags } : {}),
          ...(rrfK !== undefined ? { rrfK } : {}),
          ...(lexicalWeight !== undefined ? { lexicalWeight } : {}),
          ...(vectorWeight !== undefined ? { vectorWeight } : {}),
        });
        sendJson(res, 200, result);
        return;
      }

      if (method === "POST" && pathname === "/api/ingest") {
        if (!verifyApiKey(req, config.apiKey)) {
          sendJson(res, 401, { error: "UNAUTHORIZED", message: "Valid API key required" });
          return;
        }
        const body = await readJsonBody(req);
        const docId = asOptionalString(body["docId"]) ?? "";
        const title = asOptionalString(body["title"]) ?? "";
        const content = typeof body["content"] === "string" ? body["content"] : "";
        const contentType = asContentType(body["contentType"]);
        const sourceUrl = asOptionalString(body["sourceUrl"]);
        const namespace = asOptionalString(body["namespace"]);
        const tags = asStringArray(body["tags"]);

        const result = store.ingest({
          docId,
          title,
          content,
          ...(contentType !== undefined ? { contentType } : {}),
          ...(sourceUrl !== undefined ? { sourceUrl } : {}),
          ...(namespace !== undefined ? { namespace } : {}),
          ...(tags !== undefined ? { tags } : {}),
        });
        sendJson(res, result.status === "created" ? 201 : 200, result);
        return;
      }

      if (method === "DELETE" && pathname.startsWith("/api/documents/")) {
        if (!verifyApiKey(req, config.apiKey)) {
          sendJson(res, 401, { error: "UNAUTHORIZED", message: "Valid API key required" });
          return;
        }
        const rawDocId = pathname.slice("/api/documents/".length);
        const docId = decodeURIComponent(rawDocId).trim();
        if (!docId || docId.includes("/")) {
          sendJson(res, 400, { error: "BAD_REQUEST", message: "Invalid docId parameter" });
          return;
        }
        const deleted = store.deleteDocument(docId);
        if (!deleted) {
          sendJson(res, 404, { error: "NOT_FOUND", message: `Document "${docId}" not found` });
          return;
        }
        sendJson(res, 200, { deleted: true, docId });
        return;
      }

      if (method === "POST" && pathname === "/api/snapshot/verify") {
        if (!verifyApiKey(req, config.apiKey)) {
          sendJson(res, 401, { error: "UNAUTHORIZED", message: "Valid API key required" });
          return;
        }
        const body = await readJsonBody(req);
        const verification = verifySealedSnapshot(body);
        sendJson(res, 200, verification);
        return;
      }

      sendJson(res, 404, { error: "NOT_FOUND", message: `Route ${method} ${pathname} not found` });
    } catch (err) {
      if (err instanceof HttpPayloadTooLargeError) {
        sendJson(res, 413, { error: "PAYLOAD_TOO_LARGE", message: err.message });
        return;
      }
      if (err instanceof HttpBadJsonError) {
        sendJson(res, 400, { error: "BAD_JSON", message: err.message });
        return;
      }
      const message = err instanceof Error ? err.message : "Unexpected server error";
      if (message.startsWith("Validation error:") || message.startsWith("SSRF guard:")) {
        sendJson(res, 400, { error: "BAD_REQUEST", message });
        return;
      }
      sendJson(res, 500, { error: "INTERNAL_ERROR", message });
    }
  });

  return { server, store, config };
}
