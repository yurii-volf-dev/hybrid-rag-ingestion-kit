/**
 * Runtime configuration for Hybrid RAG & Ingestion Kit.
 */
export interface RagConfig {
  readonly host: string;
  readonly port: number;
  readonly apiKey: string;
  readonly chunkMaxChars: number;
  readonly chunkOverlapChars: number;
  readonly rateLimitMax: number;
  readonly rateLimitWindowMs: number;
  readonly seedDemoDocs: boolean;
}

function parsePositiveInt(raw: string | undefined, fallback: number, min = 1): number {
  if (!raw) {
    return fallback;
  }
  const parsed = Number.parseInt(raw, 10);
  if (!Number.isFinite(parsed) || parsed < min) {
    return fallback;
  }
  return parsed;
}

function parseBoolean(raw: string | undefined, fallback: boolean): boolean {
  if (!raw) {
    return fallback;
  }
  const normalized = raw.trim().toLowerCase();
  if (normalized === "true" || normalized === "1" || normalized === "yes") {
    return true;
  }
  if (normalized === "false" || normalized === "0" || normalized === "no") {
    return false;
  }
  return fallback;
}

/**
 * Loads validated runtime configuration from environment variables.
 */
export function loadConfig(env: NodeJS.ProcessEnv = process.env): RagConfig {
  const chunkMaxChars = parsePositiveInt(env["CHUNK_MAX_CHARS"], 600, 120);
  const rawOverlap = parsePositiveInt(env["CHUNK_OVERLAP_CHARS"], 80, 0);
  const chunkOverlapChars = Math.min(rawOverlap, Math.floor(chunkMaxChars / 2));

  return {
    host: env["HOST"]?.trim() || "127.0.0.1",
    port: parsePositiveInt(env["PORT"], 3335, 0),
    apiKey: env["RAG_API_KEY"]?.trim() || "demo-rag-key-change-me",
    chunkMaxChars,
    chunkOverlapChars,
    rateLimitMax: parsePositiveInt(env["RATE_LIMIT_MAX"], 60, 1),
    rateLimitWindowMs: parsePositiveInt(env["RATE_LIMIT_WINDOW_MS"], 60_000, 1_000),
    seedDemoDocs: parseBoolean(env["SEED_DEMO_DOCS"], true),
  };
}
