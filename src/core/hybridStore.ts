import { performance } from "node:perf_hooks";
import { BM25Index, tokenize } from "./bm25.js";
import { chunkMarkdown, sha256Hex, type DocumentChunk } from "./chunker.js";
import {
  extractContent,
  type ContentType,
  type ExtractionTier,
  type ExtractInput,
} from "./extractor.js";
import {
  canonicalStringify,
  createSealedSnapshot,
  type SealedSnapshot,
  type SnapshotDocumentRecord,
} from "./snapshot.js";
import { cosineSimilarity, HashProjectionEmbedder, type EmbeddingProvider } from "./vector.js";
import { sanitizeContent } from "../security/sanitizer.js";

export type SearchMode = "hybrid" | "bm25" | "vector";

export interface IngestInput {
  readonly docId: string;
  readonly title: string;
  readonly content: string;
  readonly contentType?: ContentType;
  readonly sourceUrl?: string;
  readonly namespace?: string;
  readonly tags?: readonly string[];
}

export interface IngestResult {
  readonly status: "created" | "updated" | "unchanged";
  readonly docId: string;
  readonly title: string;
  readonly namespace: string;
  readonly tags: readonly string[];
  readonly docHash: string;
  readonly tierUsed: ExtractionTier;
  readonly chunkCount: number;
  readonly redactedSecretsCount: number;
  readonly injectionWarnings: readonly string[];
  readonly durationMs: number;
}

export interface IndexedDocumentSummary {
  readonly docId: string;
  readonly title: string;
  readonly namespace: string;
  readonly tags: readonly string[];
  readonly docHash: string;
  readonly tierUsed: ExtractionTier;
  readonly chunkCount: number;
  readonly redactedSecretsCount: number;
  readonly injectionWarnings: readonly string[];
  readonly updatedAt: string;
}

export interface QueryInput {
  readonly query: string;
  readonly mode?: SearchMode;
  readonly topK?: number;
  readonly namespace?: string;
  readonly tags?: readonly string[];
  readonly rrfK?: number;
  readonly lexicalWeight?: number;
  readonly vectorWeight?: number;
}

export interface QueryHit {
  readonly rank: number;
  readonly citation: string;
  readonly docId: string;
  readonly title: string;
  readonly namespace: string;
  readonly tags: readonly string[];
  readonly chunkIndex: number;
  readonly sectionPath: string;
  readonly chunkHash: string;
  readonly rrfScore: number;
  readonly bm25Score: number;
  readonly vectorScore: number;
  readonly snippet: string;
}

export interface QueryResult {
  readonly query: string;
  readonly mode: SearchMode;
  readonly totalHits: number;
  readonly durationMs: number;
  readonly hits: readonly QueryHit[];
  readonly groundedContext: string;
}

export interface StoreStats {
  readonly documents: number;
  readonly chunks: number;
  readonly namespaces: readonly string[];
  readonly embeddingDimensions: number;
  readonly chunkMaxChars: number;
  readonly chunkOverlapChars: number;
  readonly sealedSnapshotHash: string;
}

interface StoredDocument {
  readonly docId: string;
  readonly title: string;
  readonly namespace: string;
  readonly tags: readonly string[];
  readonly docHash: string;
  readonly tierUsed: ExtractionTier;
  readonly redactedSecretsCount: number;
  readonly injectionWarnings: readonly string[];
  readonly updatedAt: string;
  readonly chunks: readonly DocumentChunk[];
}

export interface HybridStoreOptions {
  readonly chunkMaxChars?: number;
  readonly chunkOverlapChars?: number;
  readonly embedder?: EmbeddingProvider;
}

function normalizeTags(tags?: readonly string[]): readonly string[] {
  if (!tags || tags.length === 0) {
    return [];
  }
  const unique = new Set<string>();
  for (const tag of tags) {
    const cleaned = tag.trim().toLowerCase();
    if (cleaned.length > 0) {
      unique.add(cleaned);
    }
  }
  return Array.from(unique).sort();
}

function buildSnippet(text: string, queryTerms: readonly string[], maxLen = 240): string {
  const flat = text.replace(/\s+/g, " ").trim();
  if (flat.length <= maxLen) {
    return flat;
  }

  const lower = flat.toLowerCase();
  let bestPos = -1;
  for (const term of queryTerms) {
    const idx = lower.indexOf(term);
    if (idx !== -1 && (bestPos === -1 || idx < bestPos)) {
      bestPos = idx;
    }
  }

  if (bestPos <= 40) {
    return `${flat.slice(0, maxLen - 3).trimEnd()}...`;
  }

  const start = Math.max(0, bestPos - 48);
  const end = Math.min(flat.length, start + maxLen - 6);
  const prefix = start > 0 ? "..." : "";
  const suffix = end < flat.length ? "..." : "";
  return `${prefix}${flat.slice(start, end).trim()}${suffix}`;
}

/**
 * Orchestrates sanitized tiered ingestion, heading-aware Markdown chunking,
 * Okapi BM25 + 256-dim vector indexing, RRF fusion search, and SHA-256 corpus snapshots.
 */
export class HybridRagStore {
  readonly chunkMaxChars: number;
  readonly chunkOverlapChars: number;
  private readonly embedder: EmbeddingProvider;
  private readonly bm25 = new BM25Index();
  private readonly documents = new Map<string, StoredDocument>();
  private readonly chunksByKey = new Map<string, DocumentChunk>();
  private readonly embeddingsByKey = new Map<string, Float32Array>();

  constructor(options: HybridStoreOptions = {}) {
    this.chunkMaxChars = Math.max(120, options.chunkMaxChars ?? 600);
    this.chunkOverlapChars = Math.max(
      0,
      Math.min(options.chunkOverlapChars ?? 80, Math.floor(this.chunkMaxChars / 2))
    );
    this.embedder = options.embedder ?? new HashProjectionEmbedder(256);
  }

  ingest(input: IngestInput): IngestResult {
    const start = performance.now();
    const docId = input.docId.trim();
    if (!docId || !/^[A-Za-z0-9._-]{1,128}$/.test(docId)) {
      throw new Error("Validation error: docId must be 1-128 alphanumeric, '.', '_', or '-' characters");
    }

    const title = input.title.trim();
    if (!title) {
      throw new Error("Validation error: title must not be empty");
    }

    if (typeof input.content !== "string" || input.content.trim().length === 0) {
      throw new Error("Validation error: content must not be empty");
    }

    const namespace = input.namespace?.trim() || "default";
    const tags = normalizeTags(input.tags);

    // SSRF url check executes inside extractContent before any content indexing,
    // while sanitization inspects raw content first so secrets/scripts inside HTML chrome are still caught.
    const sanitized = sanitizeContent(input.content);
    const extractInput: ExtractInput = {
      content: sanitized.sanitizedText,
      ...(input.contentType !== undefined ? { contentType: input.contentType } : {}),
      ...(input.sourceUrl !== undefined ? { sourceUrl: input.sourceUrl } : {}),
    };
    const extracted = extractContent(extractInput);

    if (!extracted.markdown) {
      throw new Error("Validation error: extracted content is empty after readability filtering");
    }

    const docHash = sha256Hex(
      canonicalStringify({
        title,
        namespace,
        tags,
        markdown: extracted.markdown,
      })
    );

    const existing = this.documents.get(docId);
    if (existing && existing.docHash === docHash) {
      return {
        status: "unchanged",
        docId,
        title: existing.title,
        namespace: existing.namespace,
        tags: existing.tags,
        docHash: existing.docHash,
        tierUsed: existing.tierUsed,
        chunkCount: existing.chunks.length,
        redactedSecretsCount: sanitized.redactedSecretsCount,
        injectionWarnings: sanitized.injectionWarnings,
        durationMs: Number((performance.now() - start).toFixed(3)),
      };
    }

    const newChunks = chunkMarkdown(docId, extracted.markdown, {
      maxChars: this.chunkMaxChars,
      overlapChars: this.chunkOverlapChars,
    });

    if (existing) {
      this.removeDocumentChunks(docId, existing.chunks);
    }

    for (const chunk of newChunks) {
      const textForIndex = `${title}\n${chunk.sectionPath}\n${chunk.text}`;
      this.chunksByKey.set(chunk.key, chunk);
      this.bm25.addChunk(chunk.key, docId, textForIndex);
      this.embeddingsByKey.set(chunk.key, this.embedder.embed(textForIndex));
    }

    const stored: StoredDocument = {
      docId,
      title,
      namespace,
      tags,
      docHash,
      tierUsed: extracted.tierUsed,
      redactedSecretsCount: sanitized.redactedSecretsCount,
      injectionWarnings: sanitized.injectionWarnings,
      updatedAt: new Date().toISOString(),
      chunks: newChunks,
    };
    this.documents.set(docId, stored);

    return {
      status: existing ? "updated" : "created",
      docId,
      title,
      namespace,
      tags,
      docHash,
      tierUsed: extracted.tierUsed,
      chunkCount: newChunks.length,
      redactedSecretsCount: sanitized.redactedSecretsCount,
      injectionWarnings: sanitized.injectionWarnings,
      durationMs: Number((performance.now() - start).toFixed(3)),
    };
  }

  deleteDocument(docId: string): boolean {
    const existing = this.documents.get(docId);
    if (!existing) {
      return false;
    }
    this.removeDocumentChunks(docId, existing.chunks);
    this.documents.delete(docId);
    return true;
  }

  private removeDocumentChunks(docId: string, chunks: readonly DocumentChunk[]): void {
    this.bm25.removeDocument(docId);
    for (const chunk of chunks) {
      this.chunksByKey.delete(chunk.key);
      this.embeddingsByKey.delete(chunk.key);
    }
  }

  listDocuments(): readonly IndexedDocumentSummary[] {
    return Array.from(this.documents.values())
      .map((doc) => ({
        docId: doc.docId,
        title: doc.title,
        namespace: doc.namespace,
        tags: doc.tags,
        docHash: doc.docHash,
        tierUsed: doc.tierUsed,
        chunkCount: doc.chunks.length,
        redactedSecretsCount: doc.redactedSecretsCount,
        injectionWarnings: doc.injectionWarnings,
        updatedAt: doc.updatedAt,
      }))
      .sort((a, b) => a.docId.localeCompare(b.docId));
  }

  query(input: QueryInput): QueryResult {
    const start = performance.now();
    const rawQuery = input.query.trim();
    if (!rawQuery) {
      throw new Error("Validation error: query must not be empty");
    }

    const mode: SearchMode = input.mode ?? "hybrid";
    const topK = Math.max(1, Math.min(25, Math.floor(input.topK ?? 5)));
    const rrfK = Math.max(1, input.rrfK ?? 60);
    const lexicalWeight = Math.max(0, input.lexicalWeight ?? 1.0);
    const vectorWeight = Math.max(0, input.vectorWeight ?? 1.0);
    const requiredTags = normalizeTags(input.tags);
    const namespaceFilter = input.namespace?.trim();

    const allowedKeys = new Set<string>();
    for (const doc of this.documents.values()) {
      if (namespaceFilter && doc.namespace !== namespaceFilter) {
        continue;
      }
      if (requiredTags.length > 0 && !requiredTags.every((t) => doc.tags.includes(t))) {
        continue;
      }
      for (const chunk of doc.chunks) {
        allowedKeys.add(chunk.key);
      }
    }

    if (allowedKeys.size === 0) {
      return {
        query: rawQuery,
        mode,
        totalHits: 0,
        durationMs: Number((performance.now() - start).toFixed(3)),
        hits: [],
        groundedContext: "",
      };
    }

    const bm25Scores = mode === "vector" ? new Map<string, number>() : this.bm25.search(rawQuery, allowedKeys);
    const bm25Ranked = Array.from(bm25Scores.entries()).sort(
      (a, b) => b[1] - a[1] || a[0].localeCompare(b[0])
    );
    const bm25RankMap = new Map<string, number>();
    bm25Ranked.forEach(([key], index) => bm25RankMap.set(key, index + 1));

    const vectorScores = new Map<string, number>();
    if (mode !== "bm25") {
      const queryVec = this.embedder.embed(rawQuery);
      for (const key of allowedKeys) {
        const docVec = this.embeddingsByKey.get(key);
        if (!docVec) {
          continue;
        }
        const score = cosineSimilarity(queryVec, docVec);
        if (score > 0.01) {
          vectorScores.set(key, score);
        }
      }
    }
    const vectorRanked = Array.from(vectorScores.entries()).sort(
      (a, b) => b[1] - a[1] || a[0].localeCompare(b[0])
    );
    const vectorRankMap = new Map<string, number>();
    vectorRanked.forEach(([key], index) => vectorRankMap.set(key, index + 1));

    const candidateKeys = new Set<string>();
    if (mode === "bm25") {
      for (const [key] of bm25Ranked) candidateKeys.add(key);
    } else if (mode === "vector") {
      for (const [key] of vectorRanked) candidateKeys.add(key);
    } else {
      for (const [key] of bm25Ranked) candidateKeys.add(key);
      for (const [key] of vectorRanked) candidateKeys.add(key);
    }

    const scoredCandidates = Array.from(candidateKeys).map((key) => {
      const bScore = bm25Scores.get(key) ?? 0;
      const vScore = vectorScores.get(key) ?? 0;
      const bRank = bm25RankMap.get(key);
      const vRank = vectorRankMap.get(key);

      let sortScore = 0;
      if (mode === "bm25") {
        sortScore = bScore;
      } else if (mode === "vector") {
        sortScore = vScore;
      } else {
        sortScore =
          (bRank !== undefined ? lexicalWeight / (rrfK + bRank) : 0) +
          (vRank !== undefined ? vectorWeight / (rrfK + vRank) : 0);
      }

      return {
        key,
        sortScore,
        bm25Score: bScore,
        vectorScore: vScore,
      };
    });

    scoredCandidates.sort(
      (a, b) => b.sortScore - a.sortScore || b.bm25Score - a.bm25Score || a.key.localeCompare(b.key)
    );

    const queryTerms = tokenize(rawQuery);
    const topSlice = scoredCandidates.slice(0, topK);

    const hits: QueryHit[] = [];
    for (let i = 0; i < topSlice.length; i += 1) {
      const item = topSlice[i];
      if (!item) continue;
      const chunk = this.chunksByKey.get(item.key);
      if (!chunk) continue;
      const doc = this.documents.get(chunk.docId);
      if (!doc) continue;

      const citation = `[${i + 1}] ${chunk.docId}#${chunk.chunkIndex} (${chunk.sectionPath})`;
      const snippet = buildSnippet(chunk.text, queryTerms);
      hits.push({
        rank: i + 1,
        citation,
        docId: chunk.docId,
        title: doc.title,
        namespace: doc.namespace,
        tags: doc.tags,
        chunkIndex: chunk.chunkIndex,
        sectionPath: chunk.sectionPath,
        chunkHash: chunk.chunkHash,
        rrfScore: Number(item.sortScore.toFixed(6)),
        bm25Score: Number(item.bm25Score.toFixed(4)),
        vectorScore: Number(item.vectorScore.toFixed(4)),
        snippet,
      });
    }

    const groundedContext = hits
      .map((hit) => `${hit.citation} — ${hit.title}\n${hit.snippet}`)
      .join("\n\n");

    return {
      query: rawQuery,
      mode,
      totalHits: scoredCandidates.length,
      durationMs: Number((performance.now() - start).toFixed(3)),
      hits,
      groundedContext,
    };
  }

  exportSnapshot(createdAt?: string): SealedSnapshot {
    const records: SnapshotDocumentRecord[] = Array.from(this.documents.values()).map((doc) => ({
      docId: doc.docId,
      title: doc.title,
      namespace: doc.namespace,
      tags: doc.tags,
      docHash: doc.docHash,
      tierUsed: doc.tierUsed,
      updatedAt: doc.updatedAt,
      chunks: doc.chunks.map((c) => ({
        chunkIndex: c.chunkIndex,
        sectionPath: c.sectionPath,
        charCount: c.charCount,
        chunkHash: c.chunkHash,
        text: c.text,
      })),
    }));
    return createSealedSnapshot(records, createdAt);
  }

  getStats(): StoreStats {
    const namespaces = Array.from(
      new Set(Array.from(this.documents.values()).map((d) => d.namespace))
    ).sort();
    const snapshot = this.exportSnapshot("1970-01-01T00:00:00.000Z");

    return {
      documents: this.documents.size,
      chunks: this.chunksByKey.size,
      namespaces,
      embeddingDimensions: this.embedder.dimensions,
      chunkMaxChars: this.chunkMaxChars,
      chunkOverlapChars: this.chunkOverlapChars,
      sealedSnapshotHash: snapshot.integrityHash,
    };
  }
}

/**
 * Seeds three production-style technical engineering runbooks for immediate demo searchability.
 */
export function seedDemoCorpus(store: HybridRagStore): void {
  store.ingest({
    docId: "runbook-rate-limit",
    title: "API Gateway Rate Limiting & Token Bucket Runbook",
    namespace: "operations",
    tags: ["rate-limit", "redis", "gateway", "http-429"],
    contentType: "markdown",
    content: `# API Rate Limiting Runbook

## Sliding Window Enforcement
Production edge gateways enforce per-tenant sliding windows backed by Redis atomic Lua scripts. Requests exceeding the burst allowance receive HTTP 429 with an explicit Retry-After header.

## Burst Handling & Degradation
During upstream latency spikes, shed non-critical batch workloads first while preserving interactive search and webhook verification quotas. Always isolate read-only health endpoints from tenant throttling buckets.`,
  });

  store.ingest({
    docId: "guide-mcp-security",
    title: "MCP Tool Sandboxing & Least-Privilege Architecture",
    namespace: "architecture",
    tags: ["mcp", "security", "rbac", "audit"],
    contentType: "markdown",
    content: `# MCP Security Architecture Guide

## Process & Shell Isolation
Never concatenate untrusted LLM arguments into shell strings. Invoke binaries directly through execFile with strict argument allowlists and split read-only vs administrative tool profiles.

## Credential Redaction & Audit Chains
Inspect all inbound payloads for API keys, personal access tokens, and prompt-injection overrides before persisting embeddings or writing structured audit logs.`,
  });

  store.ingest({
    docId: "postmortem-queue-backpressure",
    title: "Incident Postmortem: Ingestion Queue Backpressure",
    namespace: "incidents",
    tags: ["postmortem", "queue", "idempotency", "backpressure"],
    contentType: "markdown",
    content: `# Incident Postmortem: Ingestion Queue Backpressure

## Root Cause Analysis
Duplicate webhook deliveries bypassed content-addressed deduplication, queuing redundant chunking jobs and saturating worker concurrency pools for 14 minutes.

## Remediation & Content Hashing
Every document now computes a canonical SHA-256 content hash over metadata and normalized Markdown. Matching hashes short-circuit immediately with status unchanged.`,
  });
}
