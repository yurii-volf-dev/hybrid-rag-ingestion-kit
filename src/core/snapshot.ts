import { createHash, timingSafeEqual } from "node:crypto";

export interface SnapshotChunkRecord {
  readonly chunkIndex: number;
  readonly sectionPath: string;
  readonly charCount: number;
  readonly chunkHash: string;
  readonly text: string;
}

export interface SnapshotDocumentRecord {
  readonly docId: string;
  readonly title: string;
  readonly namespace: string;
  readonly tags: readonly string[];
  readonly docHash: string;
  readonly tierUsed: string;
  readonly updatedAt: string;
  readonly chunks: readonly SnapshotChunkRecord[];
}

export interface SealedSnapshotPayload {
  readonly version: 1;
  readonly createdAt: string;
  readonly documentCount: number;
  readonly chunkCount: number;
  readonly documents: readonly SnapshotDocumentRecord[];
  readonly digestAlgorithm: "sha256";
}

export interface SealedSnapshot extends SealedSnapshotPayload {
  readonly integrityHash: string;
}

export interface SnapshotVerifyResult {
  readonly valid: boolean;
  readonly reason: string;
  readonly expectedHash?: string;
  readonly actualHash?: string;
  readonly documentCount: number;
  readonly chunkCount: number;
}

/**
 * Produces deterministic JSON with object keys sorted lexicographically at every depth.
 */
export function canonicalStringify(value: unknown): string {
  if (value === null || typeof value !== "object") {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return `[${value.map((item) => canonicalStringify(item)).join(",")}]`;
  }
  const obj = value as Record<string, unknown>;
  const keys = Object.keys(obj)
    .filter((k) => obj[k] !== undefined)
    .sort();
  const pairs = keys.map((k) => `${JSON.stringify(k)}:${canonicalStringify(obj[k])}`);
  return `{${pairs.join(",")}}`;
}

function computeSnapshotDigest(payload: SealedSnapshotPayload): string {
  return createHash("sha256").update(canonicalStringify(payload), "utf8").digest("hex");
}

/**
 * Seals indexed documents into a canonical SHA-256 tamper-evident snapshot.
 */
export function createSealedSnapshot(
  documents: readonly SnapshotDocumentRecord[],
  createdAt: string = new Date().toISOString()
): SealedSnapshot {
  const sortedDocs = [...documents].sort((a, b) => a.docId.localeCompare(b.docId));
  const chunkCount = sortedDocs.reduce((acc, doc) => acc + doc.chunks.length, 0);

  const payload: SealedSnapshotPayload = {
    version: 1,
    createdAt,
    documentCount: sortedDocs.length,
    chunkCount,
    documents: sortedDocs,
    digestAlgorithm: "sha256",
  };

  return {
    ...payload,
    integrityHash: computeSnapshotDigest(payload),
  };
}

/**
 * Verifies a sealed snapshot using constant-time digest comparison.
 */
export function verifySealedSnapshot(input: unknown): SnapshotVerifyResult {
  if (!input || typeof input !== "object" || Array.isArray(input)) {
    return {
      valid: false,
      reason: "Snapshot must be a JSON object",
      documentCount: 0,
      chunkCount: 0,
    };
  }

  const record = input as Record<string, unknown>;
  const providedHash = typeof record["integrityHash"] === "string" ? record["integrityHash"] : "";
  const documents = Array.isArray(record["documents"])
    ? (record["documents"] as SnapshotDocumentRecord[])
    : [];
  const docCount = typeof record["documentCount"] === "number" ? record["documentCount"] : 0;
  const chunkCount = typeof record["chunkCount"] === "number" ? record["chunkCount"] : 0;

  if (!/^[a-f0-9]{64}$/i.test(providedHash)) {
    return {
      valid: false,
      reason: "Missing or malformed 64-char SHA-256 integrityHash",
      documentCount: docCount,
      chunkCount,
    };
  }

  if (
    record["version"] !== 1 ||
    record["digestAlgorithm"] !== "sha256" ||
    typeof record["createdAt"] !== "string" ||
    docCount !== documents.length
  ) {
    return {
      valid: false,
      reason: "Snapshot metadata structure mismatch",
      documentCount: docCount,
      chunkCount,
    };
  }

  const actualChunkCount = documents.reduce(
    (sum, doc) => sum + (Array.isArray(doc?.chunks) ? doc.chunks.length : 0),
    0
  );
  if (chunkCount !== actualChunkCount) {
    return {
      valid: false,
      reason: "Chunk count does not match document chunks",
      documentCount: docCount,
      chunkCount,
    };
  }

  const payload: SealedSnapshotPayload = {
    version: 1,
    createdAt: record["createdAt"],
    documentCount: docCount,
    chunkCount,
    documents,
    digestAlgorithm: "sha256",
  };

  const expectedHash = computeSnapshotDigest(payload);
  const actualHash = providedHash.toLowerCase();
  const matches = timingSafeEqual(
    Buffer.from(expectedHash, "utf8"),
    Buffer.from(actualHash, "utf8")
  );

  return {
    valid: matches,
    reason: matches ? "SHA-256 integrity verified" : "Snapshot integrity mismatch: content or metadata was tampered",
    expectedHash,
    actualHash,
    documentCount: docCount,
    chunkCount,
  };
}
