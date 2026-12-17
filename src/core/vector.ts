import { createHash } from "node:crypto";
import { tokenize } from "./bm25.js";

/**
 * Pluggable embedding interface allowing drop-in external embedding providers (OpenAI/Voyage/local).
 */
export interface EmbeddingProvider {
  readonly dimensions: number;
  embed(text: string): Float32Array;
}

function l2Normalize(vec: Float32Array): Float32Array {
  let sumSq = 0;
  for (let i = 0; i < vec.length; i += 1) {
    const val = vec[i] ?? 0;
    sumSq += val * val;
  }
  if (sumSq === 0) {
    return vec;
  }
  const invNorm = 1 / Math.sqrt(sumSq);
  for (let i = 0; i < vec.length; i += 1) {
    vec[i] = (vec[i] ?? 0) * invNorm;
  }
  return vec;
}

/**
 * Zero-dependency deterministic 256-dim signed feature-hashing embedder over
 * unigrams, word bigrams, and character 3-grams with L2 normalization.
 */
export class HashProjectionEmbedder implements EmbeddingProvider {
  readonly dimensions: number;

  constructor(dimensions = 256) {
    this.dimensions = dimensions;
  }

  private projectFeature(vec: Float32Array, feature: string, weight: number): void {
    const digest = createHash("sha256").update(feature, "utf8").digest();
    const bucket = digest.readUInt32BE(0) % this.dimensions;
    const sign = ((digest.readUInt8(4) ?? 0) & 1) === 0 ? 1 : -1;
    vec[bucket] = (vec[bucket] ?? 0) + sign * weight;
  }

  embed(text: string): Float32Array {
    const vec = new Float32Array(this.dimensions);
    const tokens = tokenize(text);
    if (tokens.length === 0) {
      return vec;
    }

    for (let i = 0; i < tokens.length; i += 1) {
      const token = tokens[i] ?? "";
      this.projectFeature(vec, `u:${token}`, 1.0);

      if (i + 1 < tokens.length) {
        const next = tokens[i + 1] ?? "";
        this.projectFeature(vec, `b:${token}_${next}`, 0.85);
      }

      if (token.length >= 3) {
        for (let c = 0; c <= token.length - 3; c += 1) {
          this.projectFeature(vec, `c3:${token.slice(c, c + 3)}`, 0.45);
        }
      }
    }

    return l2Normalize(vec);
  }
}

/**
 * Computes cosine similarity between two equal-length Float32Arrays.
 */
export function cosineSimilarity(a: Float32Array, b: Float32Array): number {
  const len = Math.min(a.length, b.length);
  if (len === 0) {
    return 0;
  }
  let dot = 0;
  let normA = 0;
  let normB = 0;
  for (let i = 0; i < len; i += 1) {
    const va = a[i] ?? 0;
    const vb = b[i] ?? 0;
    dot += va * vb;
    normA += va * va;
    normB += vb * vb;
  }
  if (normA === 0 || normB === 0) {
    return 0;
  }
  return dot / (Math.sqrt(normA) * Math.sqrt(normB));
}
