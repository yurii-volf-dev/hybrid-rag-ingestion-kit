const STOP_WORDS = new Set([
  "the", "a", "an", "is", "are", "was", "were", "be", "been", "to", "of",
  "and", "in", "on", "for", "with", "at", "by", "from", "as", "it", "this",
  "that", "or", "if", "not", "into", "can", "will", "should", "must",
]);

/**
 * Extracts normalized lowercase alphanumeric tokens filtering common stop words.
 */
export function tokenize(text: string): string[] {
  const rawMatches = text.toLowerCase().match(/[a-z0-9]{2,}/g);
  if (!rawMatches) {
    return [];
  }
  const tokens: string[] = [];
  for (const token of rawMatches) {
    if (!STOP_WORDS.has(token)) {
      tokens.push(token);
    }
  }
  return tokens;
}

interface IndexedEntry {
  readonly docId: string;
  readonly length: number;
  readonly termFreqs: Map<string, number>;
}

/**
 * In-memory Okapi BM25 inverted index supporting atomic document deletion and filtered scoring.
 */
export class BM25Index {
  private readonly k1 = 1.5;
  private readonly b = 0.75;
  private readonly entries = new Map<string, IndexedEntry>();
  private readonly docKeys = new Map<string, Set<string>>();
  private readonly postings = new Map<string, Map<string, number>>();
  private totalLength = 0;

  get size(): number {
    return this.entries.size;
  }

  addChunk(key: string, docId: string, text: string): void {
    if (this.entries.has(key)) {
      this.removeKey(key);
    }

    const tokens = tokenize(text);
    const termFreqs = new Map<string, number>();
    for (const token of tokens) {
      termFreqs.set(token, (termFreqs.get(token) ?? 0) + 1);
    }

    this.entries.set(key, {
      docId,
      length: tokens.length,
      termFreqs,
    });
    this.totalLength += tokens.length;

    let keysForDoc = this.docKeys.get(docId);
    if (!keysForDoc) {
      keysForDoc = new Set<string>();
      this.docKeys.set(docId, keysForDoc);
    }
    keysForDoc.add(key);

    for (const [term, tf] of termFreqs.entries()) {
      let termMap = this.postings.get(term);
      if (!termMap) {
        termMap = new Map<string, number>();
        this.postings.set(term, termMap);
      }
      termMap.set(key, tf);
    }
  }

  removeDocument(docId: string): number {
    const keys = this.docKeys.get(docId);
    if (!keys) {
      return 0;
    }
    const copy = Array.from(keys);
    for (const key of copy) {
      this.removeKey(key);
    }
    this.docKeys.delete(docId);
    return copy.length;
  }

  private removeKey(key: string): void {
    const entry = this.entries.get(key);
    if (!entry) {
      return;
    }
    this.totalLength -= entry.length;
    for (const term of entry.termFreqs.keys()) {
      const termMap = this.postings.get(term);
      if (termMap) {
        termMap.delete(key);
        if (termMap.size === 0) {
          this.postings.delete(term);
        }
      }
    }
    this.entries.delete(key);
    const docSet = this.docKeys.get(entry.docId);
    if (docSet) {
      docSet.delete(key);
      if (docSet.size === 0) {
        this.docKeys.delete(entry.docId);
      }
    }
  }

  /**
   * Computes Okapi BM25 scores for matching chunks, optionally restricted to allowedKeys.
   */
  search(query: string, allowedKeys?: ReadonlySet<string>): Map<string, number> {
    const scores = new Map<string, number>();
    const totalChunks = this.entries.size;
    if (totalChunks === 0) {
      return scores;
    }

    const queryTokens = Array.from(new Set(tokenize(query)));
    if (queryTokens.length === 0) {
      return scores;
    }

    const avgDocLen = this.totalLength / totalChunks || 1;

    for (const term of queryTokens) {
      const termMap = this.postings.get(term);
      if (!termMap || termMap.size === 0) {
        continue;
      }

      const df = termMap.size;
      const idf = Math.log(1 + (totalChunks - df + 0.5) / (df + 0.5));

      for (const [key, tf] of termMap.entries()) {
        if (allowedKeys && !allowedKeys.has(key)) {
          continue;
        }
        const entry = this.entries.get(key);
        if (!entry) {
          continue;
        }
        const norm = 1 - this.b + this.b * (entry.length / avgDocLen);
        const tfComponent = (tf * (this.k1 + 1)) / (tf + this.k1 * norm);
        const score = idf * tfComponent;
        if (score > 0) {
          scores.set(key, (scores.get(key) ?? 0) + score);
        }
      }
    }

    return scores;
  }
}
