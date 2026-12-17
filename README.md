# Hybrid RAG & Content Ingestion Kit

[![CI](https://img.shields.io/badge/CI-GitHub%20Actions-2088FF?logo=githubactions&logoColor=white)](.github/workflows/ci.yml)
[![Node.js](https://img.shields.io/badge/Node.js-24%20ESM-339933?logo=nodedotjs&logoColor=white)](package.json)
[![TypeScript](https://img.shields.io/badge/TypeScript-5.8%20Strict-3178C6?logo=typescript&logoColor=white)](tsconfig.json)
[![Runtime Deps](https://img.shields.io/badge/Runtime%20Dependencies-0-0F766E)](package.json)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

A **zero-runtime-dependency Hybrid RAG & Secure Content Ingestion Engine** in strict TypeScript & Node.js v24. Combines **SSRF-guarded tiered content extraction**, **automated secret redaction**, **heading-aware Markdown chunking**, **Okapi BM25 + 256-dim vector Reciprocal Rank Fusion (RRF)** retrieval, grounded citations, and **SHA-256 tamper-evident corpus snapshots** with an interactive Inspector Workbench UI.

---

## Architecture

```mermaid
flowchart TD
    IN["Ingest Request<br/>(POST /api/ingest)"] --> AUTH{"API Key<br/>(timingSafeEqual)"}
    AUTH -->|Invalid| U401["401 Unauthorized"]
    AUTH -->|Valid| SSRF["SSRF Guard<br/>(assertSafePublicUrl)"]
    SSRF -->|Private / Metadata| B400["400 Blocked"]
    SSRF -->|Public / Inline| SAN["Sanitizer<br/>(Secret Redaction + Injection Warnings)"]
    SAN --> EXT["Tiered Extractor<br/>(Markdown / HTML Readability / Text)"]
    EXT --> HASH{"SHA-256 docHash<br/>Changed?"}
    HASH -->|No| UNC["200 Unchanged (Idempotent Skip)"]
    HASH -->|Yes| CHK["Heading-Aware Markdown Chunker<br/>(sectionPath + overlap + SHA-256 chunkHash)"]
    CHK --> IDX["Dual Index<br/>(Okapi BM25 + 256-dim Feature Vector)"]
    Q["POST /api/query"] --> RRF["Reciprocal Rank Fusion (k=60)<br/>+ Metadata Filters + Citations"]
    IDX --> RRF
    IDX --> SNAP["GET /api/snapshot<br/>(Canonical SHA-256 Sealed Snapshot)"]
```

---

## Security & Retrieval Controls

| Capability | Behavior | Source |
|---|---|---|
| **Secret Redaction & Injection Guard** | Scrubs API keys, PATs, AWS access keys, and Bearer tokens (`[REDACTED_SECRET]`) prior to indexing and flags prompt-injection or inline script directives. | [`src/security/sanitizer.ts`](src/security/sanitizer.ts) |
| **SSRF URL Guard** | Enforces public `http:` / `https:` URLs while blocking `localhost`, `.local`, `.internal`, RFC1918, `169.254.169.254`, CGNAT, and private IPv6 ranges. | [`src/security/sanitizer.ts`](src/security/sanitizer.ts) |
| **Tiered Readability Extractor** | Supports native Markdown, HTML readability stripping (`<script>`, `<style>`, `<nav>`, entity decoding), and normalized plaintext fallback. | [`src/core/extractor.ts`](src/core/extractor.ts) |
| **Structure-Aware Chunker** | Preserves heading ancestry (`H1 > H2 > H3`) outside code fences, splits cleanly across paragraph/sentence boundaries with overlap, and hashes every chunk (`SHA-256`). | [`src/core/chunker.ts`](src/core/chunker.ts) |
| **Okapi BM25 + Vector RRF** | Fuses exact lexical BM25 scores (`k1=1.5, b=0.75`) with pluggable 256-dim L2-normalized vector cosine similarity via Reciprocal Rank Fusion (`k=60`). | [`src/core/bm25.ts`](src/core/bm25.ts), [`src/core/vector.ts`](src/core/vector.ts) |
| **Sealed Corpus Snapshots** | Exports canonically sorted JSON sealed with a SHA-256 integrity hash verified via constant-time `crypto.timingSafeEqual`. | [`src/core/snapshot.ts`](src/core/snapshot.ts) |

---

## Quickstart

```bash
npm install
npm run typecheck
npm test
```

### Start Server & Inspector Workbench UI

```bash
cp .env.example .env
npm run build
npm start
# Open http://127.0.0.1:3335/
```

### Run Hardened Docker Container

```bash
docker compose up --build
```

---

## REST API Walkthrough (`curl`)

1. **Query the seeded engineering corpus with Hybrid RRF + namespace filter:**
   ```bash
   curl -s -X POST http://127.0.0.1:3335/api/query \
     -H "Content-Type: application/json" \
     -d '{"query":"sliding window rate limit HTTP 429","mode":"hybrid","namespace":"operations","topK":3}'
   ```

2. **Ingest an HTML document with automatic secret redaction:**
   ```bash
   curl -s -X POST http://127.0.0.1:3335/api/ingest \
     -H "X-API-Key: demo-rag-key-change-me" \
     -H "Content-Type: application/json" \
     -d '{"docId":"ops-webhook","title":"Webhook Runbook","namespace":"operations","contentType":"html","content":"<article><h1>Webhook Signing</h1><p>Rotate sk-liveexample1234567890abcdef immediately.</p></article>"}'
   ```

3. **Export and cryptographically verify a sealed snapshot:**
   ```bash
   curl -s http://127.0.0.1:3335/api/snapshot | \
     curl -s -X POST http://127.0.0.1:3335/api/snapshot/verify \
       -H "X-API-Key: demo-rag-key-change-me" \
       -H "Content-Type: application/json" \
       --data-binary @-
   ```

---

Built by **Yurii Volf** · [yuriivolf.dev](https://yuriivolf.dev) · [yurii.volf.dev@gmail.com](mailto:yurii.volf.dev@gmail.com)
