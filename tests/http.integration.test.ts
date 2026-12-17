import test, { after, before } from "node:test";
import assert from "node:assert/strict";
import { type AddressInfo } from "node:net";
import { createRagServer, type RagServerContext } from "../src/server.js";

const API_KEY = "test-integration-rag-key";
let ctx: RagServerContext;
let baseUrl = "";

before(async () => {
  ctx = createRagServer({
    config: {
      host: "127.0.0.1",
      port: 0,
      apiKey: API_KEY,
      chunkMaxChars: 500,
      chunkOverlapChars: 60,
      rateLimitMax: 200,
      rateLimitWindowMs: 60_000,
      seedDemoDocs: true,
    },
  });

  await new Promise<void>((resolve) => {
    ctx.server.listen(0, "127.0.0.1", () => {
      const addr = ctx.server.address() as AddressInfo;
      baseUrl = `http://127.0.0.1:${addr.port}`;
      resolve();
    });
  });
});

after(async () => {
  await new Promise<void>((resolve, reject) => {
    ctx.server.close((err) => (err ? reject(err) : resolve()));
  });
});

test("HTTP UI, security headers, health, stats, and auth boundaries work end to end", async () => {
  const uiRes = await fetch(`${baseUrl}/`);
  assert.equal(uiRes.status, 200);
  assert.equal(uiRes.headers.get("x-frame-options"), "DENY");
  assert.equal(uiRes.headers.get("x-content-type-options"), "nosniff");
  const uiHtml = await uiRes.text();
  assert.ok(uiHtml.includes("Hybrid RAG &amp; Content Ingestion Inspector"));

  const healthRes = await fetch(`${baseUrl}/health`);
  assert.equal(healthRes.status, 200);
  const health = (await healthRes.json()) as { status: string; documents: number };
  assert.equal(health.status, "ok");
  assert.equal(health.documents, 3);

  const unauthRes = await fetch(`${baseUrl}/api/ingest`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ docId: "nope", title: "Nope", content: "hello" }),
  });
  assert.equal(unauthRes.status, 401);
});

test("HTTP ingest handles SSRF rejection, secret redaction, idempotency, grounded query, snapshot verify, and delete", async () => {
  const ssrfRes = await fetch(`${baseUrl}/api/ingest`, {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      "X-API-Key": API_KEY,
    },
    body: JSON.stringify({
      docId: "bad-ssrf",
      title: "Metadata Probe",
      sourceUrl: "http://169.254.169.254/latest/meta-data/",
      content: "Should fail before indexing.",
    }),
  });
  assert.equal(ssrfRes.status, 400);

  const ingestBody = {
    docId: "webhook-signing-guide",
    title: "Webhook HMAC Verification Runbook",
    namespace: "security",
    tags: ["webhooks", "hmac"],
    contentType: "html",
    sourceUrl: "https://docs.example.com/security/webhooks",
    content: `<article>
      <h1>HMAC Verification</h1>
      <p>Validate SHA-256 signatures and immediately revoke leaked keys such as sk-secretkey9999999999999999.</p>
    </article>`,
  };

  const createdRes = await fetch(`${baseUrl}/api/ingest`, {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      Authorization: `Bearer ${API_KEY}`,
    },
    body: JSON.stringify(ingestBody),
  });
  assert.equal(createdRes.status, 201);
  const created = (await createdRes.json()) as {
    status: string;
    tierUsed: string;
    redactedSecretsCount: number;
  };
  assert.equal(created.status, "created");
  assert.equal(created.tierUsed, "html-readability");
  assert.equal(created.redactedSecretsCount, 1);

  const unchangedRes = await fetch(`${baseUrl}/api/ingest`, {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      "X-API-Key": API_KEY,
    },
    body: JSON.stringify(ingestBody),
  });
  assert.equal(unchangedRes.status, 200);
  const unchanged = (await unchangedRes.json()) as { status: string };
  assert.equal(unchanged.status, "unchanged");

  const queryRes = await fetch(`${baseUrl}/api/query`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      query: "validate SHA-256 HMAC webhook signatures",
      namespace: "security",
      mode: "hybrid",
      topK: 3,
    }),
  });
  assert.equal(queryRes.status, 200);
  const queryJson = (await queryRes.json()) as {
    hits: Array<{ docId: string; citation: string; snippet: string }>;
    groundedContext: string;
  };
  assert.equal(queryJson.hits[0]?.docId, "webhook-signing-guide");
  assert.ok(queryJson.hits[0]?.snippet.includes("[REDACTED_SECRET]"));
  assert.ok(!queryJson.groundedContext.includes("sk-secretkey9999999999999999"));

  const snapRes = await fetch(`${baseUrl}/api/snapshot`);
  assert.equal(snapRes.status, 200);
  const snapshot = (await snapRes.json()) as {
    documents: Array<{ docId: string; title: string }>;
    [key: string]: unknown;
  };

  const verifyOkRes = await fetch(`${baseUrl}/api/snapshot/verify`, {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      "X-API-Key": API_KEY,
    },
    body: JSON.stringify(snapshot),
  });
  assert.equal(verifyOkRes.status, 200);
  const verifyOk = (await verifyOkRes.json()) as { valid: boolean };
  assert.equal(verifyOk.valid, true);

  const tamperedSnapshot = {
    ...snapshot,
    documents: snapshot.documents.map((doc, idx) =>
      idx === 0 ? { ...doc, title: "Tampered Title" } : doc
    ),
  };
  const verifyBadRes = await fetch(`${baseUrl}/api/snapshot/verify`, {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      "X-API-Key": API_KEY,
    },
    body: JSON.stringify(tamperedSnapshot),
  });
  assert.equal(verifyBadRes.status, 200);
  const verifyBad = (await verifyBadRes.json()) as { valid: boolean };
  assert.equal(verifyBad.valid, false);

  const delUnauth = await fetch(`${baseUrl}/api/documents/webhook-signing-guide`, {
    method: "DELETE",
  });
  assert.equal(delUnauth.status, 401);

  const delOk = await fetch(`${baseUrl}/api/documents/webhook-signing-guide`, {
    method: "DELETE",
    headers: { "X-API-Key": API_KEY },
  });
  assert.equal(delOk.status, 200);

  const delMissing = await fetch(`${baseUrl}/api/documents/webhook-signing-guide`, {
    method: "DELETE",
    headers: { "X-API-Key": API_KEY },
  });
  assert.equal(delMissing.status, 404);
});
