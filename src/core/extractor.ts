import { performance } from "node:perf_hooks";
import { assertSafePublicUrl } from "../security/sanitizer.js";

export type ContentType = "markdown" | "html" | "text";
export type ExtractionTier = "markdown" | "html-readability" | "text-fallback";

export interface ExtractInput {
  readonly content: string;
  readonly contentType?: ContentType;
  readonly sourceUrl?: string;
}

export interface ExtractResult {
  readonly markdown: string;
  readonly tierUsed: ExtractionTier;
  readonly originalBytes: number;
  readonly extractedBytes: number;
  readonly durationMs: number;
}

const ENTITY_MAP: Readonly<Record<string, string>> = {
  amp: "&",
  lt: "<",
  gt: ">",
  quot: "\"",
  apos: "'",
  "#39": "'",
  nbsp: " ",
};

function decodeHtmlEntities(input: string): string {
  return input.replace(/&([a-zA-Z0-9#xX]+);/g, (full, entity: string) => {
    const mapped = ENTITY_MAP[entity.toLowerCase()];
    if (mapped !== undefined) {
      return mapped;
    }
    if (entity.startsWith("#x") || entity.startsWith("#X")) {
      const code = Number.parseInt(entity.slice(2), 16);
      return Number.isFinite(code) && code > 0 ? String.fromCodePoint(code) : full;
    }
    if (entity.startsWith("#")) {
      const code = Number.parseInt(entity.slice(1), 10);
      return Number.isFinite(code) && code > 0 ? String.fromCodePoint(code) : full;
    }
    return full;
  });
}

function normalizeWhitespace(input: string): string {
  return input
    .replace(/\r\n?/g, "\n")
    .split("\n")
    .map((line) => line.replace(/[ \t]+$/g, ""))
    .join("\n")
    .replace(/\n{3,}/g, "\n\n")
    .trim();
}

function extractHtmlToMarkdown(html: string): string {
  let out = html
    // Remove non-content HTML chrome before readability conversion
    .replace(/<!--[\s\S]*?-->/g, " ")
    .replace(/<\s*(script|style|noscript|nav|footer)\b[^>]*>[\s\S]*?<\s*\/\s*\1\s*>/gi, "\n");

  // Preserve semantic heading hierarchy
  for (let level = 1; level <= 6; level += 1) {
    const hashes = "#".repeat(level);
    const re = new RegExp(`<\\s*h${level}\\b[^>]*>([\\s\\S]*?)<\\s*\\/\\s*h${level}\\s*>`, "gi");
    out = out.replace(re, (_, inner: string) => `\n\n${hashes} ${inner.replace(/<[^>]+>/g, " ").trim()}\n\n`);
  }

  out = out
    .replace(/<\s*li\b[^>]*>/gi, "\n- ")
    .replace(/<\s*\/\s*li\s*>/gi, "")
    .replace(/<\s*br\s*\/?>/gi, "\n")
    .replace(/<\s*\/?\s*(?:p|div|article|section|main|header|blockquote|pre|tr|table|ul|ol)\b[^>]*>/gi, "\n\n")
    .replace(/<\s*(?:td|th)\b[^>]*>/gi, " ")
    .replace(/<[^>]+>/g, "");

  out = decodeHtmlEntities(out);
  return normalizeWhitespace(out);
}

function detectContentType(content: string): ContentType {
  if (/<!doctype\s+html|<html\b|<article\b|<section\b|<h[1-6]\b|<p\b|<div\b|<body\b/i.test(content)) {
    return "html";
  }
  if (/^\s{0,3}#{1,6}\s+\S/m.test(content) || /^\s*[-*+]\s+\S/m.test(content) || /```/.test(content)) {
    return "markdown";
  }
  return "text";
}

/**
 * Tiered content extractor supporting Markdown pass-through, HTML readability extraction,
 * and plaintext normalization, gated by strict public-URL SSRF checks when sourceUrl is supplied.
 */
export function extractContent(input: ExtractInput): ExtractResult {
  const start = performance.now();
  if (input.sourceUrl !== undefined && input.sourceUrl.trim().length > 0) {
    assertSafePublicUrl(input.sourceUrl);
  }

  const originalBytes = Buffer.byteLength(input.content, "utf8");
  const resolvedType = input.contentType ?? detectContentType(input.content);

  let tierUsed: ExtractionTier;
  let markdown: string;

  if (resolvedType === "markdown") {
    tierUsed = "markdown";
    markdown = normalizeWhitespace(input.content);
  } else if (resolvedType === "html") {
    tierUsed = "html-readability";
    markdown = extractHtmlToMarkdown(input.content);
  } else {
    tierUsed = "text-fallback";
    markdown = normalizeWhitespace(input.content);
  }

  return {
    markdown,
    tierUsed,
    originalBytes,
    extractedBytes: Buffer.byteLength(markdown, "utf8"),
    durationMs: Number((performance.now() - start).toFixed(3)),
  };
}
