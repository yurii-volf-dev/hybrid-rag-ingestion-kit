import { createHash } from "node:crypto";

export interface DocumentChunk {
  readonly key: string;
  readonly docId: string;
  readonly chunkIndex: number;
  readonly sectionPath: string;
  readonly text: string;
  readonly charCount: number;
  readonly chunkHash: string;
}

export interface ChunkOptions {
  readonly maxChars: number;
  readonly overlapChars: number;
}

interface SectionBlock {
  readonly sectionPath: string;
  readonly body: string;
}

export function sha256Hex(value: string): string {
  return createHash("sha256").update(value, "utf8").digest("hex");
}

function splitMarkdownSections(markdown: string): SectionBlock[] {
  const lines = markdown.split("\n");
  const headingStack: Array<{ level: number; title: string }> = [];
  const sections: SectionBlock[] = [];
  let currentLines: string[] = [];
  let inFence = false;

  const flushSection = (): void => {
    const body = currentLines.join("\n").trim();
    currentLines = [];
    if (!body) {
      return;
    }
    const sectionPath =
      headingStack.length > 0
        ? headingStack.map((item) => item.title).join(" > ")
        : "Root";
    sections.push({ sectionPath, body });
  };

  for (const line of lines) {
    const trimmed = line.trim();
    if (trimmed.startsWith("```")) {
      inFence = !inFence;
      currentLines.push(line);
      continue;
    }

    if (!inFence) {
      const headingMatch = /^(#{1,6})\s+(.+?)\s*#*$/.exec(trimmed);
      if (headingMatch) {
        flushSection();
        const level = headingMatch[1]?.length ?? 1;
        const title = (headingMatch[2] ?? "").trim();
        while (headingStack.length > 0 && (headingStack[headingStack.length - 1]?.level ?? 0) >= level) {
          headingStack.pop();
        }
        headingStack.push({ level, title });
        currentLines.push(trimmed);
        continue;
      }
    }

    currentLines.push(line);
  }

  flushSection();
  return sections;
}

function splitLongSegment(segment: string, maxChars: number, overlapChars: number): string[] {
  if (segment.length <= maxChars) {
    return [segment];
  }

  const out: string[] = [];
  const safeOverlap = Math.max(0, Math.min(overlapChars, maxChars - 20));
  let start = 0;

  while (start < segment.length) {
    let end = Math.min(segment.length, start + maxChars);
    if (end < segment.length) {
      const windowSlice = segment.slice(start, end);
      const sentenceBoundary = Math.max(
        windowSlice.lastIndexOf(". "),
        windowSlice.lastIndexOf("? "),
        windowSlice.lastIndexOf("! "),
        windowSlice.lastIndexOf("\n")
      );
      if (sentenceBoundary > Math.floor(maxChars * 0.45)) {
        end = start + sentenceBoundary + 1;
      } else {
        const wordBoundary = windowSlice.lastIndexOf(" ");
        if (wordBoundary > Math.floor(maxChars * 0.45)) {
          end = start + wordBoundary;
        }
      }
    }

    const piece = segment.slice(start, end).trim();
    if (piece.length > 0) {
      out.push(piece);
    }

    if (end >= segment.length) {
      break;
    }

    let nextStart = end - safeOverlap;
    if (safeOverlap > 0 && nextStart > start) {
      const alignSpace = segment.indexOf(" ", nextStart);
      if (alignSpace > nextStart && alignSpace < end) {
        nextStart = alignSpace + 1;
      }
    }
    start = nextStart > start ? nextStart : end;
  }

  return out;
}

function splitSectionBody(body: string, maxChars: number, overlapChars: number): string[] {
  if (body.length <= maxChars) {
    return [body];
  }

  const paragraphs = body
    .split(/\n{2,}/)
    .map((p) => p.trim())
    .filter((p) => p.length > 0);

  const pieces: string[] = [];
  let buffer = "";

  const pushWithOverlap = (nextBuffer: string): void => {
    const trimmed = nextBuffer.trim();
    if (trimmed.length > 0) {
      pieces.push(trimmed);
    }
  };

  for (const para of paragraphs) {
    if (para.length > maxChars) {
      if (buffer.trim().length > 0) {
        pushWithOverlap(buffer);
        buffer = "";
      }
      pieces.push(...splitLongSegment(para, maxChars, overlapChars));
      continue;
    }

    const candidate = buffer ? `${buffer}\n\n${para}` : para;
    if (candidate.length <= maxChars) {
      buffer = candidate;
    } else {
      pushWithOverlap(buffer);
      if (overlapChars > 0 && buffer.length > 0) {
        const tail = buffer.slice(Math.max(0, buffer.length - overlapChars)).trimStart();
        const combined = tail ? `${tail}\n\n${para}` : para;
        buffer = combined.length <= maxChars ? combined : para;
      } else {
        buffer = para;
      }
    }
  }

  if (buffer.trim().length > 0) {
    pushWithOverlap(buffer);
  }

  return pieces;
}

/**
 * Structure-aware Markdown chunker preserving section heading paths and deterministic hashes.
 */
export function chunkMarkdown(
  docId: string,
  markdown: string,
  options: ChunkOptions
): readonly DocumentChunk[] {
  const maxChars = Math.max(120, options.maxChars);
  const overlapChars = Math.max(0, Math.min(options.overlapChars, Math.floor(maxChars / 2)));
  const sections = splitMarkdownSections(markdown);
  const chunks: DocumentChunk[] = [];
  let chunkIndex = 0;

  for (const section of sections) {
    const texts = splitSectionBody(section.body, maxChars, overlapChars);
    for (const text of texts) {
      chunks.push({
        key: `${docId}#${chunkIndex}`,
        docId,
        chunkIndex,
        sectionPath: section.sectionPath,
        text,
        charCount: text.length,
        chunkHash: sha256Hex(`${section.sectionPath}\0${text}`),
      });
      chunkIndex += 1;
    }
  }

  return chunks;
}
