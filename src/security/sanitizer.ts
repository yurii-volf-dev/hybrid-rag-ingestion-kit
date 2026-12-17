import { isIP } from "node:net";

/**
 * Result of sanitizing untrusted document content prior to indexing.
 */
export interface SanitizeResult {
  readonly sanitizedText: string;
  readonly redactedSecretsCount: number;
  readonly injectionWarnings: readonly string[];
}

const SECRET_RULES: ReadonlyArray<{ readonly label: string; readonly pattern: RegExp }> = [
  { label: "openai_key", pattern: /\bsk-[A-Za-z0-9_-]{16,}\b/g },
  { label: "github_pat", pattern: /\b(?:ghp_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})\b/g },
  { label: "aws_access_key", pattern: /\bAKIA[0-9A-Z]{16}\b/g },
  { label: "bearer_token", pattern: /\bBearer\s+[A-Za-z0-9._~+/-]{12,}=*/gi },
];

const INJECTION_RULES: ReadonlyArray<{ readonly label: string; readonly pattern: RegExp }> = [
  {
    label: "instruction_override: attempt to override prior system/developer instructions",
    pattern: /\bignore\s+(?:all\s+|any\s+)?(?:previous|prior|above)\s+instructions?\b/i,
  },
  {
    label: "prompt_disclosure: attempt to reveal system prompt or hidden instructions",
    pattern: /\b(?:reveal|print|disclose|show|dump)\s+(?:the\s+)?system\s+(?:prompt|instructions?)\b/i,
  },
  {
    label: "data_exfiltration: explicit exfiltration directive detected",
    pattern: /\bexfiltrat(?:e|ion)\b/i,
  },
  {
    label: "policy_bypass: attempt to bypass approval or safety policy controls",
    pattern: /\bbypass\s+(?:the\s+)?(?:policy|security|approval|guard(?:rail)?|safety)\b/i,
  },
  {
    label: "html_script_tag: inline <script> element detected in ingested payload",
    pattern: /<\s*script\b/i,
  },
];

/**
 * Redacts embedded credentials from ingested content and surfaces prompt-injection warnings.
 */
export function sanitizeContent(raw: string): SanitizeResult {
  let redactedSecretsCount = 0;
  let sanitizedText = raw;

  for (const rule of SECRET_RULES) {
    sanitizedText = sanitizedText.replace(rule.pattern, () => {
      redactedSecretsCount += 1;
      return "[REDACTED_SECRET]";
    });
  }

  const injectionWarnings: string[] = [];
  for (const rule of INJECTION_RULES) {
    if (rule.pattern.test(sanitizedText)) {
      injectionWarnings.push(rule.label);
    }
  }

  return {
    sanitizedText,
    redactedSecretsCount,
    injectionWarnings,
  };
}

function isPrivateOrReservedIpv4(ip: string): boolean {
  const parts = ip.split(".").map((segment) => Number.parseInt(segment, 10));
  if (parts.length !== 4 || parts.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) {
    return true;
  }
  const [a, b] = parts as [number, number, number, number];
  if (a === 0 || a === 10 || a === 127) {
    return true;
  }
  if (a === 169 && b === 254) {
    return true;
  }
  if (a === 172 && b >= 16 && b <= 31) {
    return true;
  }
  if (a === 192 && b === 168) {
    return true;
  }
  if (a === 100 && b >= 64 && b <= 127) {
    return true;
  }
  return false;
}

function isPrivateOrReservedIpv6(ip: string): boolean {
  const normalized = ip.toLowerCase().split("%")[0] ?? "";
  if (normalized === "::" || normalized === "::1") {
    return true;
  }
  if (normalized.startsWith("::ffff:")) {
    const mapped = normalized.slice("::ffff:".length);
    if (isIP(mapped) === 4) {
      return isPrivateOrReservedIpv4(mapped);
    }
    const hexPair = mapped.split(":");
    if (hexPair.length === 2) {
      const hi = Number.parseInt(hexPair[0] ?? "", 16);
      const lo = Number.parseInt(hexPair[1] ?? "", 16);
      if (Number.isFinite(hi) && Number.isFinite(lo)) {
        const ipv4 = `${(hi >> 8) & 0xff}.${hi & 0xff}.${(lo >> 8) & 0xff}.${lo & 0xff}`;
        return isPrivateOrReservedIpv4(ipv4);
      }
    }
  }
  // Unique Local Addresses (fc00::/7) and Link-Local (fe80::/10)
  if (/^f[cd][0-9a-f]{0,2}:/i.test(normalized) || /^fe[89ab][0-9a-f]:/i.test(normalized)) {
    return true;
  }
  return false;
}

/**
 * SSRF guard validating that an external source URL targets a public HTTP(S) host.
 * Rejects private, loopback, link-local, metadata, and internal hostnames.
 */
export function assertSafePublicUrl(urlStr: string): URL {
  const trimmed = urlStr.trim();
  if (!trimmed) {
    throw new Error("SSRF guard: sourceUrl must not be empty");
  }

  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    throw new Error(`SSRF guard: malformed URL "${trimmed}"`);
  }

  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
    throw new Error(`SSRF guard: unsupported protocol "${parsed.protocol}" (only http/https allowed)`);
  }

  if (parsed.username || parsed.password) {
    throw new Error("SSRF guard: embedded credentials in URL are rejected");
  }

  const host = parsed.hostname
    .replace(/^\[/, "")
    .replace(/\]$/, "")
    .replace(/\.+$/, "")
    .toLowerCase();

  if (
    !host ||
    host === "localhost" ||
    host.endsWith(".localhost") ||
    host.endsWith(".local") ||
    host.endsWith(".internal")
  ) {
    throw new Error(`SSRF guard: private or local hostname "${host}" is blocked`);
  }

  const ipVersion = isIP(host);
  if (ipVersion === 4 && isPrivateOrReservedIpv4(host)) {
    throw new Error(`SSRF guard: private/reserved IPv4 "${host}" is blocked`);
  }
  if (ipVersion === 6 && isPrivateOrReservedIpv6(host)) {
    throw new Error(`SSRF guard: private/reserved IPv6 "${host}" is blocked`);
  }

  return parsed;
}
