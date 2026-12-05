import crypto from "node:crypto";
import path from "node:path";
import { RULES } from "./rules.js";

export const SEVERITY_ORDER = {
  CRITICAL: 4,
  HIGH: 3,
  MEDIUM: 2,
  LOW: 1,
  INFO: 0,
};

/**
 * Redacts sensitive secret literals so no raw token ever leaves the local scanner.
 * @param {string} value
 * @returns {string}
 */
export function redactSecret(value) {
  if (!value || typeof value !== "string") return "";
  let out = value;

  // Mask JWTs (eyJ...eyJ...sig)
  out = out.replace(
    /\beyJ[A-Za-z0-9_-]{6,}\.eyJ[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]{4,}\b/g,
    (m) => `${m.slice(0, 12)}...[REDACTED_JWT]...${m.slice(-4)}`
  );

  // Mask known secret key prefixes
  out = out.replace(
    /\b(sb_secret_|sk-proj-|sk-ant-api\d*-|sk-ant-|sk_live_|rk_live_|whsec_|AIza|sk-)([A-Za-z0-9_-]{8,})/g,
    (_m, prefix, rest) => `${prefix}${rest.slice(0, 2)}...[REDACTED]`
  );

  // Mask Postgres URI passwords
  out = out.replace(
    /(postgres(?:ql)?:\/\/[^:\s/]+:)([^@\s/]+)(@)/gi,
    "$1[REDACTED]$3"
  );

  return out;
}

/**
 * Normalizes a snippet line safely and ensures secrets are redacted.
 * @param {string} snippet
 * @param {number} maxLen
 * @returns {string}
 */
export function sanitizeSnippet(snippet, maxLen = 140) {
  if (!snippet || typeof snippet !== "string") return "";
  const redacted = redactSecret(snippet).replace(/\s+/g, " ").trim();
  if (redacted.length <= maxLen) return redacted;
  return `${redacted.slice(0, maxLen - 3)}...`;
}

export function toPosixRelPath(rootDir, filePath) {
  if (!filePath) return "";
  if (!path.isAbsolute(filePath)) {
    return filePath.replace(/\\/g, "/");
  }
  const rel = path.relative(rootDir, filePath);
  return (rel || path.basename(filePath)).replace(/\\/g, "/");
}

/**
 * Generates a deterministic line-independent fingerprint so `--baseline` survives
 * unrelated edits or line shifts in migration/source files.
 */
export function computeFingerprint(ruleId, relPath, objectKey) {
  const normalizedPath = String(relPath || "").replace(/\\/g, "/");
  const payload = `${ruleId}|${normalizedPath}|${String(objectKey || "")}`;
  return crypto.createHash("sha256").update(payload).digest("hex").slice(0, 16);
}

/**
 * Creates a normalized, redacted finding record from the canonical rule registry.
 */
export function createFinding({
  ruleId,
  severity,
  file,
  line = 1,
  object,
  title,
  detail,
  remediation,
  snippet = "",
  rootDir = process.cwd(),
  evidence = undefined,
}) {
  const rule = RULES[ruleId];
  if (!rule) {
    throw new Error(`Unknown ruleId: ${ruleId}`);
  }
  const relFile = toPosixRelPath(rootDir, file);
  const safeObject = redactSecret(String(object || relFile || ruleId));
  const safeSnippet = sanitizeSnippet(snippet);
  const safeDetail = redactSecret(String(detail || rule.description));
  const safeTitle = redactSecret(String(title || rule.title));
  const safeRemediation = redactSecret(String(remediation || rule.remediation));
  const sev = severity || rule.severity;

  return {
    ruleId,
    fingerprint: computeFingerprint(ruleId, relFile, safeObject),
    severity: sev,
    category: rule.category,
    file: relFile,
    line: Number.isInteger(line) && line > 0 ? line : 1,
    object: safeObject,
    title: safeTitle,
    detail: safeDetail,
    remediation: safeRemediation,
    snippet: safeSnippet,
    cwe: rule.cwe,
    owasp: rule.owasp,
    ...(evidence ? { evidence } : {}),
  };
}

export function sortFindings(findings) {
  return [...findings].sort((a, b) => {
    const sevDiff = (SEVERITY_ORDER[b.severity] ?? 0) - (SEVERITY_ORDER[a.severity] ?? 0);
    if (sevDiff !== 0) return sevDiff;
    if (a.file !== b.file) return a.file.localeCompare(b.file);
    if (a.line !== b.line) return a.line - b.line;
    return a.ruleId.localeCompare(b.ruleId);
  });
}

export function summarizeFindings(findings) {
  const counts = {
    total: findings.length,
    critical: 0,
    high: 0,
    medium: 0,
    low: 0,
    info: 0,
  };
  for (const f of findings) {
    const key = String(f.severity || "INFO").toLowerCase();
    if (key in counts) counts[key] += 1;
  }
  return counts;
}
