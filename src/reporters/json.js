import { redactSecret, sanitizeSnippet } from "../core/findings.js";

export function formatJsonReport(result) {
  const safeUnsupported = (result.unsupported || []).map((u) => ({
    ...u,
    reason: redactSecret(String(u.reason ?? "")),
    snippet: sanitizeSnippet(String(u.snippet ?? ""), 140),
  }));

  const payload = {
    tool: result.tool,
    version: result.version,
    scannedPath: result.scannedPath,
    status: result.status,
    durationMs: result.durationMs,
    summary: result.summary,
    suppressedCount: result.suppressedCount,
    baselinedCount: result.baselinedCount,
    parseStats: result.parseStats,
    coverage: result.coverage,
    unsupported: safeUnsupported,
    findings: result.findings,
  };
  return `${JSON.stringify(payload, null, 2)}\n`;
}
