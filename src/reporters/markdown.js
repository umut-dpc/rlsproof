import { redactSecret } from "../core/findings.js";

function escapeMdCell(value) {
  return redactSecret(String(value ?? ""))
    .replace(/\|/g, "\\|")
    .replace(/\r?\n/g, " ");
}

function formatStatusBanner(status) {
  switch (status) {
    case "FAIL":
      return "FAIL — Blocking security findings detected";
    case "FAIL_WITH_UNSUPPORTED":
      return "FAIL_WITH_UNSUPPORTED — Blocking security findings detected and unsupported SQL statements skipped";
    case "WARN":
      return "WARN — Findings detected below --fail-on threshold";
    case "WARN_WITH_UNSUPPORTED":
      return "WARN_WITH_UNSUPPORTED — Findings below --fail-on threshold and unsupported SQL statements skipped";
    case "INCOMPLETE":
      return "INCOMPLETE — UNSUPPORTED STATEMENTS PRESENT (static coverage incomplete)";
    case "PASS":
    default:
      return "PASS (STATIC SCOPE — NO FINDINGS)";
  }
}

export function formatMarkdownReport(result) {
  const lines = [];
  lines.push(`# rlsproof v${result.version} Static Security Report`);
  lines.push("");
  lines.push(`- **Status:** \`${formatStatusBanner(result.status)}\``);
  lines.push(`- **Target:** \`${result.scannedPath}\``);
  lines.push(`- **Duration:** \`${result.durationMs} ms\``);
  lines.push(
    `- **Summary:** Total \`${result.summary.total}\` (CRITICAL \`${result.summary.critical}\`, HIGH \`${result.summary.high}\`, MEDIUM \`${result.summary.medium}\`, LOW \`${result.summary.low}\`)`
  );
  if (result.baselinedCount > 0 || result.suppressedCount > 0) {
    lines.push(
      `- **Filtered:** Baselined \`${result.baselinedCount}\`, Suppressed (\`.rlsproofignore\` / inline) \`${result.suppressedCount}\``
    );
  }
  lines.push(
    `- **SQL Coverage:** ${result.parseStats.statementsParsed}/${result.parseStats.statementsTotal} statements parsed (${result.parseStats.parseRate}%) across ${result.coverage.sqlFilesScanned} SQL file(s); ${result.coverage.tablesTracked} table(s), ${result.coverage.policiesTracked} active policy(ies), ${result.coverage.functionsTracked} function(s), ${result.coverage.viewsTracked} view(s)`
  );
  lines.push(`- **Repo Surface Scanned:** ${result.coverage.repoFilesScanned} file(s)`);
  lines.push("");

  lines.push("## Findings");
  lines.push("");
  if (result.findings.length === 0) {
    if (result.unsupported.length > 0) {
      lines.push(
        "No findings were emitted in the parsed static subset, **but unsupported SQL statements were skipped** (see `UNSUPPORTED / SKIPPED` below)."
      );
    } else {
      lines.push(
        "No static security findings detected within the analyzed SQL migration and repo surface rules."
      );
    }
  } else {
    lines.push("| Severity | Rule | Location | Object | Title | Remediation |");
    lines.push("|---|---|---|---|---|---|");
    for (const f of result.findings) {
      lines.push(
        `| **${escapeMdCell(f.severity)}** | \`${escapeMdCell(f.ruleId)}\` | \`${escapeMdCell(
          `${f.file}:${f.line}`
        )}\` | \`${escapeMdCell(f.object)}\` | ${escapeMdCell(f.title)} | ${escapeMdCell(
          f.remediation
        )} |`
      );
    }
  }
  lines.push("");

  if (result.unsupported.length > 0) {
    lines.push("## UNSUPPORTED / SKIPPED");
    lines.push("");
    lines.push(
      "The following SQL statements or blocks could not be statically evaluated and were explicitly skipped rather than assumed clean:"
    );
    lines.push("");
    lines.push("| Type | Location | Reason | Snippet |");
    lines.push("|---|---|---|---|");
    for (const u of result.unsupported) {
      lines.push(
        `| \`${escapeMdCell(u.type)}\` | \`${escapeMdCell(`${u.file}:${u.line}`)}\` | ${escapeMdCell(
          u.reason
        )} | \`${escapeMdCell(u.snippet)}\` |`
      );
    }
    lines.push("");
  }

  return `${lines.join("\n")}\n`;
}
