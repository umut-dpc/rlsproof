import { redactSecret, sanitizeSnippet } from "../core/findings.js";
import { RULE_LIST } from "../core/rules.js";

function mapSeverityToSarifLevel(severity) {
  switch (severity) {
    case "CRITICAL":
    case "HIGH":
      return "error";
    case "MEDIUM":
      return "warning";
    default:
      return "note";
  }
}

export function formatSarifReport(result) {
  const sarif = {
    $schema:
      "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json",
    version: "2.1.0",
    runs: [
      {
        tool: {
          driver: {
            name: "rlsproof",
            version: result.version,
            informationUri: "https://github.com/umut-dpc/rlsproof",
            rules: RULE_LIST.map((r) => ({
              id: r.id,
              name: r.id,
              shortDescription: { text: r.title },
              fullDescription: { text: r.description },
              help: { text: r.remediation },
              properties: {
                category: r.category,
                cwe: r.cwe,
                owasp: r.owasp,
                defaultSeverity: r.severity,
              },
            })),
          },
        },
        results: result.findings.map((f) => ({
          ruleId: f.ruleId,
          level: mapSeverityToSarifLevel(f.severity),
          message: {
            text: `${f.title}. ${f.detail} Remediation: ${f.remediation}`,
          },
          locations: [
            {
              physicalLocation: {
                artifactLocation: {
                  uri: f.file || ".",
                  uriBaseId: "%SRCROOT%",
                },
                region: {
                  startLine: f.line || 1,
                },
              },
            },
          ],
          partialFingerprints: {
            "rlsproof/v1": f.fingerprint,
          },
          properties: {
            severity: f.severity,
            object: f.object,
            snippet: f.snippet,
          },
        })),
        invocations: [
          {
            executionSuccessful: true,
            toolExecutionNotifications: result.unsupported.map((u) => ({
              descriptor: { id: u.type },
              level: "warning",
              message: {
                text: `UNSUPPORTED / SKIPPED (${u.type}): ${redactSecret(String(u.reason ?? ""))} [${u.file}:${u.line}] (${sanitizeSnippet(String(u.snippet ?? ""), 120)})`,
              },
              locations: [
                {
                  physicalLocation: {
                    artifactLocation: {
                      uri: u.file || ".",
                      uriBaseId: "%SRCROOT%",
                    },
                    region: {
                      startLine: u.line || 1,
                    },
                  },
                },
              ],
            })),
          },
        ],
      },
    ],
  };

  return `${JSON.stringify(sarif, null, 2)}\n`;
}
