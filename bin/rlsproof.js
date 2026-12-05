#!/usr/bin/env node
import fs from "node:fs";
import path from "node:path";
import { RULE_LIST } from "../src/core/rules.js";
import { scanProject, shouldFailForFindings, TOOL_VERSION } from "../src/index.js";
import { formatJsonReport } from "../src/reporters/json.js";
import { formatMarkdownReport } from "../src/reporters/markdown.js";
import { formatSarifReport } from "../src/reporters/sarif.js";

function printHelp() {
  console.log(`rlsproof v${TOOL_VERSION} — Defensive Supabase RLS, Secrets & OWASP API4 Static Scanner

Usage:
  rlsproof scan [path] [options]
  rlsproof <path> [options]
  rlsproof rules
  rlsproof --version
  rlsproof --help

Options:
  --format <md|json|sarif>           Output format (default: md)
  --out <file>                       Write report to file (stdout when omitted)
  --summary-out <file>               Write compact scan summary JSON (status, counts, exitCode)
  --fail-on <critical|high|medium|low|none>
                                     Minimum severity that causes exit code 1 (default: high)
  --strict-unsupported               Also exit 1 if any UNSUPPORTED SQL statement is encountered
  --baseline <file>                  Suppress known findings matching baseline fingerprints
  --write-baseline <file>            Write current finding fingerprints to baseline JSON file
  --ignore-file <file>               Path to custom .rlsproofignore file
  --no-ignore                        Disable .rlsproofignore loading
  --quiet                            Suppress stdout report when --out is set
  -v, --version                      Print version
  -h, --help                         Show this help

Exit codes:
  0  Pass or below --fail-on threshold
  1  Blocking findings detected (or unsupported with --strict-unsupported)
  2  CLI argument or runtime error`);
}

function consumeOptionValue(args, nextIndex, flagName) {
  const val = args[nextIndex];
  if (!val || val.startsWith("-")) {
    throw new Error(`Missing value for ${flagName}.`);
  }
  return val;
}

function parseArgs(argv) {
  const args = [...argv];
  if (args.length === 0) {
    return { command: "help" };
  }

  const first = args[0];
  if (first === "-h" || first === "--help") return { command: "help" };
  if (first === "-v" || first === "--version") return { command: "version" };
  if (first === "rules") return { command: "rules" };

  let command = "scan";
  let index = 0;
  if (first === "scan") {
    index = 1;
  } else if (first.startsWith("-") || fs.existsSync(first)) {
    command = "scan";
    index = 0;
  } else {
    throw new Error(`Unknown command "${first}". Use "rlsproof scan [path]" or "--help".`);
  }

  const opts = {
    target: ".",
    format: "md",
    out: null,
    summaryOut: null,
    failOn: "high",
    strictUnsupported: false,
    baseline: null,
    writeBaseline: null,
    ignoreFile: null,
    noIgnore: false,
    quiet: false,
  };

  let targetSet = false;

  while (index < args.length) {
    const tok = args[index];
    if (tok === "-h" || tok === "--help") {
      return { command: "help" };
    }
    if (tok === "-v" || tok === "--version") {
      return { command: "version" };
    }
    if (tok === "--format") {
      const val = consumeOptionValue(args, ++index, "--format");
      if (!["md", "json", "sarif"].includes(val)) {
        throw new Error(`Invalid --format "${val}". Expected md, json, or sarif.`);
      }
      opts.format = val;
    } else if (tok === "--out") {
      opts.out = consumeOptionValue(args, ++index, "--out");
    } else if (tok === "--summary-out") {
      opts.summaryOut = consumeOptionValue(args, ++index, "--summary-out");
    } else if (tok === "--fail-on") {
      const val = consumeOptionValue(args, ++index, "--fail-on").toLowerCase();
      if (!["critical", "high", "medium", "low", "none"].includes(val)) {
        throw new Error(
          `Invalid --fail-on "${val}". Expected critical, high, medium, low, or none.`
        );
      }
      opts.failOn = val;
    } else if (tok === "--strict-unsupported") {
      opts.strictUnsupported = true;
    } else if (tok === "--baseline") {
      opts.baseline = consumeOptionValue(args, ++index, "--baseline");
    } else if (tok === "--write-baseline") {
      opts.writeBaseline = consumeOptionValue(args, ++index, "--write-baseline");
    } else if (tok === "--ignore-file") {
      opts.ignoreFile = consumeOptionValue(args, ++index, "--ignore-file");
    } else if (tok === "--no-ignore") {
      opts.noIgnore = true;
    } else if (tok === "--quiet") {
      opts.quiet = true;
    } else if (tok.startsWith("-")) {
      throw new Error(`Unknown option "${tok}".`);
    } else if (!targetSet) {
      opts.target = tok;
      targetSet = true;
    } else {
      throw new Error(`Unexpected extra positional argument "${tok}".`);
    }
    index += 1;
  }

  return { command, opts };
}

async function main() {
  let parsed;
  try {
    parsed = parseArgs(process.argv.slice(2));
  } catch (err) {
    console.error(`Error: ${err.message}`);
    process.exit(2);
  }

  if (parsed.command === "help") {
    printHelp();
    process.exit(0);
  }
  if (parsed.command === "version") {
    console.log(TOOL_VERSION);
    process.exit(0);
  }
  if (parsed.command === "rules") {
    for (const r of RULE_LIST) {
      console.log(`${r.id} [${r.severity}] (${r.category}) — ${r.title}`);
    }
    process.exit(0);
  }

  const { opts } = parsed;
  let result;
  try {
    result = await scanProject(opts.target, {
      failOn: opts.failOn,
      baseline: opts.baseline,
      writeBaseline: opts.writeBaseline,
      ignoreFile: opts.ignoreFile,
      noIgnore: opts.noIgnore,
    });
  } catch (err) {
    console.error(`Scan error: ${err.message}`);
    process.exit(2);
  }

  let outputText = "";
  if (opts.format === "json") {
    outputText = formatJsonReport(result);
  } else if (opts.format === "sarif") {
    outputText = formatSarifReport(result);
  } else {
    outputText = formatMarkdownReport(result);
  }

  const failedFindings = shouldFailForFindings(result.findings, opts.failOn);
  const failedUnsupported = opts.strictUnsupported && result.unsupported.length > 0;
  const exitCode = failedFindings || failedUnsupported ? 1 : 0;

  try {
    if (opts.out) {
      const outAbs = path.resolve(opts.out);
      fs.mkdirSync(path.dirname(outAbs), { recursive: true });
      fs.writeFileSync(outAbs, outputText, "utf8");
      if (!opts.quiet) {
        process.stdout.write(outputText);
      }
    } else {
      process.stdout.write(outputText);
    }

    if (opts.summaryOut) {
      const sumAbs = path.resolve(opts.summaryOut);
      fs.mkdirSync(path.dirname(sumAbs), { recursive: true });
      fs.writeFileSync(
        sumAbs,
        `${JSON.stringify(
          {
            status: result.status,
            exitCode,
            summary: result.summary,
            unsupportedCount: result.unsupported.length,
            parseRate: result.parseStats.parseRate,
          },
          null,
          2
        )}\n`,
        "utf8"
      );
    }
  } catch (ioErr) {
    console.error(`Output error: ${ioErr.message}`);
    process.exit(2);
  }

  process.exit(exitCode);
}

main();
