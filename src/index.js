import fs from "node:fs";
import path from "node:path";
import { performance } from "node:perf_hooks";
import {
  SEVERITY_ORDER,
  sortFindings,
  summarizeFindings,
  toPosixRelPath,
} from "./core/findings.js";
import {
  filterFindingsByBaseline,
  hasInlineSuppression,
  loadBaseline,
  loadIgnoreConfig,
  writeBaseline,
} from "./core/ignore.js";
import { RULE_LIST } from "./core/rules.js";
import { discoverSqlFiles, parseMigrationFiles } from "./sql/parser.js";
import { evaluateSqlRules } from "./sql/sql-rules.js";
import { buildCumulativeStateGraph } from "./sql/state-graph.js";
import { scanAiAndEdgeSurface } from "./surface/ai-api-scanner.js";
import { parseSupabaseConfigToml } from "./surface/config-toml.js";
import { walkRepoFiles } from "./surface/file-walker.js";
import { scanSecrets } from "./surface/secret-scanner.js";

const PKG = JSON.parse(
  fs.readFileSync(new URL("../package.json", import.meta.url), "utf8")
);

export const TOOL_NAME = "rlsproof";
export const TOOL_VERSION = PKG.version;

export { RULE_LIST };

export function shouldFailForFindings(findings, failOn = "high") {
  const normalized = String(failOn || "high").toLowerCase();
  if (normalized === "none") return false;
  const threshold = SEVERITY_ORDER[normalized.toUpperCase()] ?? SEVERITY_ORDER.HIGH;
  return findings.some((f) => (SEVERITY_ORDER[f.severity] ?? 0) >= threshold);
}

/**
 * Scans a local repository, migration directory, or SQL/source file.
 * Purely local and defensive — makes zero network requests.
 */
export async function scanProject(targetPath = ".", options = {}) {
  const startedAt = performance.now();
  const absTarget = path.resolve(targetPath);

  if (!fs.existsSync(absTarget)) {
    throw new Error(`Target path does not exist: ${absTarget}`);
  }

  const stat = fs.statSync(absTarget);
  const rootDir = stat.isDirectory() ? absTarget : path.dirname(absTarget);

  const ignoreConfig = loadIgnoreConfig(
    rootDir,
    options.ignoreFile || null,
    Boolean(options.noIgnore)
  );

  // 1. Discover files & parse supabase/config.toml
  const configToml = parseSupabaseConfigToml(rootDir);
  const sqlDiscovery = discoverSqlFiles(absTarget);
  const activeSqlFiles = sqlDiscovery.files.filter(
    (f) => !ignoreConfig.isPathIgnored(toPosixRelPath(rootDir, f))
  );
  const { files: repoFiles } = walkRepoFiles(absTarget, ignoreConfig);

  // 2. M1 — Parse SQL migrations and build cumulative state graph
  const {
    parsedStatements,
    unsupported: parseUnsupported,
    parseStats,
    fileTexts: sqlFileTexts,
  } = await parseMigrationFiles(activeSqlFiles, rootDir);

  const state = buildCumulativeStateGraph(parsedStatements, configToml.api.schemas);

  // 3. M2-Lite — Scan repo secrets, config.toml, Edge Functions, and OWASP API4 AI endpoints
  const { findings: secretFindings, anonClientUsageDetected } = scanSecrets(repoFiles, rootDir);
  const aiEdgeFindings = scanAiAndEdgeSurface(repoFiles, rootDir, configToml);

  const anonSurfaceActive = configToml.api.enabled !== false && anonClientUsageDetected;
  const sqlFindings = evaluateSqlRules(state, { rootDir, anonSurfaceActive });

  // 4. Merge findings + apply .rlsproofignore + inline suppressions
  const fileTextCache = new Map(sqlFileTexts);
  const getTextForRel = (relFile) => {
    if (fileTextCache.has(relFile)) return fileTextCache.get(relFile);
    const full = path.join(rootDir, relFile);
    try {
      const txt = fs.readFileSync(full, "utf8");
      fileTextCache.set(relFile, txt);
      return txt;
    } catch {
      return "";
    }
  };

  const allRawFindings = [...sqlFindings, ...secretFindings, ...aiEdgeFindings];
  let suppressedCount = 0;
  const nonSuppressed = [];

  for (const f of allRawFindings) {
    if (ignoreConfig.isFindingIgnored(f)) {
      suppressedCount += 1;
      continue;
    }
    const text = getTextForRel(f.file);
    if (hasInlineSuppression(text, f.line, f.ruleId)) {
      suppressedCount += 1;
      continue;
    }
    nonSuppressed.push(f);
  }

  const sortedBeforeBaseline = sortFindings(nonSuppressed);

  if (options.writeBaseline) {
    writeBaseline(options.writeBaseline, sortedBeforeBaseline);
  }

  let activeFindings = sortedBeforeBaseline;
  let baselinedCount = 0;
  if (options.baseline) {
    const baselineSet = loadBaseline(options.baseline);
    const filtered = filterFindingsByBaseline(sortedBeforeBaseline, baselineSet);
    activeFindings = filtered.activeFindings;
    baselinedCount = filtered.baselinedCount;
  }

  const unsupported = [...parseUnsupported, ...state.unsupported];
  const parseRate =
    parseStats.statementsTotal === 0
      ? 100
      : Number(((parseStats.statementsParsed / parseStats.statementsTotal) * 100).toFixed(2));

  const failOn = String(options.failOn || "high").toLowerCase();
  const hasBlockingFindings = shouldFailForFindings(activeFindings, failOn);

  let status = "PASS";
  if (hasBlockingFindings && unsupported.length > 0) {
    status = "FAIL_WITH_UNSUPPORTED";
  } else if (hasBlockingFindings) {
    status = "FAIL";
  } else if (activeFindings.length > 0 && unsupported.length > 0) {
    status = "WARN_WITH_UNSUPPORTED";
  } else if (activeFindings.length > 0) {
    status = "WARN";
  } else if (unsupported.length > 0) {
    status = "INCOMPLETE";
  }

  const durationMs = Number((performance.now() - startedAt).toFixed(2));

  return {
    tool: TOOL_NAME,
    version: TOOL_VERSION,
    scannedPath: absTarget,
    rootDir,
    status,
    durationMs,
    summary: summarizeFindings(activeFindings),
    suppressedCount,
    baselinedCount,
    parseStats: {
      ...parseStats,
      parseRate,
    },
    coverage: {
      sqlDiscoveryMode: sqlDiscovery.mode,
      sqlFilesScanned: activeSqlFiles.length,
      repoFilesScanned: repoFiles.length,
      tablesTracked: state.tables.size,
      policiesTracked: state.policies.size,
      functionsTracked: state.functions.size,
      viewsTracked: state.views.size,
      bucketsTracked: state.buckets.size,
      hasSupabaseConfigToml: configToml.found,
    },
    unsupported,
    findings: activeFindings,
  };
}
