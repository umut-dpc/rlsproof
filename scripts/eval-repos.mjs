import { execFileSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { scanProject } from "../src/index.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, "..");
const CACHE_DIR = path.join(ROOT, ".cache", "eval-repos");
const SUMMARY_PATH = path.join(ROOT, ".cache", "eval-summary.json");

const PRIMARY_REPOS = [
  "mckaywrigley/chatbot-ui",
  "usebasejump/basejump",
  "different-ai/embedbase",
  "KolbySisk/next-supabase-stripe-starter",
  "Razikus/supabase-nextjs-template",
  "supabase-community/nextjs-openai-doc-search",
  "supabase-community/vercel-ai-chatbot",
  "srizzon/git-city",
  "kizivat/saas-kit",
  "startino/saas-starter",
  "mckaywrigley/web-app-starter",
  "thorwebdev/edgy-drizzle",
];

const FALLBACK_REPOS = [
  "Celo-HaiTi/celoht-supabase",
  "supabase-community/firebase-to-supabase",
  "lomiafrica/commerce",
];

function ensureShallowClone(repoSlug) {
  const safeName = repoSlug.replace("/", "__");
  const targetDir = path.join(CACHE_DIR, safeName);
  if (!fs.existsSync(targetDir)) {
    fs.mkdirSync(CACHE_DIR, { recursive: true });
    execFileSync(
      "git",
      ["clone", "--depth", "1", "--quiet", `https://github.com/${repoSlug}.git`, targetDir],
      { stdio: "pipe", timeout: 120000 }
    );
  }
  const sha = execFileSync("git", ["-C", targetDir, "rev-parse", "--short", "HEAD"], {
    encoding: "utf8",
  }).trim();
  return { targetDir, sha };
}

async function main() {
  const results = [];
  const cloneErrors = [];
  const candidates = [...PRIMARY_REPOS];

  for (const repo of candidates) {
    try {
      const { targetDir, sha } = ensureShallowClone(repo);
      const scan = await scanProject(targetDir);
      results.push({
        repo,
        sha,
        status: scan.status,
        durationMs: scan.durationMs,
        sqlFiles: scan.coverage.sqlFilesScanned,
        repoFiles: scan.coverage.repoFilesScanned,
        statementsTotal: scan.parseStats.statementsTotal,
        statementsParsed: scan.parseStats.statementsParsed,
        statementsFailed: scan.parseStats.statementsFailed,
        parseRate: scan.parseStats.parseRate,
        unsupportedCount: scan.unsupported.length,
        unsupported: scan.unsupported,
        summary: scan.summary,
        findings: scan.findings,
      });
    } catch (err) {
      cloneErrors.push({ repo, error: err?.message || String(err) });
    }
  }

  // Use fallbacks if fewer than 12 repos cloned cleanly
  for (const fallback of FALLBACK_REPOS) {
    if (results.length >= 12) break;
    try {
      const { targetDir, sha } = ensureShallowClone(fallback);
      const scan = await scanProject(targetDir);
      results.push({
        repo: fallback,
        sha,
        status: scan.status,
        durationMs: scan.durationMs,
        sqlFiles: scan.coverage.sqlFilesScanned,
        repoFiles: scan.coverage.repoFilesScanned,
        statementsTotal: scan.parseStats.statementsTotal,
        statementsParsed: scan.parseStats.statementsParsed,
        statementsFailed: scan.parseStats.statementsFailed,
        parseRate: scan.parseStats.parseRate,
        unsupportedCount: scan.unsupported.length,
        unsupported: scan.unsupported,
        summary: scan.summary,
        findings: scan.findings,
      });
    } catch (err) {
      cloneErrors.push({ repo: fallback, error: err?.message || String(err) });
    }
  }

  // Optional sanity check on sibling supabase-proof-demo (reported separately)
  const demoDir = path.resolve(ROOT, "..", "supabase-proof-demo");
  let demoResult = null;
  if (fs.existsSync(demoDir)) {
    const demoScan = await scanProject(demoDir);
    demoResult = {
      repo: "local/supabase-proof-demo",
      status: demoScan.status,
      parseStats: demoScan.parseStats,
      summary: demoScan.summary,
      findings: demoScan.findings,
    };
  }

  const aggTotalStmts = results.reduce((s, r) => s + r.statementsTotal, 0);
  const aggParsedStmts = results.reduce((s, r) => s + r.statementsParsed, 0);
  const aggParseRate =
    aggTotalStmts === 0 ? 100 : Number(((aggParsedStmts / aggTotalStmts) * 100).toFixed(2));
  const aggFindings = results.reduce((s, r) => s + r.summary.total, 0);

  const summaryPayload = {
    evaluatedAt: new Date().toISOString(),
    repoCount: results.length,
    aggregate: {
      sqlFiles: results.reduce((s, r) => s + r.sqlFiles, 0),
      statementsTotal: aggTotalStmts,
      statementsParsed: aggParsedStmts,
      statementsFailed: results.reduce((s, r) => s + r.statementsFailed, 0),
      parseRate: aggParseRate,
      totalFindings: aggFindings,
      totalUnsupported: results.reduce((s, r) => s + r.unsupportedCount, 0),
    },
    cloneErrors,
    demoSanityCheck: demoResult,
    repos: results,
  };

  fs.mkdirSync(path.dirname(SUMMARY_PATH), { recursive: true });
  fs.writeFileSync(SUMMARY_PATH, `${JSON.stringify(summaryPayload, null, 2)}\n`, "utf8");

  console.log(`=== Calibration Run Complete (${results.length} external repos) ===`);
  console.log(
    `Aggregate SQL Parse: ${aggParsedStmts}/${aggTotalStmts} (${aggParseRate}%) | Total Findings: ${aggFindings} | Total Unsupported: ${summaryPayload.aggregate.totalUnsupported}`
  );
  console.log("");
  for (const r of results) {
    console.log(
      `- ${r.repo}@${r.sha}: SQL=${r.sqlFiles} files (${r.statementsParsed}/${r.statementsTotal} = ${r.parseRate}%), Findings=${r.summary.total} (C:${r.summary.critical} H:${r.summary.high} M:${r.summary.medium}), Unsupported=${r.unsupportedCount}, Time=${r.durationMs}ms`
    );
  }
  if (demoResult) {
    console.log(
      `\n[Local Sanity] supabase-proof-demo: Parse=${demoResult.parseStats.parseRate}%, Findings=${demoResult.summary.total} (C:${demoResult.summary.critical} H:${demoResult.summary.high} M:${demoResult.summary.medium})`
    );
  }
  if (cloneErrors.length > 0) {
    console.log("\nClone errors:", cloneErrors);
  }

  if (results.length < 10) {
    console.error(`ERROR: Only ${results.length} repos evaluated; >= 10 required.`);
    process.exit(1);
  }
  if (aggParseRate < 95) {
    console.error(`ERROR: Aggregate parse rate ${aggParseRate}% is below 95% gate.`);
    process.exit(1);
  }
}

main();
