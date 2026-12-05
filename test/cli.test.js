import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { execFileSync, spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, "..");
const BIN = path.join(ROOT, "bin", "rlsproof.js");

function runCli(args, cwd = ROOT) {
  return spawnSync(process.execPath, [BIN, ...args], {
    cwd,
    encoding: "utf8",
  });
}

test("CLI --version, rules, and exit codes (0, 1, 2)", () => {
  const ver = runCli(["--version"]);
  assert.equal(ver.status, 0);
  assert.equal(ver.stdout.trim(), "1.0.0");

  const rules = runCli(["rules"]);
  assert.equal(rules.status, 0);
  assert.equal(rules.stdout.trim().split(/\r?\n/).length, 12);

  const badArg = runCli(["scan", "--format", "xml"]);
  assert.equal(badArg.status, 2);

  const missingDir = runCli(["scan", path.join(ROOT, "does-not-exist-xyz")]);
  assert.equal(missingDir.status, 2);

  const goodScan = runCli(["scan", path.join(ROOT, "fixtures", "RLS_DISABLED", "good"), "--format", "json"]);
  assert.equal(goodScan.status, 0);
  const parsedGood = JSON.parse(goodScan.stdout);
  assert.equal(parsedGood.status, "PASS");
  assert.equal(parsedGood.findings.length, 0);

  const badScan = runCli(["scan", path.join(ROOT, "fixtures", "RLS_DISABLED", "bad"), "--format", "json"]);
  assert.equal(badScan.status, 1);
  const parsedBad = JSON.parse(badScan.stdout);
  assert.equal(parsedBad.findings[0].ruleId, "RLS_DISABLED");

  const failOnNone = runCli([
    "scan",
    path.join(ROOT, "fixtures", "RLS_DISABLED", "bad"),
    "--fail-on",
    "none",
  ]);
  assert.equal(failOnNone.status, 0);

  const strictUnsupported = runCli([
    "scan",
    path.join(ROOT, "fixtures", "multi-migration", "unsupported-sql"),
    "--strict-unsupported",
  ]);
  assert.equal(strictUnsupported.status, 1);
});

test("CLI SARIF 2.1.0 format and secret redaction across MD/JSON/SARIF", () => {
  const secretDir = path.join(ROOT, "fixtures", "SECRET_HARDCODED_OR_CLIENT_EXPOSED", "bad");
  const rawSecrets = [
    "sb_secret_fixture9a8b7c6d5e4f3a2b1c0",
    "sk-proj-FixtureAlpha9988Beta7766Gamma5544",
    "eyJyb2xlIjoic2VydmljZV9yb2xlIiwiaXNzIjoidGVzdC1pc3N1ZXIifQ",
    "FixturePass9871",
  ];

  for (const fmt of ["md", "json", "sarif"]) {
    const res = runCli(["scan", secretDir, "--format", fmt]);
    assert.equal(res.status, 1);
    for (const raw of rawSecrets) {
      assert.equal(
        res.stdout.includes(raw),
        false,
        `Unmasked secret "${raw}" leaked into ${fmt} output!`
      );
    }
    if (fmt === "sarif") {
      const sarif = JSON.parse(res.stdout);
      assert.equal(sarif.version, "2.1.0");
      assert.equal(sarif.runs[0].tool.driver.name, "rlsproof");
      assert.equal(sarif.runs[0].tool.driver.rules.length, 12);
      assert.ok(sarif.runs[0].results.length >= 4);
      assert.ok(sarif.runs[0].results[0].partialFingerprints["rlsproof/v1"]);
    }
  }
});

test("CLI .rlsproofignore, inline suppression, and --write-baseline / --baseline", () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "rlsproof-test-"));
  try {
    const migDir = path.join(tmpDir, "supabase", "migrations");
    fs.mkdirSync(migDir, { recursive: true });
    fs.writeFileSync(
      path.join(migDir, "001_init.sql"),
      `CREATE TABLE public.invoices (id uuid PRIMARY KEY);
CREATE TABLE public.legacy_temp (id uuid PRIMARY KEY);
-- rlsproof-ignore RLS_DISABLED
CREATE TABLE public.suppressed_inline (id uuid PRIMARY KEY);
`,
      "utf8"
    );

    // Without ignore: invoices + legacy_temp trigger (suppressed_inline suppressed inline)
    const noIgnoreRes = runCli(["scan", tmpDir, "--no-ignore", "--format", "json"]);
    assert.equal(noIgnoreRes.status, 1);
    const noIgnoreJson = JSON.parse(noIgnoreRes.stdout);
    assert.equal(noIgnoreJson.findings.length, 2);

    // Add .rlsproofignore rule-scoped suppression for public.legacy_temp
    fs.writeFileSync(
      path.join(tmpDir, ".rlsproofignore"),
      "rule:RLS_DISABLED:public.legacy_temp\n",
      "utf8"
    );
    const withIgnoreRes = runCli(["scan", tmpDir, "--format", "json"]);
    assert.equal(withIgnoreRes.status, 1);
    const withIgnoreJson = JSON.parse(withIgnoreRes.stdout);
    assert.equal(withIgnoreJson.findings.length, 1);
    assert.equal(withIgnoreJson.findings[0].object, "public.invoices");

    // Write baseline, then scan with --baseline -> 0 active findings, exit 0
    const baselineFile = path.join(tmpDir, ".rlsproof-baseline.json");
    const writeBaseRes = runCli([
      "scan",
      tmpDir,
      "--write-baseline",
      baselineFile,
      "--fail-on",
      "none",
      "--quiet",
    ]);
    assert.equal(writeBaseRes.status, 0);
    assert.ok(fs.existsSync(baselineFile));

    const baselineRes = runCli([
      "scan",
      tmpDir,
      "--baseline",
      baselineFile,
      "--format",
      "json",
    ]);
    assert.equal(baselineRes.status, 0);
    const baselineJson = JSON.parse(baselineRes.stdout);
    assert.equal(baselineJson.findings.length, 0);
    assert.equal(baselineJson.baselinedCount, 1);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test("CLI P0 redaction inside UNSUPPORTED DO $$ blocks and PARSE_ERROR across MD/JSON/SARIF", () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "rlsproof-unsup-secret-"));
  const doSecret = "sb_secret_DoBlockSecret9988776655";
  const errSecret = "sk-proj-ParseErrSecretAlphaBeta9988";
  try {
    fs.mkdirSync(path.join(tmpDir, "supabase", "migrations"), { recursive: true });
    fs.writeFileSync(
      path.join(tmpDir, "supabase", "migrations", "001_unsup.sql"),
      `DO $$
BEGIN
  EXECUTE 'CREATE POLICY p ON public.t USING (''' || '${doSecret}' || ''' IS NOT NULL)';
END
$$;

THIS IS INVALID SQL '${errSecret}';
`,
      "utf8"
    );

    for (const fmt of ["md", "json", "sarif"]) {
      const res = runCli(["scan", tmpDir, "--format", fmt, "--fail-on", "none"]);
      assert.equal(res.status, 0);
      assert.equal(res.stdout.includes(doSecret), false, `DO secret leaked in ${fmt}`);
      assert.equal(res.stdout.includes(errSecret), false, `Parse error secret leaked in ${fmt}`);
      assert.match(res.stdout, /REDACTED/);
    }
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test("CLI shorthand path, --summary-out, WARN status below --fail-on, and option value validation", () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "rlsproof-cli-extra-"));
  try {
    // 1. Shorthand `rlsproof <path>` works without `scan`
    const shorthand = runCli([path.join(ROOT, "fixtures", "RLS_DISABLED", "good"), "--format", "json"]);
    assert.equal(shorthand.status, 0);
    assert.equal(JSON.parse(shorthand.stdout).status, "PASS");

    // 2. Flag-like argument after --out rejects cleanly with exit 2
    const badOut = runCli(["scan", "--out", "--quiet"]);
    assert.equal(badOut.status, 2);

    // 3. MEDIUM finding under --fail-on high emits status "WARN", exit 0, and accurate --summary-out
    fs.mkdirSync(path.join(tmpDir, "app", "api", "warn-ai"), { recursive: true });
    fs.writeFileSync(
      path.join(tmpDir, "app", "api", "warn-ai", "route.ts"),
      `import OpenAI from "openai";
import { createServerClient } from "@supabase/ssr";
const openai = new OpenAI({ apiKey: process.env.OPENAI_API_KEY });
export async function POST(req: Request) {
  const supabase = createServerClient();
  const { data: { user } } = await supabase.auth.getUser();
  if (!user) return new Response("Unauthorized", { status: 401 });
  const out = await openai.chat.completions.create({
    model: "gpt-4o-mini",
    max_tokens: 400,
    messages: [{ role: "user", content: "hi" }],
  });
  return Response.json(out);
}
`,
      "utf8"
    );

    const outPath = path.join(tmpDir, "out.json");
    const summaryPath = path.join(tmpDir, "summary.json");
    const warnRes = runCli([
      "scan",
      tmpDir,
      "--format",
      "json",
      "--out",
      outPath,
      "--summary-out",
      summaryPath,
      "--fail-on",
      "high",
      "--quiet",
    ]);
    assert.equal(warnRes.status, 0);
    const reportJson = JSON.parse(fs.readFileSync(outPath, "utf8"));
    const summaryJson = JSON.parse(fs.readFileSync(summaryPath, "utf8"));
    assert.equal(reportJson.status, "WARN");
    assert.equal(reportJson.summary.medium, 1);
    assert.equal(summaryJson.status, "WARN");
    assert.equal(summaryJson.exitCode, 0);
    assert.equal(summaryJson.summary.medium, 1);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});
