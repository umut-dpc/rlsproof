import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { scanProject, TOOL_VERSION } from "../src/index.js";
import { RULE_LIST } from "../src/core/rules.js";
import { formatMarkdownReport } from "../src/reporters/markdown.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT_DIR = path.resolve(__dirname, "..");
const FIXTURES_DIR = path.join(ROOT_DIR, "fixtures");

test("All 12 rules detect bad fixtures and yield 0 false positives on good fixtures", async () => {
  assert.equal(RULE_LIST.length, 12);

  for (const rule of RULE_LIST) {
    const badDir = path.join(FIXTURES_DIR, rule.id, "bad");
    const goodDir = path.join(FIXTURES_DIR, rule.id, "good");

    const badRes = await scanProject(badDir);
    const badRuleHits = badRes.findings.filter((f) => f.ruleId === rule.id);
    assert.ok(
      badRuleHits.length >= 1,
      `Expected ${rule.id} finding in ${badDir}, got: ${JSON.stringify(badRes.findings)}`
    );

    const goodRes = await scanProject(goodDir);
    assert.equal(
      goodRes.findings.length,
      0,
      `Expected 0 findings (0 FP) in ${goodDir}, got: ${JSON.stringify(goodRes.findings)}`
    );
    assert.equal(goodRes.status, "PASS");
  }
});

test("Multi-migration cumulative scenario: alter-policy-fix resolves initial tautology", async () => {
  const res = await scanProject(path.join(FIXTURES_DIR, "multi-migration", "alter-policy-fix"));
  assert.equal(res.findings.length, 0);
  assert.equal(res.status, "PASS");
});

test("Multi-migration cumulative scenario: alter-policy-regress detects regression to tautology", async () => {
  const res = await scanProject(path.join(FIXTURES_DIR, "multi-migration", "alter-policy-regress"));
  assert.equal(res.findings.length, 1);
  assert.equal(res.findings[0].ruleId, "RLS_PERMISSIVE_TAUTOLOGY");
});

test("Multi-migration cumulative scenario: restrictive-narrowing narrows permissive tautology", async () => {
  const res = await scanProject(path.join(FIXTURES_DIR, "multi-migration", "restrictive-narrowing"));
  assert.equal(res.findings.length, 0);
  assert.equal(res.status, "PASS");
});

test("Multi-migration cumulative scenario: drop-policy cleans up and disable-rls flags RLS_DISABLED", async () => {
  const dropped = await scanProject(
    path.join(FIXTURES_DIR, "multi-migration", "drop-policy-and-rls", "case-dropped-policy")
  );
  assert.equal(dropped.findings.length, 0);

  const disabled = await scanProject(
    path.join(FIXTURES_DIR, "multi-migration", "drop-policy-and-rls", "case-disabled-rls")
  );
  assert.equal(disabled.findings.length, 1);
  assert.equal(disabled.findings[0].ruleId, "RLS_DISABLED");
});

test("Multi-migration cumulative scenario: grant-revoke-sequence revokes PUBLIC execute cleanly", async () => {
  const res = await scanProject(path.join(FIXTURES_DIR, "multi-migration", "grant-revoke-sequence"));
  assert.equal(res.findings.length, 0);
  assert.equal(res.status, "PASS");
});

test("Multi-migration cumulative scenario: view-alter-invoker enables security_invoker", async () => {
  const res = await scanProject(path.join(FIXTURES_DIR, "multi-migration", "view-alter-invoker"));
  assert.equal(res.findings.length, 0);
  assert.equal(res.status, "PASS");
});

test("Unsupported SQL scenario: explicitly reports UNSUPPORTED / SKIPPED and never claims SAFE", async () => {
  const res = await scanProject(path.join(FIXTURES_DIR, "multi-migration", "unsupported-sql"));
  assert.ok(res.unsupported.length >= 2, `Expected >=2 unsupported items, got ${res.unsupported.length}`);
  assert.equal(res.status, "INCOMPLETE");

  const md = formatMarkdownReport(res);
  assert.match(md, /UNSUPPORTED \/ SKIPPED/);
  assert.doesNotMatch(md, /GÜVENLİ/);
  assert.doesNotMatch(md, /\bSAFE\b/);
});

test("Calibration regressions: inter-procedural RPC, avatars omit-public, non-billing SDK call, getServerProfile, webhook wrapper", async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "rlsproof-calreg-"));
  try {
    fs.mkdirSync(path.join(tmpDir, "supabase", "migrations"), { recursive: true });
    fs.mkdirSync(path.join(tmpDir, "supabase", "functions", "billing-hook"), { recursive: true });
    fs.mkdirSync(path.join(tmpDir, "app", "api", "assistants"), { recursive: true });
    fs.mkdirSync(path.join(tmpDir, "app", "api", "chat"), { recursive: true });

    fs.writeFileSync(
      path.join(tmpDir, "supabase", "config.toml"),
      `[api]
enabled = true
schemas = ["public"]

[functions.billing-hook]
verify_jwt = false
`,
      "utf8"
    );

    // 1. Inter-procedural auth helper + 2. avatars omitted `public` column (SELECT allowed, INSERT flagged)
    fs.writeFileSync(
      path.join(tmpDir, "supabase", "migrations", "001_cal.sql"),
      `CREATE OR REPLACE FUNCTION public.check_member(p_org uuid)
RETURNS boolean
LANGUAGE sql
SECURITY INVOKER
SET search_path = ''
AS $$
  SELECT auth.uid() IS NOT NULL;
$$;

CREATE OR REPLACE FUNCTION public.get_billing(p_org uuid)
RETURNS boolean
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = ''
AS $$
BEGIN
  RETURN public.check_member(p_org);
END;
$$;

INSERT INTO storage.buckets (id, name) VALUES ('avatars', 'avatars');

CREATE POLICY "avatars_read" ON storage.objects FOR SELECT USING (bucket_id = 'avatars');
CREATE POLICY "avatars_write" ON storage.objects FOR INSERT WITH CHECK (bucket_id = 'avatars');
`,
      "utf8"
    );

    // 3. Non-inference openai.beta.assistants.list() endpoint -> 0 AI findings
    fs.writeFileSync(
      path.join(tmpDir, "app", "api", "assistants", "route.ts"),
      `import OpenAI from "openai";
export async function GET() {
  const openai = new OpenAI({ apiKey: process.env.OPENAI_API_KEY });
  const list = await openai.beta.assistants.list({ limit: 50 });
  return Response.json(list.data);
}
`,
      "utf8"
    );

    // 4. getServerProfile() auth + rate limit + allowlist + max_tokens -> 0 findings
    fs.writeFileSync(
      path.join(tmpDir, "app", "api", "chat", "route.ts"),
      `import OpenAI from "openai";
import { getServerProfile } from "@/lib/server";
const ALLOWED_MODELS = new Set(["gpt-4o-mini"]);
export async function POST(req: Request) {
  const profile = await getServerProfile();
  const { prompt, model } = await req.json();
  if (!ALLOWED_MODELS.has(model)) return new Response("Bad model", { status: 400 });
  const openai = new OpenAI({ apiKey: profile.openai_api_key });
  const quota = await checkQuota(profile.user_id);
  if (!quota.ok) return new Response("Rate limit", { status: 429 });
  const out = await openai.chat.completions.create({
    model,
    max_tokens: 512,
    messages: [{ role: "user", content: prompt }],
  });
  return Response.json(out);
}
`,
      "utf8"
    );

    // 5. stripeWebhookHandler wrapper with STRIPE_WEBHOOK_SIGNING_SECRET -> 0 EDGE_FUNCTION_VERIFY_JWT_DISABLED
    fs.writeFileSync(
      path.join(tmpDir, "supabase", "functions", "billing-hook", "index.ts"),
      `import { serve } from "https://deno.land/std/http/server.ts";
const handler = stripeWebhookHandler({ stripeWebhookSigningSecret: Deno.env.get("STRIPE_WEBHOOK_SIGNING_SECRET") });
serve((req) => handler(req));
`,
      "utf8"
    );

    const res = await scanProject(tmpDir);
    assert.equal(res.findings.length, 1, `Expected ONLY avatars_write STORAGE_BUCKET_OVEREXPOSED, got: ${JSON.stringify(res.findings)}`);
    assert.equal(res.findings[0].ruleId, "STORAGE_BUCKET_OVEREXPOSED");
    assert.match(res.findings[0].object, /avatars_write/);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test("TOOL_VERSION matches package.json version dynamically", () => {
  const pkg = JSON.parse(fs.readFileSync(path.join(ROOT_DIR, "package.json"), "utf8"));
  assert.equal(TOOL_VERSION, pkg.version);
});

test("JS/TS comments containing auth or budget keywords never suppress AI endpoint rules", async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "rlsproof-comments-"));
  try {
    fs.mkdirSync(path.join(tmpDir, "app", "api", "chat"), { recursive: true });
    fs.writeFileSync(
      path.join(tmpDir, "app", "api", "chat", "route.ts"),
      `import OpenAI from "openai";
// TODO: add requireAuth(), auth.getUser(), Ratelimit, budget, ALLOWED_MODELS, and max_tokens: 500
/*
  const { data: { user } } = await supabase.auth.getUser();
  const limit = ratelimit.limit(user.id);
*/
const openai = new OpenAI({ apiKey: process.env.OPENAI_API_KEY });

export async function POST(req: Request) {
  const { prompt, model } = await req.json();
  const out = await openai.chat.completions.create({
    model,
    messages: [{ role: "user", content: prompt }],
  });
  return Response.json(out);
}
`,
      "utf8"
    );

    const res = await scanProject(tmpDir);
    const ids = new Set(res.findings.map((f) => f.ruleId));
    assert.ok(ids.has("AI_ENDPOINT_NO_AUTH"), "Expected AI_ENDPOINT_NO_AUTH despite comments");
    assert.ok(ids.has("AI_ENDPOINT_UNBOUNDED_COST"), "Expected AI_ENDPOINT_UNBOUNDED_COST despite comments");
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});
