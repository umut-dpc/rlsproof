import fs from "node:fs";
import path from "node:path";
import { createFinding, toPosixRelPath } from "../core/findings.js";

const WEBHOOK_SIGNATURE_RE =
  /\b(?:constructEvent|constructEventAsync|stripe-signature|svix-signature|x-hub-signature|x-signature|webhookSecret|webhook[_-]?signing[_-]?secret|signingSecret|stripeWebhookHandler|billingWebhooksWrapper|verifyWebhook|crypto\.subtle\.verify|timingSafeEqual|createHmac)\b/i;

const MANUAL_AUTH_RE =
  /\b(?:auth\.getUser|auth\.getSession|getServerSession|createServerClient|getServerProfile|getCurrentUser|getAuthUser|requireUser|requireSession|authenticateRequest|authenticateUser|currentUser|getAuth|requireAuth|withAuth|verifyToken|verifyJwt|jwtVerify|x-api-key|x-cron-secret|CRON_SECRET|WEBHOOK_SECRET|INTERNAL_SECRET|API_SECRET)\b|headers\.get\(\s*['"]authorization['"]\s*\)|req\.headers\[?['"]authorization['"]\]?|\.headers\.authorization\b/i;

const SERVICE_ROLE_USAGE_RE =
  /\bSUPABASE_SERVICE_ROLE_KEY\b|\bservice_role\b|\bsb_secret_/i;

const PAID_AI_CALL_RE =
  /\b(?:chat\.completions\.create|responses\.create|messages\.create|streamText|generateText|generateObject|streamObject|images\.generate|audio\.speech\.create|generateContent|startChat|sendMessage|embeddings\.create|embedMany|embedContent)\b|api\.openai\.com\/v1\/(?:chat\/completions|responses|images|audio|embeddings)|api\.anthropic\.com\/v1\/messages|generativelanguage\.googleapis\.com|openrouter\.ai\/api\/v1\/chat\/completions|api\.groq\.com\/openai\/v1\/chat\/completions|api\.mistral\.ai\/v1\/chat\/completions|api\.together\.xyz\/v1\/chat\/completions|api\.replicate\.com\/v1\/predictions|api\.elevenlabs\.io\/v1\/text-to-speech/i;

const LLM_PROVIDER_RE = PAID_AI_CALL_RE;

const EMBEDDING_ONLY_RE =
  /\b(?:embeddings\.create|embedMany|embedContent|\/v1\/embeddings)\b/i;

const GENERATION_CALL_RE =
  /\b(?:chat\.completions\.create|responses\.create|messages\.create|streamText|generateText|generateObject|streamObject|images\.generate|audio\.speech\.create|generateContent|startChat|sendMessage)\b|\/v1\/(?:chat\/completions|responses|messages|images|audio)/i;

const SERVER_BILLED_KEY_RE =
  /\b(?:OPENAI_API_KEY|ANTHROPIC_API_KEY|GEMINI_API_KEY|GOOGLE_AI_API_KEY|GOOGLE_GENERATIVE_AI_API_KEY|OPENROUTER_API_KEY|GROQ_API_KEY|REPLICATE_API_TOKEN|ELEVENLABS_API_KEY)\b|\bnew\s+(?:OpenAI|Anthropic)\s*\(\s*\)/;

const BYOK_HEADER_RE =
  /(?:headers\.get|req\.headers|request\.headers)\s*(?:\(|\[|\.)\s*['"]?(?:x-openai-key|x-api-key|openai-key|anthropic-key|x-anthropic-key|userApiKey)/i;

const MODEL_FROM_REQUEST_RE =
  /(?:const|let)\s*\{[^}]*\bmodel\b[^}]*\}\s*=\s*(?:await\s+)?(?:req|request)\.(?:json|body)|(?:req|request)\.body\.model\b|\bbody\.model\b|\b(?:chatSettings|settings)\.model\b/i;

const MODEL_ALLOWLIST_RE =
  /\b(?:ALLOWED_MODELS|MODEL_ALLOWLIST|VALID_MODELS|SUPPORTED_MODELS|z\.enum\s*\(|MODEL_MAP)\b|\.includes\(\s*model\b|\.has\(\s*model\b/;

const MAX_TOKENS_CLAMP_RE =
  /\b(?:max_tokens|max_completion_tokens|maxTokens|maxOutputTokens)\s*:/;

const RAW_UNCLAMPED_MAX_TOKENS_RE =
  /\b(?:max_tokens|max_completion_tokens|maxTokens)\s*:\s*(?:body|req\.body|payload|input)\.(?:max_tokens|maxTokens)\b(?!.*Math\.min)/;

const BUDGET_OR_RATELIMIT_RE =
  /\b(?:ratelimit|Ratelimit|rateLimit|rate_limit|upstash|@upstash\/ratelimit|quota|budget|credits|creditBalance|reserve_ai_budget|ai_spend_ledger|checkLimit|checkQuota|incrementUsage|usageLimit|planLimit|throttle|limiter)\b/i;

const HTTP_HANDLER_SIGNATURE_RE =
  /\b(?:Deno\.serve|serve\s*\()\b|\bexport\s+(?:async\s+)?function\s+(?:POST|GET|PUT|PATCH|DELETE)\b|\bexport\s+default\s+(?:async\s+)?function\s+handler\b/;

function stripJsCommentsPreservingLines(source) {
  let out = "";
  let i = 0;
  const n = source.length;

  while (i < n) {
    const ch = source[i];
    const next = source[i + 1] || "";

    if (ch === "'") {
      out += ch;
      i += 1;
      while (i < n) {
        const c = source[i];
        out += c;
        if (c === "\\" && i + 1 < n) {
          out += source[i + 1];
          i += 2;
          continue;
        }
        i += 1;
        if (c === "'") break;
      }
      continue;
    }

    if (ch === '"') {
      out += ch;
      i += 1;
      while (i < n) {
        const c = source[i];
        out += c;
        if (c === "\\" && i + 1 < n) {
          out += source[i + 1];
          i += 2;
          continue;
        }
        i += 1;
        if (c === '"') break;
      }
      continue;
    }

    if (ch === "`") {
      out += ch;
      i += 1;
      while (i < n) {
        const c = source[i];
        out += c;
        if (c === "\\" && i + 1 < n) {
          out += source[i + 1];
          i += 2;
          continue;
        }
        i += 1;
        if (c === "`") break;
      }
      continue;
    }

    if (ch === "/" && next === "/") {
      out += "  ";
      i += 2;
      while (i < n && source[i] !== "\n") {
        out += source[i] === "\r" ? "\r" : " ";
        i += 1;
      }
      continue;
    }

    if (ch === "/" && next === "*") {
      out += "  ";
      i += 2;
      while (i < n) {
        if (source[i] === "*" && source[i + 1] === "/") {
          out += "  ";
          i += 2;
          break;
        }
        out += source[i] === "\n" ? "\n" : source[i] === "\r" ? "\r" : " ";
        i += 1;
      }
      continue;
    }

    out += ch;
    i += 1;
  }

  return out;
}

function isApiRouteFile(relFile, codeContent, rootIsStandaloneDir) {
  const lower = relFile.toLowerCase();
  if (lower.includes(".test.") || lower.includes(".spec.") || lower.includes("__tests__")) {
    return false;
  }
  if (!/\.(?:ts|tsx|js|jsx|mjs|mts|cjs)$/i.test(lower)) return false;

  if (
    lower.startsWith("supabase/functions/") ||
    lower.includes("/supabase/functions/") ||
    /^(?:src\/)?(?:app|pages)\/api\//.test(lower) ||
    /\/(?:app|pages)\/api\//.test(lower)
  ) {
    return HTTP_HANDLER_SIGNATURE_RE.test(codeContent) || lower.endsWith("index.ts") || lower.endsWith("index.js") || /route\.(?:ts|js)$/.test(lower);
  }

  // In standalone fixture directories without standard Next/Supabase folders,
  // treat files declaring an HTTP handler entrypoint as API endpoints.
  if (rootIsStandaloneDir && HTTP_HANDLER_SIGNATURE_RE.test(codeContent)) {
    return true;
  }

  return false;
}

function findLineNumber(content, regex) {
  const match = regex.exec(content);
  if (!match) return 1;
  return content.slice(0, match.index).split(/\r?\n/).length;
}

function resolveEdgeFunctionFile(rootDir, fnName) {
  const candidates = [
    path.join(rootDir, "supabase", "functions", fnName, "index.ts"),
    path.join(rootDir, "supabase", "functions", fnName, "index.js"),
    path.join(rootDir, "supabase", "functions", fnName, "index.mts"),
  ];
  return candidates.find((p) => fs.existsSync(p) && fs.statSync(p).isFile()) || null;
}

/**
 * Evaluates Rule 10 (Edge verify_jwt = false), Rule 11 (AI endpoint no auth),
 * and Rule 12 (OWASP API4 unbounded AI cost controls).
 */
export function scanAiAndEdgeSurface(files, rootDir, configToml) {
  const findings = [];
  const reportedEdgeNoAuth = new Set();

  // Check whether target root has standard app/supabase structure vs standalone fixture folder
  const hasStandardStructure = files.some((f) => {
    const rel = toPosixRelPath(rootDir, f).toLowerCase();
    return (
      rel.includes("supabase/functions/") ||
      rel.includes("app/api/") ||
      rel.includes("pages/api/")
    );
  });

  // Rule 10: EDGE_FUNCTION_VERIFY_JWT_DISABLED from supabase/config.toml
  if (configToml?.found && configToml.functions.size > 0) {
    for (const fnMeta of configToml.functions.values()) {
      if (fnMeta.verifyJwt !== false) continue;

      const handlerPath = resolveEdgeFunctionFile(rootDir, fnMeta.name);
      let handlerText = "";
      let handlerRel = configToml.file;
      if (handlerPath) {
        handlerText = stripJsCommentsPreservingLines(fs.readFileSync(handlerPath, "utf8"));
        handlerRel = toPosixRelPath(rootDir, handlerPath);
      }

      const hasWebhookSig = WEBHOOK_SIGNATURE_RE.test(handlerText);
      const hasManualAuth = MANUAL_AUTH_RE.test(handlerText);
      if (hasWebhookSig || hasManualAuth) continue;

      const usesServiceRoleOrLlm =
        SERVICE_ROLE_USAGE_RE.test(handlerText) || LLM_PROVIDER_RE.test(handlerText);

      findings.push(
        createFinding({
          ruleId: "EDGE_FUNCTION_VERIFY_JWT_DISABLED",
          severity: usesServiceRoleOrLlm ? "CRITICAL" : "HIGH",
          file: handlerRel,
          line: handlerPath ? 1 : fnMeta.line,
          object: `supabase/functions/${fnMeta.name} (verify_jwt = false)`,
          title: `Edge Function "${fnMeta.name}" disables verify_jwt without alternative auth`,
          detail: `\`[functions.${fnMeta.name}].verify_jwt = false\` in supabase/config.toml disables Supabase JWT verification, and no webhook signature or manual auth verification was found in the handler.`,
          snippet: `verify_jwt = false # ${fnMeta.name}`,
          rootDir,
        })
      );
      reportedEdgeNoAuth.add(fnMeta.name);
    }
  }

  // Rules 11 & 12: AI / LLM endpoints (Edge Functions + Next.js / web API routes)
  for (const filePath of files) {
    const relFile = toPosixRelPath(rootDir, filePath);
    let content;
    try {
      content = fs.readFileSync(filePath, "utf8");
    } catch {
      continue;
    }

    const code = stripJsCommentsPreservingLines(content);
    if (!isApiRouteFile(relFile, code, !hasStandardStructure)) {
      continue;
    }
    if (!LLM_PROVIDER_RE.test(code)) continue;

    // Skip strictly BYOK endpoints that require caller-supplied API key without any server env fallback
    const usesByokOnly = BYOK_HEADER_RE.test(code) && !SERVER_BILLED_KEY_RE.test(code);
    if (usesByokOnly) continue;

    const llmLine = findLineNumber(code, LLM_PROVIDER_RE);
    const isEdgeFn = /(?:^|\/)supabase\/functions\/([^/]+)\//i.exec(relFile);
    const edgeFnName = isEdgeFn ? isEdgeFn[1] : null;
    const isEmbeddingOnly = EMBEDDING_ONLY_RE.test(code) && !GENERATION_CALL_RE.test(code);

    // Check caller authentication
    let hasAuth = MANUAL_AUTH_RE.test(code);
    if (edgeFnName) {
      const tomlFn = configToml?.functions?.get(edgeFnName);
      // Supabase Edge Functions verify JWT by default unless verify_jwt = false in config.toml
      const verifyJwtEnabled = tomlFn ? tomlFn.verifyJwt !== false : true;
      if (verifyJwtEnabled) hasAuth = true;
    }

    // Rule 11: AI_ENDPOINT_NO_AUTH
    if (!hasAuth) {
      findings.push(
        createFinding({
          ruleId: "AI_ENDPOINT_NO_AUTH",
          severity: "CRITICAL",
          file: relFile,
          line: llmLine,
          object: `${relFile} (AI endpoint without auth)`,
          title: `Paid AI endpoint "${relFile}" lacks caller authentication`,
          detail: `Endpoint invokes a server-billed LLM provider without verifying user session, JWT, or API key, enabling unauthenticated wallet-drain abuse (OWASP API4).`,
          snippet: content.split(/\r?\n/)[llmLine - 1] || "",
          rootDir,
        })
      );
    }

    // Rule 12: AI_ENDPOINT_UNBOUNDED_COST (applies even when caller has a valid free JWT)
    const missingGaps = [];
    const modelFromRequest = MODEL_FROM_REQUEST_RE.test(code);
    const hasModelAllowlist = MODEL_ALLOWLIST_RE.test(code);
    const untrustedModel = modelFromRequest && !hasModelAllowlist;
    if (untrustedModel) {
      missingGaps.push("req.body.model allowlist");
    }

    const hasMaxTokensCap =
      MAX_TOKENS_CLAMP_RE.test(code) && !RAW_UNCLAMPED_MAX_TOKENS_RE.test(code);
    if (!isEmbeddingOnly && !hasMaxTokensCap) {
      missingGaps.push("server-enforced max_tokens cap");
    }

    const hasBudgetOrRateLimit = BUDGET_OR_RATELIMIT_RE.test(code);
    if (!hasBudgetOrRateLimit) {
      missingGaps.push("rate limit / per-user budget guard");
    }

    // Embedding sync routes protected by explicit server/admin auth don't need max_tokens;
    // avoid noisy alerts unless missing budget guard AND user-facing generation or untrusted model.
    if (isEmbeddingOnly && hasAuth && !untrustedModel) {
      continue;
    }

    if (
      untrustedModel ||
      (!hasBudgetOrRateLimit && !hasMaxTokensCap) ||
      (!hasBudgetOrRateLimit && !isEmbeddingOnly)
    ) {
      const severity =
        untrustedModel || (!hasBudgetOrRateLimit && !hasMaxTokensCap) ? "HIGH" : "MEDIUM";
      findings.push(
        createFinding({
          ruleId: "AI_ENDPOINT_UNBOUNDED_COST",
          severity,
          file: relFile,
          line: llmLine,
          object: `${relFile} (OWASP API4 cost controls)`,
          title: `AI endpoint "${relFile}" lacks ${missingGaps.join(", ")}`,
          detail: `Authenticated callers (or free-tier bot accounts) can trigger unbounded LLM spend due to missing: ${missingGaps.join(", ")}.`,
          snippet: content.split(/\r?\n/)[llmLine - 1] || "",
          rootDir,
        })
      );
    }
  }

  return findings;
}
