import fs from "node:fs";
import { createFinding, toPosixRelPath } from "../core/findings.js";

const JWT_RE = /\b(eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{6,})\b/g;

const SECRET_PATTERNS = [
  {
    name: "Supabase sb_secret key",
    regex: /\b(sb_secret_[A-Za-z0-9_-]{16,})\b/g,
  },
  {
    name: "OpenAI project API key",
    regex: /\b(sk-proj-[A-Za-z0-9_-]{20,})\b/g,
  },
  {
    name: "OpenAI legacy API key",
    regex: /\b(sk-[A-Za-z0-9]{16,}T3BlbkFJ[A-Za-z0-9]{16,})\b/g,
  },
  {
    name: "Anthropic API key",
    regex: /\b(sk-ant-api\d*-[A-Za-z0-9_-]{20,})\b/g,
  },
  {
    name: "Google Gemini / AIza API key",
    regex: /\b(AIza[0-9A-Za-z_-]{35})\b/g,
  },
  {
    name: "Stripe live secret key",
    regex: /\b(sk_live_[A-Za-z0-9]{16,})\b/g,
  },
  {
    name: "Stripe live restricted key",
    regex: /\b(rk_live_[A-Za-z0-9]{16,})\b/g,
  },
  {
    name: "Stripe webhook secret",
    regex: /\b(whsec_[A-Za-z0-9]{20,})\b/g,
  },
];

const POSTGRES_URI_RE = /(postgres(?:ql)?:\/\/[^:\s'"`]+:[^@\s'"`]+@[^\s'"`]+)/gi;

const CLIENT_PUBLIC_PRIVILEGED_ENV_RE =
  /\b((?:VITE|NEXT_PUBLIC|REACT_APP|PUBLIC|NUXT_PUBLIC|EXPO_PUBLIC)_[A-Z0-9_]*(?:SERVICE_ROLE|SUPABASE_SECRET|OPENAI_API_KEY|ANTHROPIC_API_KEY|GEMINI_API_KEY|GOOGLE_AI_API_KEY|STRIPE_SECRET|STRIPE_WEBHOOK_SECRET|DATABASE_URL|PRIVATE_KEY)[A-Z0-9_]*)\b/g;

const ANON_CLIENT_USAGE_RE =
  /\b(?:VITE_|NEXT_PUBLIC_|REACT_APP_|PUBLIC_|EXPO_PUBLIC_)?SUPABASE_ANON_KEY\b|\bsupabase\.createClient\b|\bcreateBrowserClient\b|\bcreateClientComponentClient\b/;

const PLACEHOLDER_RE =
  /(?:your[_-]|placeholder|example|dummy|sample|changeme|replace[_-]?me|test[_-]key|mock[_-]key|xxxx|<[^>]+>|\*{4,}|\$\{[^}]+\})/i;

function decodeJwtPayloadSafe(token) {
  try {
    const [, payloadB64] = token.split(".");
    const json = Buffer.from(payloadB64, "base64url").toString("utf8");
    return JSON.parse(json);
  } catch {
    return null;
  }
}

const SUPABASE_DEMO_SERVICE_SIG = "EGIM96RAZx35lJzdJsyH-qQwv8Hdp7fsn3W0YpN81IU";

function isLocalOrDemoContext(relPath) {
  const lower = relPath.toLowerCase();
  return (
    lower.includes(".example") ||
    lower.includes(".template") ||
    lower.includes(".sample") ||
    lower.includes("readme") ||
    lower.includes("docs/") ||
    lower.includes("__tests__") ||
    lower.includes(".test.") ||
    lower.includes(".spec.") ||
    lower.endsWith("config.toml") ||
    lower.endsWith("seed.sql") ||
    (lower.includes("supabase/migrations/") && lower.endsWith(".sql"))
  );
}

function isPlaceholderSecret(token) {
  if (!token) return true;
  if (PLACEHOLDER_RE.test(token)) return true;
  // Detect repeated single characters such as sk-proj-aaaaaaaaaaaa...
  const tail = token.replace(/^[^_-]+[_-]/, "");
  if (tail.length >= 10 && new Set(tail).size <= 3) return true;
  return false;
}

function isLocalPostgresUri(uri) {
  const lower = uri.toLowerCase();
  return (
    PLACEHOLDER_RE.test(lower) ||
    /@(?:localhost|127\.0\.0\.1|0\.0\.0\.0|db|postgres|supabase_db)(?::\d+)?\b/.test(lower) ||
    /:\/\/postgres:postgres@/.test(lower)
  );
}

function isFirebasePublicClientKeyContext(lineText, relFile) {
  // Firebase web config intentionally ships `AIza...` apiKey when combined with Firebase config objects;
  // flag `AIza...` unless explicitly inside a Firebase web config object (`authDomain` / `firebaseConfig`).
  const lower = lineText.toLowerCase();
  if (relFile.toLowerCase().includes("firebase")) return true;
  return lower.includes("firebase") || lower.includes("authdomain");
}

/**
 * Scans repository files for real privileged secrets and client-exposed privileged env vars
 * while ignoring public Supabase `anon` keys (@all Lock #2) and demo placeholders.
 */
export function scanSecrets(files, rootDir) {
  const findings = [];
  let anonClientUsageDetected = false;

  for (const filePath of files) {
    const relFile = toPosixRelPath(rootDir, filePath);
    let content;
    try {
      content = fs.readFileSync(filePath, "utf8");
    } catch {
      continue;
    }

    if (ANON_CLIENT_USAGE_RE.test(content)) {
      anonClientUsageDetected = true;
    }

    const lines = content.split(/\r?\n/);
    const localOrExample = isLocalOrDemoContext(relFile);

    for (let idx = 0; idx < lines.length; idx++) {
      const lineText = lines[idx];
      const lineNum = idx + 1;
      let matchedOnLine = false;

      // 1. Hardcoded JWTs (ONLY privileged roles like service_role; NEVER flag anon)
      for (const m of lineText.matchAll(JWT_RE)) {
        const token = m[1];
        const payload = decodeJwtPayloadSafe(token);
        if (!payload || !payload.role) continue;
        if (payload.role === "anon") continue; // @all Lock #2: anon key is NOT a secret!
        if (payload.role === "service_role" || payload.role === "supabase_admin") {
          // Ignore the well-known Supabase CLI local development demo JWT only in local/migration/docs contexts
          if (
            payload.iss === "supabase-demo" &&
            token.endsWith(SUPABASE_DEMO_SERVICE_SIG) &&
            localOrExample
          ) {
            continue;
          }
          findings.push(
            createFinding({
              ruleId: "SECRET_HARDCODED_OR_CLIENT_EXPOSED",
              severity: "CRITICAL",
              file: relFile,
              line: lineNum,
              object: `${relFile}:${lineNum} (JWT role=${payload.role})`,
              title: `Hardcoded privileged "${payload.role}" JWT detected`,
              detail: `A JWT with privileged role "${payload.role}" is committed in ${relFile}. Unlike public anon keys, service_role JWTs bypass all RLS policies.`,
              snippet: lineText,
              rootDir,
            })
          );
          matchedOnLine = true;
          break;
        }
      }
      if (matchedOnLine) continue;

      // 2. Named secret key prefixes
      for (const pat of SECRET_PATTERNS) {
        for (const m of lineText.matchAll(pat.regex)) {
          const token = m[1];
          if (isPlaceholderSecret(token)) continue;
          if (token.startsWith("AIza") && isFirebasePublicClientKeyContext(lineText, relFile)) {
            continue;
          }
          findings.push(
            createFinding({
              ruleId: "SECRET_HARDCODED_OR_CLIENT_EXPOSED",
              severity: "CRITICAL",
              file: relFile,
              line: lineNum,
              object: `${relFile}:${lineNum} (${pat.name})`,
              title: `Hardcoded ${pat.name} detected`,
              detail: `${pat.name} is embedded directly in ${relFile}.`,
              snippet: lineText,
              rootDir,
            })
          );
          matchedOnLine = true;
          break;
        }
        if (matchedOnLine) break;
      }
      if (matchedOnLine) continue;

      // 3. Embedded remote Postgres URI credentials
      for (const m of lineText.matchAll(POSTGRES_URI_RE)) {
        const uri = m[1];
        if (isLocalPostgresUri(uri)) continue;
        findings.push(
          createFinding({
            ruleId: "SECRET_HARDCODED_OR_CLIENT_EXPOSED",
            severity: "CRITICAL",
            file: relFile,
            line: lineNum,
            object: `${relFile}:${lineNum} (Postgres URI)`,
            title: `Embedded PostgreSQL connection string with credentials detected`,
            detail: `A non-local Postgres connection URI containing embedded username/password credentials was found in ${relFile}.`,
            snippet: lineText,
            rootDir,
          })
        );
        matchedOnLine = true;
        break;
      }
      if (matchedOnLine) continue;

      // 4. Client-bundled privileged env var names (VITE_*, NEXT_PUBLIC_*, etc.)
      // Explicitly ignores ANON_KEY and PUBLISHABLE_KEY.
      for (const m of lineText.matchAll(CLIENT_PUBLIC_PRIVILEGED_ENV_RE)) {
        const varName = m[1];
        findings.push(
          createFinding({
            ruleId: "SECRET_HARDCODED_OR_CLIENT_EXPOSED",
            severity: "CRITICAL",
            file: relFile,
            line: lineNum,
            object: `${relFile} (${varName})`,
            title: `Client-bundled public env prefix exposes privileged variable ${varName}`,
            detail: `Variable "${varName}" uses a frontend public prefix, causing build bundlers to ship server-only credentials into public browser JS.`,
            snippet: lineText,
            rootDir,
          })
        );
        matchedOnLine = true;
        break;
      }
    }
  }

  return {
    findings,
    anonClientUsageDetected,
  };
}
