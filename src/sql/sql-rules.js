import { createFinding } from "../core/findings.js";
import {
  isTautologyAst,
  referencesUserMetadata,
  isStorageBucketOnlyCheck,
} from "./expr-analyzer.js";

const CLIENT_ROLES = new Set(["public", "anon", "authenticated"]);
const WRITE_COMMANDS = new Set(["ALL", "INSERT", "UPDATE", "DELETE"]);

const SENSITIVE_TABLE_PATTERNS =
  /(?:invoice|payment|order|billing|subscription|secret|api_key|token|message|chat|conversation|document|file|lead|customer|client|audit_log|webhook|credential|session|private_|org|organization|team|workspace|account|payout|transaction)/i;

const TENANT_COLUMN_NAMES = new Set([
  "org_id",
  "organization_id",
  "tenant_id",
  "workspace_id",
  "team_id",
  "account_id",
]);

const SENSITIVE_BUCKET_NAMES =
  /(?:private|invoice|kyc|document|receipt|backup|secret|export|contract|medical|tax|evidence|upload|user-files|client-files)/i;

const PUBLIC_READ_BUCKET_NAMES = /^(?:avatars?|public|assets|images|thumbnails|static|media)$/i;

function isClientRoleList(roles = []) {
  return roles.some((r) => CLIENT_ROLES.has(r));
}

function rolesOverlap(policyRolesA = [], policyRolesB = []) {
  if (policyRolesA.includes("public") || policyRolesB.includes("public")) return true;
  return policyRolesA.some((r) => policyRolesB.includes(r));
}

function commandCoveredByRestrictive(permCmd, restCmd) {
  if (restCmd === "ALL") return true;
  return permCmd === restCmd;
}

function hasCoveringRestrictivePolicy(policiesList, permissivePol) {
  return policiesList.some((other) => {
    if (other.permissive) return false;
    if (other.tableName !== permissivePol.tableName) return false;
    if (!commandCoveredByRestrictive(permissivePol.command, other.command)) return false;
    if (!rolesOverlap(permissivePol.roles, other.roles)) return false;
    // A restrictive policy only meaningfully narrows access if it is NOT itself a tautology
    const qualOk = !other.qualAst || !isTautologyAst(other.qualAst);
    const checkOk = !other.withCheckAst || !isTautologyAst(other.withCheckAst);
    return qualOk && checkOk;
  });
}

function extractBucketHintFromPolicy(pol) {
  const txt = (pol.text || "").toLowerCase();
  const m = txt.match(/\bbucket_id\s*=\s*'([^']+)'/);
  return m ? m[1] : null;
}

function isSensitiveTableForSelect(tbl) {
  if (!tbl) return false;
  if (SENSITIVE_TABLE_PATTERNS.test(tbl.name.split(".")[1] || tbl.name)) return true;
  return tbl.columns.some((c) => TENANT_COLUMN_NAMES.has(c));
}

function hasAnyClientTableGrant(tbl) {
  for (const role of ["anon", "authenticated"]) {
    const privs = tbl.grants.get(role);
    if (privs && privs.size > 0) return true;
  }
  return false;
}

/**
 * Evaluates Rules 1–7 and the SQL component of Rule 9 over the cumulative state graph.
 */
export function evaluateSqlRules(state, { rootDir, anonSurfaceActive = false } = {}) {
  const findings = [];
  const allPolicies = [...state.policies.values()];

  // Rule 1: RLS_DISABLED
  for (const tbl of state.tables.values()) {
    if (tbl.isTemp || tbl.isExternal) continue;
    if (!state.exposedSchemas.has(tbl.schema)) continue;
    if (tbl.rlsEnabled) continue;
    if (!hasAnyClientTableGrant(tbl)) continue;

    findings.push(
      createFinding({
        ruleId: "RLS_DISABLED",
        severity: "CRITICAL",
        file: tbl.file,
        line: tbl.line,
        object: tbl.name,
        title: `RLS disabled on exposed table ${tbl.name}`,
        detail: `Table ${tbl.name} is in PostgREST-exposed schema "${tbl.schema}" with client grants active and ROW LEVEL SECURITY disabled in the final migration state.`,
        remediation: `Add \`ALTER TABLE ${tbl.name} ENABLE ROW LEVEL SECURITY;\` and explicit policies, or revoke anon/authenticated grants.`,
        snippet: `CREATE TABLE ${tbl.name} (...); -- RLS disabled`,
        rootDir,
      })
    );

    // Rule 9 (SQL grant part): explicit anon write grants on RLS-disabled table
    const anonPrivs = tbl.grants.get("anon");
    const hasExplicitAnonWrite =
      tbl.explicitAnonGrants &&
      (tbl.explicitAnonGrants.has("insert") ||
        tbl.explicitAnonGrants.has("update") ||
        tbl.explicitAnonGrants.has("delete"));
    if (
      anonPrivs &&
      (anonPrivs.has("insert") || anonPrivs.has("update") || anonPrivs.has("delete")) &&
      (hasExplicitAnonWrite || anonSurfaceActive)
    ) {
      findings.push(
        createFinding({
          ruleId: "ANON_OPEN_EXPOSURE",
          severity: "HIGH",
          file: tbl.file,
          line: tbl.line,
          object: `${tbl.name} (anon)`,
          title: `Unauthenticated anon role has direct access to RLS-disabled table ${tbl.name}`,
          detail: `Active anon client access combined with missing RLS on ${tbl.name} allows anonymous callers to read or mutate table rows directly.`,
          rootDir,
        })
      );
    }
  }

  // Rules 2, 3, 4, 7 (policies), 9 (anon write policies)
  for (const pol of allPolicies) {
    if (!isClientRoleList(pol.roles)) continue;
    const tbl = state.tables.get(pol.tableName);
    // If table was dropped, DropStmt already deleted policies; if external non-storage table, still evaluate.

    const restrictiveCover = pol.permissive && hasCoveringRestrictivePolicy(allPolicies, pol);

    // Rule 4: RLS_USER_METADATA_TRUST
    if (
      referencesUserMetadata(pol.qualAst, pol.text) ||
      referencesUserMetadata(pol.withCheckAst, pol.text)
    ) {
      findings.push(
        createFinding({
          ruleId: "RLS_USER_METADATA_TRUST",
          severity: "HIGH",
          file: pol.file,
          line: pol.line,
          object: `${pol.tableName} (${pol.policyName})`,
          title: `Policy "${pol.policyName}" on ${pol.tableName} trusts user_metadata`,
          detail: `Policy "${pol.policyName}" authorizes access using \`user_metadata\` / \`raw_user_meta_data\`, which authenticated users can overwrite via \`supabase.auth.updateUser()\`.`,
          snippet: pol.text,
          rootDir,
        })
      );
    }

    // Rule 7A: Storage objects policy
    if (pol.tableName === "storage.objects") {
      if (pol.permissive && !restrictiveCover) {
        const qualBucketOnly = isStorageBucketOnlyCheck(pol.qualAst, pol.text);
        const checkBucketOnly = isStorageBucketOnlyCheck(pol.withCheckAst, pol.text);
        if (qualBucketOnly || checkBucketOnly) {
          const bucketHint = extractBucketHintFromPolicy(pol);
          const bucketMeta = bucketHint ? state.buckets.get(bucketHint) : null;
          const isExplicitlyPublicRead =
            pol.command === "SELECT" &&
            ((bucketMeta && bucketMeta.isPublic === true && !SENSITIVE_BUCKET_NAMES.test(bucketHint || "")) ||
              (bucketHint && PUBLIC_READ_BUCKET_NAMES.test(bucketHint) && bucketMeta?.isPublic !== false));

          if (!isExplicitlyPublicRead) {
            findings.push(
              createFinding({
                ruleId: "STORAGE_BUCKET_OVEREXPOSED",
                severity: "CRITICAL",
                file: pol.file,
                line: pol.line,
                object: `storage.objects (${pol.policyName})`,
                title: `Storage policy "${pol.policyName}" scopes by bucket_id without owner/folder check`,
                detail: `Permissive ${pol.command} policy "${pol.policyName}" on storage.objects checks only bucket_id (or true) for roles [${pol.roles.join(", ")}] without owner or folder scoping.`,
                snippet: pol.text,
                rootDir,
              })
            );
          }
        }
      }
      continue;
    }

    // Rule 2: RLS_PERMISSIVE_TAUTOLOGY (skip storage.objects handled above)
    if (pol.permissive && !restrictiveCover) {
      const qualTrue = isTautologyAst(pol.qualAst);
      const checkTrue = isTautologyAst(pol.withCheckAst);

      if (qualTrue || checkTrue) {
        const isWrite = WRITE_COMMANDS.has(pol.command);
        if (isWrite || isSensitiveTableForSelect(tbl)) {
          findings.push(
            createFinding({
              ruleId: "RLS_PERMISSIVE_TAUTOLOGY",
              severity: isWrite ? "CRITICAL" : "HIGH",
              file: pol.file,
              line: pol.line,
              object: `${pol.tableName} (${pol.policyName})`,
              title: `Permissive tautology in "${pol.policyName}" (${pol.command}) on ${pol.tableName}`,
              detail: `Active permissive policy "${pol.policyName}" for [${pol.roles.join(", ")}] evaluates to TRUE without a covering AS RESTRICTIVE policy.`,
              snippet: pol.text,
              rootDir,
            })
          );
        }
      } else if (pol.command === "INSERT" && !pol.withCheckAst) {
        // Rule 3 (@all Lock #1): ONLY INSERT policies missing WITH CHECK.
        // UPDATE and ALL inherit USING as WITH CHECK in PostgreSQL and MUST NOT fire here.
        findings.push(
          createFinding({
            ruleId: "RLS_INSERT_MISSING_WITH_CHECK",
            severity: "HIGH",
            file: pol.file,
            line: pol.line,
            object: `${pol.tableName} (${pol.policyName})`,
            title: `INSERT policy "${pol.policyName}" on ${pol.tableName} omits WITH CHECK`,
            detail: `PostgreSQL INSERT policies require WITH CHECK to validate inserted rows; omitting it lets [${pol.roles.join(", ")}] insert rows for arbitrary owners or tenants.`,
            snippet: pol.text,
            rootDir,
          })
        );
      }
    }

    // Rule 9 (@all Lock #2): Explicit `TO anon` write policy with no ownership/membership check
    if (
      pol.permissive &&
      !restrictiveCover &&
      pol.roles.includes("anon") &&
      WRITE_COMMANDS.has(pol.command)
    ) {
      const qualTrue = isTautologyAst(pol.qualAst);
      const checkTrue = isTautologyAst(pol.withCheckAst);
      const missingExpr = !pol.qualAst && !pol.withCheckAst;
      if (qualTrue || checkTrue || missingExpr) {
        findings.push(
          createFinding({
            ruleId: "ANON_OPEN_EXPOSURE",
            severity: "HIGH",
            file: pol.file,
            line: pol.line,
            object: `${pol.tableName} (${pol.policyName} · anon)`,
            title: `Unauthenticated anon role granted open ${pol.command} policy on ${pol.tableName}`,
            detail: `Policy "${pol.policyName}" explicitly grants ${pol.command} access to \`anon\` without an ownership or tenant check.`,
            snippet: pol.text,
            rootDir,
          })
        );
      }
    }
  }

  // Rule 7B: Sensitive storage buckets marked public = true
  for (const bucket of state.buckets.values()) {
    if (bucket.isPublic && SENSITIVE_BUCKET_NAMES.test(bucket.id)) {
      findings.push(
        createFinding({
          ruleId: "STORAGE_BUCKET_OVEREXPOSED",
          severity: "CRITICAL",
          file: bucket.file,
          line: bucket.line,
          object: `storage.buckets (${bucket.id})`,
          title: `Sensitive storage bucket "${bucket.id}" is configured as public = true`,
          detail: `Bucket "${bucket.id}" matches a sensitive naming pattern yet is inserted/updated with \`public = true\`, allowing unauthenticated public object URL downloads.`,
          snippet: `storage.buckets id='${bucket.id}', public=true`,
          rootDir,
        })
      );
    }
  }

  // Rule 5 (@all Lock #3): SECURITY_DEFINER_UNSAFE_RPC
  for (const fn of state.functions.values()) {
    if (!state.exposedSchemas.has(fn.schema)) continue;
    if (fn.isTrigger) continue;
    if (!fn.securityDefiner) continue;

    const callableByClient =
      fn.executeRoles.has("public") ||
      fn.executeRoles.has("anon") ||
      fn.executeRoles.has("authenticated");
    if (!callableByClient) continue;

    const isSafeCapabilityTokenLookup =
      fn.searchPathSet &&
      !fn.executeRoles.has("public") &&
      !fn.executeRoles.has("anon") &&
      /\bwhere\b[\s\S]{0,160}\b(?:token|invite_token|invitation_token)\s*=/i.test(fn.bodyText || "");

    const effectiveHasAuthGuard = fn.hasAuthGuard || isSafeCapabilityTokenLookup;

    if (!fn.searchPathSet || !effectiveHasAuthGuard) {
      const gaps = [];
      if (!fn.searchPathSet) gaps.push("SET search_path");
      if (!effectiveHasAuthGuard) gaps.push("caller/tenant authorization check");
      findings.push(
        createFinding({
          ruleId: "SECURITY_DEFINER_UNSAFE_RPC",
          severity: effectiveHasAuthGuard ? "HIGH" : "CRITICAL",
          file: fn.file,
          line: fn.line,
          object: fn.sigKey,
          title: `Callable SECURITY DEFINER function ${fn.name} lacks ${gaps.join(" and ")}`,
          detail: `Function ${fn.sigKey} is SECURITY DEFINER, callable by [${[...fn.executeRoles].join(", ")}], and lacks ${gaps.join(" + ")}.`,
          snippet: `CREATE FUNCTION ${fn.name}(...) SECURITY DEFINER`,
          rootDir,
        })
      );

      // Rule 9: explicit anon EXECUTE on unsafe SECURITY DEFINER function
      if (fn.explicitExecuteRoles?.has("anon")) {
        findings.push(
          createFinding({
            ruleId: "ANON_OPEN_EXPOSURE",
            severity: "HIGH",
            file: fn.file,
            line: fn.line,
            object: `${fn.sigKey} (anon EXECUTE)`,
            title: `Unauthenticated anon role can EXECUTE unsafe SECURITY DEFINER RPC ${fn.name}`,
            detail: `Explicit GRANT EXECUTE ON FUNCTION ${fn.name} TO anon exposes an unguarded SECURITY DEFINER RPC to anonymous callers.`,
            rootDir,
          })
        );
      }
    }
  }

  // Rule 6: VIEW_MISSING_SECURITY_INVOKER
  for (const vw of state.views.values()) {
    if (!state.exposedSchemas.has(vw.schema)) continue;
    if (vw.securityInvoker) continue;
    if (vw.referencedTables.length === 0) continue;
    const callableByClient = vw.selectRoles.has("anon") || vw.selectRoles.has("authenticated");
    if (!callableByClient) continue;

    findings.push(
      createFinding({
        ruleId: "VIEW_MISSING_SECURITY_INVOKER",
        severity: "HIGH",
        file: vw.file,
        line: vw.line,
        object: vw.name,
        title: `Exposed view ${vw.name} lacks security_invoker = true`,
        detail: `View ${vw.name} references [${vw.referencedTables.join(", ")}] without \`WITH (security_invoker = true)\`, executing with the view creator's privileges and bypassing table RLS.`,
        snippet: `CREATE VIEW ${vw.name} ...`,
        rootDir,
      })
    );
  }

  return findings;
}
