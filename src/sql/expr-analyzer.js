/**
 * AST expression analyzers for PostgreSQL policy expressions, function bodies,
 * and storage scoping checks.
 */

export function walkAst(node, visitor) {
  if (!node || typeof node !== "object") return;
  if (Array.isArray(node)) {
    for (const item of node) {
      walkAst(item, visitor);
    }
    return;
  }
  visitor(node);
  for (const key of Object.keys(node)) {
    const val = node[key];
    if (val && typeof val === "object") {
      walkAst(val, visitor);
    }
  }
}

export function extractFuncName(funcCallNode) {
  if (!funcCallNode?.funcname) return "";
  return funcCallNode.funcname
    .map((p) => p?.String?.sval || "")
    .filter(Boolean)
    .join(".")
    .toLowerCase();
}

export function extractColumnParts(colRefNode) {
  if (!colRefNode?.fields) return [];
  return colRefNode.fields
    .map((f) => f?.String?.sval || (f?.A_Star ? "*" : ""))
    .filter(Boolean)
    .map((s) => s.toLowerCase());
}

function getConstLiteralKey(node) {
  if (!node) return null;
  if (node.A_Const) {
    const c = node.A_Const;
    if (c.boolval !== undefined) return `bool:${Boolean(c.boolval.boolval)}`;
    if (c.ival !== undefined) return `num:${Number(c.ival.ival ?? 0)}`;
    if (c.fval !== undefined) return `num:${Number(c.fval.fval)}`;
    if (c.sval !== undefined) return `str:${String(c.sval.sval)}`;
    return null;
  }
  if (node.TypeCast?.arg) {
    const typeNames = (node.TypeCast.typeName?.names || [])
      .map((n) => n?.String?.sval?.toLowerCase())
      .filter(Boolean);
    const inner = node.TypeCast.arg;
    if (typeNames.includes("bool") || typeNames.includes("boolean")) {
      const innerStr = inner?.A_Const?.sval?.sval?.toLowerCase();
      if (innerStr === "true" || innerStr === "t" || innerStr === "1") return "bool:true";
      if (innerStr === "false" || innerStr === "f" || innerStr === "0") return "bool:false";
    }
    return getConstLiteralKey(inner);
  }
  return null;
}

export function isFalseAst(node) {
  if (!node) return false;
  const key = getConstLiteralKey(node);
  if (key === "bool:false") return true;
  if (node.BoolExpr?.boolop === "NOT_EXPR" && node.BoolExpr.args?.length === 1) {
    return isTautologyAst(node.BoolExpr.args[0]);
  }
  return false;
}

/**
 * Returns true if the expression AST unconditionally evaluates to TRUE:
 * e.g. `true`, `'true'::boolean`, `1 = 1`, `true = true`, `NOT false`, `... OR true`.
 */
export function isTautologyAst(node) {
  if (!node) return false;

  const constKey = getConstLiteralKey(node);
  if (constKey === "bool:true") return true;

  if (node.BoolExpr) {
    const { boolop, args = [] } = node.BoolExpr;
    if (boolop === "NOT_EXPR" && args.length === 1) {
      return isFalseAst(args[0]);
    }
    if (boolop === "AND_EXPR" && args.length > 0) {
      return args.every((a) => isTautologyAst(a));
    }
    if (boolop === "OR_EXPR" && args.length > 0) {
      return args.some((a) => isTautologyAst(a));
    }
  }

  if (node.A_Expr && node.A_Expr.kind === "AEXPR_OP") {
    const op = (node.A_Expr.name || []).map((n) => n?.String?.sval).join("");
    const leftKey = getConstLiteralKey(node.A_Expr.lexpr);
    const rightKey = getConstLiteralKey(node.A_Expr.rexpr);
    if (leftKey && rightKey) {
      if (op === "=") return leftKey === rightKey;
      if (op === "<>" || op === "!=") return leftKey !== rightKey;
    }
  }

  return false;
}

/**
 * Returns true ONLY if policy expression trusts client-writable `user_metadata` /
 * `raw_user_meta_data` via auth.jwt() or JWT claims. Never flags `app_metadata`.
 */
export function referencesUserMetadata(node, rawText = "") {
  let hasJwtSource = false;
  let hasUserMetaKey = false;

  walkAst(node, (n) => {
    if (n.FuncCall) {
      const fname = extractFuncName(n.FuncCall);
      if (fname === "auth.jwt" || fname === "current_setting") {
        hasJwtSource = true;
      }
    }
    if (n.A_Const?.sval?.sval) {
      const s = n.A_Const.sval.sval.toLowerCase();
      if (s === "user_metadata" || s === "raw_user_meta_data") {
        hasUserMetaKey = true;
      } else if (s === "request.jwt.claims" || s === "request.jwt.claim") {
        hasJwtSource = true;
      }
    }
  });

  if (hasJwtSource && hasUserMetaKey) return true;

  // Fallback check on raw expression text in case claims JSON path was concatenated
  if (rawText) {
    const lower = rawText.toLowerCase();
    if (
      (lower.includes("auth.jwt") || lower.includes("request.jwt")) &&
      (/\buser_metadata\b/.test(lower) || /\braw_user_meta_data\b/.test(lower))
    ) {
      return true;
    }
  }
  return false;
}

const HELPER_PASSIVE_FUNCS = new Set([
  "lower",
  "upper",
  "trim",
  "btrim",
  "ltrim",
  "rtrim",
  "coalesce",
  "nullif",
  "text",
  "uuid",
  "varchar",
  "bpchar",
  "int4",
  "int8",
  "bool",
  "concat",
]);

/**
 * Returns true when a storage.objects policy expression only checks `bucket_id`
 * (or is a tautology) without any folder, owner, tenant, or membership scoping.
 */
export function isStorageBucketOnlyCheck(node, rawText = "") {
  if (!node) return false;
  if (isTautologyAst(node)) return true;

  let mentionsBucketId = false;
  let hasScopingSignal = false;

  walkAst(node, (n) => {
    if (n.SubLink) {
      // EXISTS (...) or IN (SELECT ...) membership/ownership subquery
      hasScopingSignal = true;
    }
    if (n.ColumnRef) {
      const parts = extractColumnParts(n.ColumnRef);
      const col = parts[parts.length - 1];
      if (col === "bucket_id") {
        mentionsBucketId = true;
      } else if (
        col === "owner" ||
        col === "owner_id" ||
        col === "user_id" ||
        col === "org_id" ||
        col === "organization_id" ||
        col === "tenant_id" ||
        col === "workspace_id" ||
        col === "path_tokens" ||
        col === "name"
      ) {
        // Note: `name` alone without a path helper could be bucket+name check;
        // if paired with foldername/split_part/LIKE/auth.uid, FuncCall or A_Expr sets signal.
        if (col !== "name") {
          hasScopingSignal = true;
        }
      }
    }
    if (n.FuncCall) {
      const fname = extractFuncName(n.FuncCall);
      if (fname === "auth.uid" || fname === "auth.jwt") {
        hasScopingSignal = true;
      } else if (fname === "auth.role") {
        // auth.role() alone does not scope tenant or owner paths
      } else if (
        fname === "storage.foldername" ||
        fname === "storage.filename" ||
        fname === "split_part" ||
        fname === "string_to_array" ||
        fname === "regexp_match" ||
        fname === "starts_with"
      ) {
        hasScopingSignal = true;
      } else if (!HELPER_PASSIVE_FUNCS.has(fname)) {
        // Custom scoping/membership helper function such as public.is_org_member(...)
        hasScopingSignal = true;
      }
    }
  });

  if (hasScopingSignal) return false;
  if (mentionsBucketId) return true;

  if (rawText) {
    const lower = rawText.toLowerCase();
    if (
      /\bbucket_id\b/.test(lower) &&
      !/\b(storage\.foldername|auth\.uid|auth\.jwt|owner|owner_id|user_id|org_id|tenant_id|split_part|path_tokens|exists\s*\()\b/.test(
        lower
      )
    ) {
      return true;
    }
  }
  return false;
}

/**
 * Checks whether a SQL/PLpgSQL function body enforces caller identity, role,
 * or tenant membership.
 */
export function hasAuthOrTenantCheckInSqlBody(bodyText = "") {
  if (!bodyText) return false;
  const lower = bodyText.toLowerCase();
  if (
    /\bauth\s*\.\s*(uid|jwt)\s*\(/.test(lower) ||
    /\bcurrent_setting\s*\(\s*'request\.jwt/i.test(lower) ||
    /\bauth\s*\.\s*role\s*\(/.test(lower) ||
    /\bis_org_member\b|\bis_member\b|\bhas_role\b|\bhas_permission\b|\bcheck_permission\b|\bauthorize\b|\bverify_membership\b|\buser_has_access\b/.test(
      lower
    )
  ) {
    return true;
  }
  if (
    /\braise\s+exception\b/.test(lower) &&
    /\b(auth|uid|jwt|role|unauthorized|forbidden|permission|access|owner|member|session_user|current_user)\b/.test(
      lower
    )
  ) {
    return true;
  }
  return false;
}

/**
 * Extracts all referenced table RangeVars inside a ViewStmt SelectStmt AST.
 */
export function extractReferencedRelations(node) {
  const refs = new Set();
  walkAst(node, (n) => {
    if (n.RangeVar?.relname) {
      const schema = (n.RangeVar.schemaname || "public").toLowerCase();
      const rel = n.RangeVar.relname.toLowerCase();
      refs.add(`${schema}.${rel}`);
    }
  });
  return [...refs];
}
