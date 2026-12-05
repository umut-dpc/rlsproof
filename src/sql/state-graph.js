import { redactSecret, sanitizeSnippet } from "../core/findings.js";
import { extractReferencedRelations, hasAuthOrTenantCheckInSqlBody } from "./expr-analyzer.js";

function normalizeId(raw) {
  return String(raw || "").replace(/^"|"$/g, "").trim().toLowerCase();
}

function normalizeTableRef(rangeVar, defaultSchema = "public") {
  if (!rangeVar) return "";
  const schema = normalizeId(rangeVar.schemaname || defaultSchema);
  const rel = normalizeId(rangeVar.relname || "");
  return rel ? `${schema}.${rel}` : "";
}

function normalizeNameList(listNodes, defaultSchema = "public") {
  const parts = (listNodes || [])
    .map((n) => n?.String?.sval)
    .filter(Boolean)
    .map((s) => normalizeId(s));
  if (parts.length === 0) return "";
  if (parts.length === 1) return `${defaultSchema}.${parts[0]}`;
  return `${parts[parts.length - 2]}.${parts[parts.length - 1]}`;
}

function normalizeRoles(roleNodes) {
  if (!Array.isArray(roleNodes) || roleNodes.length === 0) {
    return ["public"];
  }
  const roles = [];
  for (const r of roleNodes) {
    const spec = r?.RoleSpec;
    if (!spec) continue;
    if (spec.roletype === "ROLESPEC_PUBLIC") {
      roles.push("public");
    } else if (spec.roletype === "ROLESPEC_CURRENT_USER") {
      roles.push("current_user");
    } else if (spec.rolename) {
      roles.push(normalizeId(spec.rolename));
    }
  }
  return roles.length > 0 ? roles : ["public"];
}

function extractFunctionArgTypes(paramNodes = []) {
  return paramNodes.map((p) => {
    const tn = p?.FunctionParameter?.argType || p?.TypeName;
    if (!tn?.names) return "any";
    return tn.names
      .map((n) => n?.String?.sval)
      .filter(Boolean)
      .join(".")
      .toLowerCase();
  });
}

function extractLiteralString(node) {
  if (!node) return null;
  if (node.A_Const?.sval?.sval !== undefined) return String(node.A_Const.sval.sval);
  if (node.String?.sval !== undefined) return String(node.String.sval);
  return null;
}

function extractLiteralBool(node) {
  if (!node) return null;
  if (node.A_Const?.boolval !== undefined) return Boolean(node.A_Const.boolval.boolval);
  if (node.Boolean?.boolval !== undefined) return Boolean(node.Boolean.boolval);
  if (node.String?.sval !== undefined) {
    const s = node.String.sval.toLowerCase();
    if (s === "true" || s === "on" || s === "1") return true;
    if (s === "false" || s === "off" || s === "0") return false;
  }
  if (node.A_Const?.sval?.sval !== undefined) {
    const s = node.A_Const.sval.sval.toLowerCase();
    if (s === "true" || s === "on" || s === "1") return true;
    if (s === "false" || s === "off" || s === "0") return false;
  }
  if (node.A_Const?.ival !== undefined) {
    return Number(node.A_Const.ival.ival) !== 0;
  }
  return null;
}

function policyKey(tableName, policyName) {
  return `${tableName}::${normalizeId(policyName)}`;
}

function functionSignatureKey(schemaName, fnName, argTypes) {
  return `${schemaName}.${fnName}(${argTypes.join(",")})`;
}

/**
 * Replays parsed AST statements across ordered migration files and produces
 * the final cumulative PostgreSQL/Supabase security state graph.
 */
export function buildCumulativeStateGraph(parsedStatements, initialExposedSchemas = ["public"]) {
  const exposedSchemas = new Set(
    initialExposedSchemas
      .map((s) => normalizeId(s))
      .filter((s) => s && s !== "extensions" && s !== "graphql_public")
  );
  if (exposedSchemas.size === 0) exposedSchemas.add("public");

  const tables = new Map();
  const policies = new Map();
  const functions = new Map();
  const views = new Map();
  const buckets = new Map();
  const unsupported = [];
  const defaultRevokedFunctionSchemas = new Set();

  function ensureSyntheticExternalTable(tableName, file, line) {
    if (tables.has(tableName)) return tables.get(tableName);
    const [schema] = tableName.split(".");
    const entry = {
      name: tableName,
      schema,
      isTemp: false,
      isExternal: true,
      columns: [],
      rlsEnabled: tableName === "storage.objects",
      rlsForced: false,
      grants: new Map([
        ["anon", new Set(["select", "insert", "update", "delete"])],
        ["authenticated", new Set(["select", "insert", "update", "delete"])],
      ]),
      file,
      line,
    };
    tables.set(tableName, entry);
    return entry;
  }

  for (const stmt of parsedStatements) {
    const { stmtType, node, file, line, text } = stmt;

    if (stmtType === "CreateStmt") {
      const tableName = normalizeTableRef(node.relation);
      if (!tableName) continue;
      if (node.if_not_exists && tables.has(tableName)) continue;
      const isTemp = node.relation?.relpersistence === "t";
      const [schema] = tableName.split(".");
      const columns = [];
      for (const el of node.tableElts || []) {
        const colName = el?.ColumnDef?.colname;
        if (colName) columns.push(normalizeId(colName));
      }

      const defaultGrants = new Map();
      if (!isTemp && exposedSchemas.has(schema)) {
        defaultGrants.set("anon", new Set(["select", "insert", "update", "delete"]));
        defaultGrants.set("authenticated", new Set(["select", "insert", "update", "delete"]));
      }

      tables.set(tableName, {
        name: tableName,
        schema,
        isTemp,
        isExternal: false,
        columns,
        rlsEnabled: false,
        rlsForced: false,
        grants: defaultGrants,
        explicitAnonGrants: new Set(),
        file,
        line,
      });
      continue;
    }

    if (stmtType === "AlterTableStmt") {
      const tableName = normalizeTableRef(node.relation);
      if (!tableName) continue;

      if (node.objtype === "OBJECT_VIEW") {
        const view = views.get(tableName);
        if (view) {
          for (const cmdWrap of node.cmds || []) {
            const cmd = cmdWrap?.AlterTableCmd;
            if (cmd?.subtype === "AT_SetRelOptions" || cmd?.subtype === "AT_ResetRelOptions") {
              const items = cmd?.def?.List?.items || [];
              for (const item of items) {
                const def = item?.DefElem;
                if (normalizeId(def?.defname) === "security_invoker") {
                  if (cmd.subtype === "AT_ResetRelOptions") {
                    view.securityInvoker = false;
                  } else {
                    const b = extractLiteralBool(def.arg);
                    if (b !== null) view.securityInvoker = b;
                  }
                }
              }
            }
          }
        }
        continue;
      }

      const tbl = tables.get(tableName) || ensureSyntheticExternalTable(tableName, file, line);
      for (const cmdWrap of node.cmds || []) {
        const cmd = cmdWrap?.AlterTableCmd;
        if (!cmd) continue;
        if (cmd.subtype === "AT_EnableRowSecurity") {
          tbl.rlsEnabled = true;
        } else if (cmd.subtype === "AT_DisableRowSecurity") {
          tbl.rlsEnabled = false;
        } else if (cmd.subtype === "AT_ForceRowSecurity") {
          tbl.rlsForced = true;
        } else if (cmd.subtype === "AT_NoForceRowSecurity") {
          tbl.rlsForced = false;
        } else if (cmd.subtype === "AT_AddColumn") {
          const colName = cmd.def?.ColumnDef?.colname;
          if (colName && !tbl.columns.includes(normalizeId(colName))) {
            tbl.columns.push(normalizeId(colName));
          }
        }
      }
      continue;
    }

    if (stmtType === "CreatePolicyStmt") {
      const tableName = normalizeTableRef(node.table);
      const pName = normalizeId(node.policy_name);
      if (!tableName || !pName) continue;

      // Gate 0 verified: CreatePolicyStmt.permissive is `true` for permissive and omitted for AS RESTRICTIVE.
      const permissive = node.permissive === true;
      const command = String(node.cmd_name || "all").toUpperCase();
      const roles = normalizeRoles(node.roles);

      policies.set(policyKey(tableName, pName), {
        tableName,
        policyName: pName,
        rawPolicyName: node.policy_name,
        permissive,
        command,
        roles,
        qualAst: node.qual || null,
        withCheckAst: node.with_check || null,
        file,
        line,
        text,
      });
      continue;
    }

    if (stmtType === "AlterPolicyStmt") {
      const tableName = normalizeTableRef(node.table);
      const pName = normalizeId(node.policy_name);
      const existing = policies.get(policyKey(tableName, pName));
      if (existing) {
        if (Array.isArray(node.roles) && node.roles.length > 0) {
          existing.roles = normalizeRoles(node.roles);
        }
        if (node.qual) {
          existing.qualAst = node.qual;
        }
        if (node.with_check) {
          existing.withCheckAst = node.with_check;
        }
        existing.file = file;
        existing.line = line;
        existing.text = text;
      }
      continue;
    }

    if (stmtType === "CreateFunctionStmt") {
      const fullName = normalizeNameList(node.funcname);
      if (!fullName) continue;
      const [schema, fnShort] = fullName.split(".");
      const argTypes = extractFunctionArgTypes(node.parameters);
      const sigKey = functionSignatureKey(schema, fnShort, argTypes);

      const retParts = (node.returnType?.names || [])
        .map((n) => n?.String?.sval?.toLowerCase())
        .filter(Boolean);
      const returnType = retParts.join(".");
      const isTrigger = returnType === "trigger" || returnType === "event_trigger";

      let securityDefiner = false;
      let searchPathSet = false;
      let bodyText = "";

      for (const optWrap of node.options || []) {
        const def = optWrap?.DefElem;
        if (!def) continue;
        const dname = normalizeId(def.defname);
        if (dname === "security") {
          securityDefiner = Boolean(def.arg?.Boolean?.boolval);
        } else if (dname === "set") {
          const vs = def.arg?.VariableSetStmt;
          if (vs && normalizeId(vs.name) === "search_path") {
            searchPathSet = true;
          }
        } else if (dname === "as") {
          const items = def.arg?.List?.items || [];
          bodyText += items.map((i) => i?.String?.sval || "").join("\n");
        }
      }

      const existing = functions.get(sigKey);
      let executeRoles;
      let explicitExecuteRoles;
      if (existing) {
        executeRoles = existing.executeRoles;
        explicitExecuteRoles = existing.explicitExecuteRoles;
      } else if (defaultRevokedFunctionSchemas.has(schema)) {
        executeRoles = new Set(["postgres", "service_role"]);
        explicitExecuteRoles = new Set();
      } else {
        executeRoles = new Set(["public"]);
        explicitExecuteRoles = new Set();
      }

      functions.set(sigKey, {
        sigKey,
        name: fullName,
        schema,
        argTypes,
        returnType,
        isTrigger,
        securityDefiner,
        searchPathSet,
        hasAuthGuard: hasAuthOrTenantCheckInSqlBody(bodyText),
        bodyText,
        executeRoles,
        explicitExecuteRoles,
        file,
        line,
      });
      continue;
    }

    if (stmtType === "AlterFunctionStmt") {
      const fullName = normalizeNameList(node.func?.objname);
      if (!fullName) continue;
      const [schema, fnShort] = fullName.split(".");
      const argTypes = (node.func?.objargs || []).map((a) =>
        (a?.TypeName?.names || []).map((n) => n?.String?.sval?.toLowerCase()).filter(Boolean).join(".")
      );
      const exactKey = functionSignatureKey(schema, fnShort, argTypes);
      const matchingFns = functions.has(exactKey)
        ? [functions.get(exactKey)]
        : [...functions.values()].filter((f) => f.name === fullName);

      for (const fn of matchingFns) {
        for (const actWrap of node.actions || []) {
          const def = actWrap?.DefElem;
          if (!def) continue;
          const dname = normalizeId(def.defname);
          if (dname === "security") {
            fn.securityDefiner = Boolean(def.arg?.Boolean?.boolval);
          } else if (dname === "set") {
            const vs = def.arg?.VariableSetStmt;
            if (vs && normalizeId(vs.name) === "search_path") {
              fn.searchPathSet = vs.kind !== "VAR_RESET";
            }
          }
        }
      }
      continue;
    }

    if (stmtType === "ViewStmt") {
      const viewName = normalizeTableRef(node.view);
      if (!viewName) continue;
      const [schema] = viewName.split(".");
      let securityInvoker = false;

      for (const optWrap of node.options || []) {
        const def = optWrap?.DefElem;
        if (def && normalizeId(def.defname) === "security_invoker") {
          const b = extractLiteralBool(def.arg);
          if (b !== null) securityInvoker = b;
        }
      }

      const selectRoles = new Set();
      if (exposedSchemas.has(schema)) {
        selectRoles.add("anon");
        selectRoles.add("authenticated");
      }

      views.set(viewName, {
        name: viewName,
        schema,
        securityInvoker,
        referencedTables: extractReferencedRelations(node.query),
        selectRoles,
        file,
        line,
      });
      continue;
    }

    if (stmtType === "GrantStmt") {
      const isGrant = node.is_grant === true;
      const grantees = normalizeRoles(node.grantees);
      const privs = (node.privileges || []).map((p) => normalizeId(p?.AccessPriv?.priv_name)).filter(Boolean);
      const isAllPrivs = privs.length === 0;

      if (node.objtype === "OBJECT_TABLE" && node.targtype === "ACL_TARGET_OBJECT") {
        const tablePrivs = isAllPrivs ? ["select", "insert", "update", "delete"] : privs;
        for (const obj of node.objects || []) {
          const objName = normalizeTableRef(obj?.RangeVar);
          if (!objName) continue;
          const tbl = tables.get(objName);
          if (tbl) {
            for (const g of grantees) {
              const targetRoles = g === "public" ? ["anon", "authenticated"] : [g];
              for (const role of targetRoles) {
                if (!tbl.grants.has(role)) tbl.grants.set(role, new Set());
                const set = tbl.grants.get(role);
                for (const p of tablePrivs) {
                  if (isGrant) {
                    set.add(p);
                    if (role === "anon") tbl.explicitAnonGrants?.add(p);
                  } else {
                    set.delete(p);
                    if (role === "anon") tbl.explicitAnonGrants?.delete(p);
                  }
                }
              }
            }
          }
          const vw = views.get(objName);
          if (vw && (isAllPrivs || tablePrivs.includes("select"))) {
            for (const g of grantees) {
              const targetRoles = g === "public" ? ["anon", "authenticated"] : [g];
              for (const role of targetRoles) {
                if (isGrant) vw.selectRoles.add(role);
                else vw.selectRoles.delete(role);
              }
            }
          }
        }
      } else if (node.objtype === "OBJECT_TABLE" && node.targtype === "ACL_TARGET_ALL_IN_SCHEMA") {
        const schemas = (node.objects || []).map((o) => normalizeId(o?.String?.sval)).filter(Boolean);
        const tablePrivs = isAllPrivs ? ["select", "insert", "update", "delete"] : privs;
        for (const tbl of tables.values()) {
          if (!schemas.includes(tbl.schema)) continue;
          for (const g of grantees) {
            const targetRoles = g === "public" ? ["anon", "authenticated"] : [g];
            for (const role of targetRoles) {
              if (!tbl.grants.has(role)) tbl.grants.set(role, new Set());
              const set = tbl.grants.get(role);
              for (const p of tablePrivs) {
                if (isGrant) set.add(p);
                else set.delete(p);
              }
            }
          }
        }
      } else if (node.objtype === "OBJECT_FUNCTION" && node.targtype === "ACL_TARGET_OBJECT") {
        if (isAllPrivs || privs.includes("execute")) {
          for (const obj of node.objects || []) {
            const owa = obj?.ObjectWithArgs;
            if (!owa) continue;
            const fnName = normalizeNameList(owa.objname);
            const [schema, fnShort] = fnName.split(".");
            const argTypes = (owa.objargs || []).map((a) =>
              (a?.TypeName?.names || []).map((n) => n?.String?.sval?.toLowerCase()).filter(Boolean).join(".")
            );
            const exactKey = functionSignatureKey(schema, fnShort, argTypes);
            const matches = functions.has(exactKey)
              ? [functions.get(exactKey)]
              : [...functions.values()].filter((f) => f.name === fnName);

            for (const fn of matches) {
              for (const g of grantees) {
                if (isGrant) {
                  fn.executeRoles.add(g);
                  fn.explicitExecuteRoles.add(g);
                } else {
                  fn.executeRoles.delete(g);
                  fn.explicitExecuteRoles.delete(g);
                }
              }
            }
          }
        }
      }
      continue;
    }

    if (stmtType === "AlterDefaultPrivilegesStmt") {
      const action = node.action;
      if (action?.objtype === "OBJECT_FUNCTION" && action.is_grant !== true) {
        const grantees = normalizeRoles(action.grantees);
        const privs = (action.privileges || []).map((p) => normalizeId(p?.AccessPriv?.priv_name));
        if ((privs.length === 0 || privs.includes("execute")) && grantees.includes("public")) {
          const schemas = [];
          for (const opt of node.options || []) {
            if (normalizeId(opt?.DefElem?.defname) === "schemas") {
              for (const item of opt.DefElem?.arg?.List?.items || []) {
                if (item?.String?.sval) schemas.push(normalizeId(item.String.sval));
              }
            }
          }
          if (schemas.length === 0) schemas.push("public");
          for (const s of schemas) defaultRevokedFunctionSchemas.add(s);
        }
      }
      continue;
    }

    if (stmtType === "DropStmt") {
      if (node.removeType === "OBJECT_TABLE") {
        for (const obj of node.objects || []) {
          const tableName = normalizeNameList(obj?.List?.items);
          tables.delete(tableName);
          for (const [k, pol] of policies.entries()) {
            if (pol.tableName === tableName) policies.delete(k);
          }
        }
      } else if (node.removeType === "OBJECT_POLICY") {
        for (const obj of node.objects || []) {
          const parts = (obj?.List?.items || [])
            .map((i) => normalizeId(i?.String?.sval))
            .filter(Boolean);
          if (parts.length === 3) {
            policies.delete(policyKey(`${parts[0]}.${parts[1]}`, parts[2]));
          } else if (parts.length === 2) {
            policies.delete(policyKey(`public.${parts[0]}`, parts[1]));
          }
        }
      } else if (node.removeType === "OBJECT_FUNCTION") {
        for (const obj of node.objects || []) {
          const owa = obj?.ObjectWithArgs;
          if (!owa) continue;
          const fnName = normalizeNameList(owa.objname);
          const [schema, fnShort] = fnName.split(".");
          if (Array.isArray(owa.objargs)) {
            const argTypes = owa.objargs.map((a) =>
              (a?.TypeName?.names || []).map((n) => n?.String?.sval?.toLowerCase()).filter(Boolean).join(".")
            );
            functions.delete(functionSignatureKey(schema, fnShort, argTypes));
          } else {
            for (const [k, fn] of functions.entries()) {
              if (fn.name === fnName) functions.delete(k);
            }
          }
        }
      } else if (node.removeType === "OBJECT_VIEW") {
        for (const obj of node.objects || []) {
          const viewName = normalizeNameList(obj?.List?.items);
          views.delete(viewName);
        }
      }
      continue;
    }

    if (stmtType === "RenameStmt") {
      if (node.renameType === "OBJECT_POLICY") {
        const tableName = normalizeTableRef(node.relation);
        const oldKey = policyKey(tableName, node.subname);
        const pol = policies.get(oldKey);
        if (pol) {
          policies.delete(oldKey);
          pol.policyName = normalizeId(node.newname);
          pol.rawPolicyName = node.newname;
          policies.set(policyKey(tableName, pol.policyName), pol);
        }
      } else if (node.renameType === "OBJECT_TABLE") {
        const oldName = normalizeTableRef(node.relation);
        const schema = oldName.split(".")[0] || "public";
        const newName = `${schema}.${normalizeId(node.newname)}`;
        const tbl = tables.get(oldName);
        if (tbl) {
          tables.delete(oldName);
          tbl.name = newName;
          tables.set(newName, tbl);
          for (const [k, pol] of [...policies.entries()]) {
            if (pol.tableName === oldName) {
              policies.delete(k);
              pol.tableName = newName;
              policies.set(policyKey(newName, pol.policyName), pol);
            }
          }
        }
      }
      continue;
    }

    if (stmtType === "InsertStmt") {
      const rel = normalizeTableRef(node.relation);
      if (rel === "storage.buckets") {
        const cols = (node.cols || []).map((c) => normalizeId(c?.ResTarget?.name));
        const idIdx = cols.indexOf("id");
        const nameIdx = cols.indexOf("name");
        const pubIdx = cols.indexOf("public");
        const valuesLists = node.selectStmt?.SelectStmt?.valuesLists || [];
        for (const row of valuesLists) {
          const items = row?.List?.items || [];
          const id = extractLiteralString(items[idIdx >= 0 ? idIdx : nameIdx]);
          const isPublic = pubIdx >= 0 ? extractLiteralBool(items[pubIdx]) : null;
          if (id) {
            buckets.set(id.toLowerCase(), {
              id,
              isPublic: isPublic === null ? null : Boolean(isPublic),
              file,
              line,
            });
          }
        }
      }
      continue;
    }

    if (stmtType === "UpdateStmt") {
      const rel = normalizeTableRef(node.relation);
      if (rel === "storage.buckets") {
        let updatedPublic = null;
        for (const target of node.targetList || []) {
          if (normalizeId(target?.ResTarget?.name) === "public") {
            updatedPublic = extractLiteralBool(target?.ResTarget?.val);
          }
        }
        if (updatedPublic !== null) {
          const whereStr = text || "";
          const idMatch = whereStr.match(/\b(?:id|name)\s*=\s*'([^']+)'/i);
          if (idMatch) {
            const bId = idMatch[1].toLowerCase();
            const existing = buckets.get(bId) || { id: idMatch[1], isPublic: false, file, line };
            existing.isPublic = updatedPublic;
            existing.file = file;
            existing.line = line;
            buckets.set(bId, existing);
          }
        }
      }
      continue;
    }

    if (stmtType === "DoStmt") {
      const doBody = (node.args || [])
        .map((a) => a?.DefElem?.arg?.String?.sval || "")
        .join("\n");
      if (/\b(POLICY|ROW LEVEL SECURITY|SECURITY DEFINER|GRANT|REVOKE|CREATE\s+TABLE|CREATE\s+VIEW)\b/i.test(doBody)) {
        unsupported.push({
          type: "DYNAMIC_DO_BLOCK",
          file,
          line,
          reason: redactSecret("Dynamic DO $$ block contains security/DDL keywords that cannot be statically resolved"),
          snippet: sanitizeSnippet(doBody, 120),
        });
      }
      continue;
    }

    if (stmtType === "RuleStmt") {
      unsupported.push({
        type: "CREATE_RULE",
        file,
        line,
        reason: redactSecret("PostgreSQL CREATE RULE rewrite semantics are outside static RLS analysis"),
        snippet: sanitizeSnippet(text || "", 120),
      });
    }
  }

  // Inter-procedural pass: propagate hasAuthGuard when a function calls another tracked auth-checking function
  let propagated = true;
  while (propagated) {
    propagated = false;
    const guardedFns = [...functions.values()].filter((f) => f.hasAuthGuard);
    if (guardedFns.length === 0) break;
    for (const fn of functions.values()) {
      if (fn.hasAuthGuard || !fn.bodyText) continue;
      const lowerBody = fn.bodyText.toLowerCase();
      for (const g of guardedFns) {
        const shortName = g.name.split(".")[1] || g.name;
        const escFull = g.name.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
        const escShort = shortName.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
        const callRe = new RegExp(`(?:\\b${escFull}|\\b${escShort})\\s*\\(`);
        if (callRe.test(lowerBody)) {
          fn.hasAuthGuard = true;
          propagated = true;
          break;
        }
      }
    }
  }

  return {
    exposedSchemas,
    tables,
    policies,
    functions,
    views,
    buckets,
    unsupported,
  };
}
