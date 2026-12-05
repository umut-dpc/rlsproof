import fs from "node:fs";
import path from "node:path";
import { toPosixRelPath } from "../core/findings.js";

function stripTomlComment(line) {
  let inSingle = false;
  let inDouble = false;
  for (let i = 0; i < line.length; i++) {
    const ch = line[i];
    if (ch === "'" && !inDouble) {
      inSingle = !inSingle;
    } else if (ch === '"' && !inSingle && line[i - 1] !== "\\") {
      inDouble = !inDouble;
    } else if (ch === "#" && !inSingle && !inDouble) {
      return line.slice(0, i);
    }
  }
  return line;
}

function parseTomlValue(raw) {
  const trimmed = raw.trim();
  if (trimmed === "true") return true;
  if (trimmed === "false") return false;
  if (/^-?\d+$/.test(trimmed)) return Number(trimmed);
  if (
    (trimmed.startsWith('"') && trimmed.endsWith('"')) ||
    (trimmed.startsWith("'") && trimmed.endsWith("'"))
  ) {
    return trimmed.slice(1, -1);
  }
  if (trimmed.startsWith("[") && trimmed.endsWith("]")) {
    const inner = trimmed.slice(1, -1).trim();
    if (!inner) return [];
    return inner
      .split(",")
      .map((item) => parseTomlValue(item))
      .filter((v) => v !== "");
  }
  return trimmed;
}

/**
 * Parses `supabase/config.toml` (when present) to extract API schemas/enabled state
 * and per-function `verify_jwt` flags with accurate 1-based line numbers.
 */
export function parseSupabaseConfigToml(rootDir) {
  const candidates = [
    path.join(rootDir, "supabase", "config.toml"),
    path.join(rootDir, "config.toml"),
  ];
  const configPath = candidates.find((p) => fs.existsSync(p) && fs.statSync(p).isFile());
  if (!configPath) {
    return {
      found: false,
      file: null,
      api: { enabled: true, schemas: ["public"] },
      functions: new Map(),
    };
  }

  const relFile = toPosixRelPath(rootDir, configPath);
  const rawText = fs.readFileSync(configPath, "utf8");
  const lines = rawText.split(/\r?\n/);

  const result = {
    found: true,
    file: relFile,
    rawText,
    api: { enabled: true, schemas: ["public"], line: 1 },
    functions: new Map(),
  };

  let currentSection = "";
  let pendingKey = null;
  let pendingVal = "";
  let pendingLine = 1;

  function applyKeyValue(section, key, val, lineNum) {
    if (section === "api") {
      if (key === "enabled" && typeof val === "boolean") {
        result.api.enabled = val;
        result.api.line = lineNum;
      } else if (key === "schemas" && Array.isArray(val) && val.length > 0) {
        result.api.schemas = val.map((s) => String(s).toLowerCase());
      }
    } else if (section.startsWith("functions.")) {
      const fnName = section.slice("functions.".length).replace(/^["']|["']$/g, "");
      if (!fnName) return;
      if (!result.functions.has(fnName)) {
        result.functions.set(fnName, { name: fnName, verifyJwt: true, line: lineNum });
      }
      const entry = result.functions.get(fnName);
      if (key === "verify_jwt" && typeof val === "boolean") {
        entry.verifyJwt = val;
        entry.line = lineNum;
      }
    }
  }

  for (let idx = 0; idx < lines.length; idx++) {
    const clean = stripTomlComment(lines[idx]).trim();
    if (!clean) continue;

    if (pendingKey) {
      pendingVal += ` ${clean}`;
      if (clean.includes("]")) {
        applyKeyValue(currentSection, pendingKey, parseTomlValue(pendingVal), pendingLine);
        pendingKey = null;
        pendingVal = "";
      }
      continue;
    }

    const secMatch = clean.match(/^\[([^\]]+)\]$/);
    if (secMatch) {
      currentSection = secMatch[1].trim();
      continue;
    }

    const eqIdx = clean.indexOf("=");
    if (eqIdx === -1) continue;
    const key = clean.slice(0, eqIdx).trim();
    const rawVal = clean.slice(eqIdx + 1).trim();

    if (rawVal.startsWith("[") && !rawVal.endsWith("]")) {
      pendingKey = key;
      pendingVal = rawVal;
      pendingLine = idx + 1;
      continue;
    }

    applyKeyValue(currentSection, key, parseTomlValue(rawVal), idx + 1);
  }

  return result;
}
