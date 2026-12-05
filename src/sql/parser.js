import fs from "node:fs";
import path from "node:path";
import * as libpg from "libpg-query";
import { redactSecret, sanitizeSnippet, toPosixRelPath } from "../core/findings.js";

let moduleReadyPromise = null;

export async function ensureSqlParserReady() {
  if (!moduleReadyPromise) {
    moduleReadyPromise = libpg.loadModule();
  }
  await moduleReadyPromise;
}

/**
 * Discovers ordered SQL migration files for a file or repository directory.
 * @param {string} targetPath
 * @returns {{ mode: string, rootDir: string, files: string[] }}
 */
export function discoverSqlFiles(targetPath) {
  const abs = path.resolve(targetPath);
  const stat = fs.statSync(abs);

  if (stat.isFile()) {
    return {
      mode: abs.toLowerCase().endsWith(".sql") ? "single-file" : "none",
      rootDir: path.dirname(abs),
      files: abs.toLowerCase().endsWith(".sql") ? [abs] : [],
    };
  }

  const collectSortedSql = (dir) => {
    if (!fs.existsSync(dir)) return [];
    const entries = fs.readdirSync(dir, { withFileTypes: true });
    const out = [];
    for (const entry of entries) {
      const full = path.join(dir, entry.name);
      if (entry.isDirectory()) {
        // Recurse into subdirectories if migrations are organized in nested folders
        out.push(...collectSortedSql(full));
      } else if (entry.isFile() && entry.name.toLowerCase().endsWith(".sql")) {
        out.push(full);
      }
    }
    return out.sort((a, b) =>
      a.replace(/\\/g, "/").localeCompare(b.replace(/\\/g, "/"))
    );
  };

  const supabaseMigrations = path.join(abs, "supabase", "migrations");
  if (fs.existsSync(supabaseMigrations) && fs.statSync(supabaseMigrations).isDirectory()) {
    const files = collectSortedSql(supabaseMigrations);
    if (files.length > 0) {
      return { mode: "supabase/migrations", rootDir: abs, files };
    }
  }

  const supabaseSchemas = path.join(abs, "supabase", "schemas");
  if (fs.existsSync(supabaseSchemas) && fs.statSync(supabaseSchemas).isDirectory()) {
    const files = collectSortedSql(supabaseSchemas);
    if (files.length > 0) {
      return { mode: "supabase/schemas", rootDir: abs, files };
    }
  }

  // Fallback for standalone SQL fixture folders or custom directories containing direct .sql files
  const directSql = fs
    .readdirSync(abs, { withFileTypes: true })
    .filter((e) => e.isFile() && e.name.toLowerCase().endsWith(".sql"))
    .map((e) => path.join(abs, e.name))
    .sort((a, b) => a.localeCompare(b));

  if (directSql.length > 0) {
    return { mode: "directory-sql", rootDir: abs, files: directSql };
  }

  // Also check top-level migrations/ directory if neither supabase/* nor direct .sql exists
  const plainMigrations = path.join(abs, "migrations");
  if (fs.existsSync(plainMigrations) && fs.statSync(plainMigrations).isDirectory()) {
    const files = collectSortedSql(plainMigrations);
    if (files.length > 0) {
      return { mode: "migrations", rootDir: abs, files };
    }
  }

  return { mode: "none", rootDir: abs, files: [] };
}

/**
 * Builds an index of UTF-8 byte offsets where each line starts, allowing exact
 * O(log N) mapping from PostgreSQL byte offsets to 1-based line numbers.
 */
function buildLineByteOffsets(buf) {
  const starts = [0];
  for (let i = 0; i < buf.length; i++) {
    if (buf[i] === 0x0a) {
      starts.push(i + 1);
    }
  }
  return starts;
}

export function byteOffsetToLine(lineStarts, byteOffset) {
  const offset = Math.max(0, byteOffset || 0);
  let lo = 0;
  let hi = lineStarts.length - 1;
  while (lo <= hi) {
    const mid = (lo + hi) >> 1;
    if (lineStarts[mid] <= offset) {
      lo = mid + 1;
    } else {
      hi = mid - 1;
    }
  }
  return Math.max(1, hi + 1);
}

/**
 * Strips psql backslash meta-commands outside quotes/comments, preserving line numbers
 * and recording each stripped command as an explicit UNSUPPORTED notice.
 */
function stripPsqlMetaCommands(sqlText, relFile) {
  const lines = sqlText.split(/\r?\n/);
  const unsupported = [];
  const cleanedLines = [];
  let inDollarTag = null;
  let inBlockComment = 0;

  for (let idx = 0; idx < lines.length; idx++) {
    const line = lines[idx];
    const trimmed = line.trimStart();

    if (!inDollarTag && inBlockComment === 0 && /^\\/.test(trimmed)) {
      unsupported.push({
        type: "PSQL_META_COMMAND",
        file: relFile,
        line: idx + 1,
        reason: redactSecret("psql meta-command is outside PostgreSQL SQL grammar and was skipped"),
        snippet: sanitizeSnippet(trimmed, 120),
      });
      cleanedLines.push("");
      continue;
    }

    // Track multiline block comments and dollar-quoted blocks conservatively
    let i = 0;
    while (i < line.length) {
      const ch = line[i];
      const next = line[i + 1] || "";

      if (inBlockComment > 0) {
        if (ch === "/" && next === "*") {
          inBlockComment += 1;
          i += 2;
        } else if (ch === "*" && next === "/") {
          inBlockComment -= 1;
          i += 2;
        } else {
          i += 1;
        }
        continue;
      }

      if (inDollarTag) {
        if (line.startsWith(inDollarTag, i)) {
          i += inDollarTag.length;
          inDollarTag = null;
        } else {
          i += 1;
        }
        continue;
      }

      if (ch === "-" && next === "-") {
        break;
      }
      if (ch === "/" && next === "*") {
        inBlockComment += 1;
        i += 2;
        continue;
      }
      if (ch === "'") {
        i += 1;
        while (i < line.length) {
          if (line[i] === "'" && line[i + 1] === "'") {
            i += 2;
          } else if (line[i] === "'") {
            i += 1;
            break;
          } else {
            i += 1;
          }
        }
        continue;
      }
      if (ch === '"') {
        i += 1;
        while (i < line.length) {
          if (line[i] === '"' && line[i + 1] === '"') {
            i += 2;
          } else if (line[i] === '"') {
            i += 1;
            break;
          } else {
            i += 1;
          }
        }
        continue;
      }
      if (ch === "$") {
        const tagMatch = line.slice(i).match(/^\$([A-Za-z_][A-Za-z0-9_]*)?\$/);
        if (tagMatch) {
          inDollarTag = tagMatch[0];
          i += inDollarTag.length;
          continue;
        }
      }
      i += 1;
    }

    cleanedLines.push(line);
  }

  return {
    cleanedSql: cleanedLines.join("\n"),
    unsupported,
  };
}

/**
 * Splits SQL text into individual statements while respecting quotes, comments,
 * and dollar-quoted function bodies. Used as fallback when a whole migration fails
 * to parse so valid statements in the same file are still recovered.
 */
export function splitSqlStatementsWithLines(sqlText) {
  const statements = [];
  const n = sqlText.length;
  let start = 0;
  let i = 0;
  let line = 1;
  let stmtLine = 1;

  function pushSlice(endIdx) {
    const rawSlice = sqlText.slice(start, endIdx);
    const trimmed = rawSlice.trim();
    if (trimmed) {
      const firstNonWs = rawSlice.search(/\S/);
      const leading = firstNonWs > 0 ? rawSlice.slice(0, firstNonWs) : "";
      const leadingLines = (leading.match(/\n/g) || []).length;
      statements.push({
        text: trimmed,
        line: stmtLine + leadingLines,
      });
    }
    start = endIdx + 1;
    stmtLine = line;
  }

  while (i < n) {
    const ch = sqlText[i];
    const next = sqlText[i + 1] || "";

    if (ch === "\n") {
      line += 1;
      i += 1;
      continue;
    }

    if (ch === "-" && next === "-") {
      while (i < n && sqlText[i] !== "\n") i += 1;
      continue;
    }

    if (ch === "/" && next === "*") {
      let depth = 1;
      i += 2;
      while (i < n && depth > 0) {
        if (sqlText[i] === "\n") line += 1;
        if (sqlText[i] === "/" && sqlText[i + 1] === "*") {
          depth += 1;
          i += 2;
        } else if (sqlText[i] === "*" && sqlText[i + 1] === "/") {
          depth -= 1;
          i += 2;
        } else {
          i += 1;
        }
      }
      continue;
    }

    if (ch === "'") {
      i += 1;
      while (i < n) {
        if (sqlText[i] === "\n") line += 1;
        if (sqlText[i] === "'" && sqlText[i + 1] === "'") {
          i += 2;
        } else if (sqlText[i] === "'") {
          i += 1;
          break;
        } else {
          i += 1;
        }
      }
      continue;
    }

    if (ch === '"') {
      i += 1;
      while (i < n) {
        if (sqlText[i] === "\n") line += 1;
        if (sqlText[i] === '"' && sqlText[i + 1] === '"') {
          i += 2;
        } else if (sqlText[i] === '"') {
          i += 1;
          break;
        } else {
          i += 1;
        }
      }
      continue;
    }

    if (ch === "$") {
      const tagMatch = sqlText.slice(i).match(/^\$([A-Za-z_][A-Za-z0-9_]*)?\$/);
      if (tagMatch) {
        const tag = tagMatch[0];
        const endIdx = sqlText.indexOf(tag, i + tag.length);
        if (endIdx !== -1) {
          const inner = sqlText.slice(i, endIdx + tag.length);
          line += (inner.match(/\n/g) || []).length;
          i = endIdx + tag.length;
          continue;
        }
      }
    }

    if (ch === ";") {
      pushSlice(i);
      i += 1;
      continue;
    }

    i += 1;
  }

  if (start < n) {
    pushSlice(n);
  }

  return statements;
}

function isCommentOnlySql(text) {
  const withoutLineComments = text.replace(/--[^\r\n]*/g, "");
  const withoutBlockComments = withoutLineComments.replace(/\/\*[\s\S]*?\*\//g, "");
  return withoutBlockComments.trim().length === 0;
}

function extractRawSlice(buf, stmtLocation, stmtLen, nextStmtLocation) {
  const start = Math.max(0, stmtLocation || 0);
  if (typeof stmtLen === "number" && stmtLen > 0) {
    return buf.subarray(start, Math.min(buf.length, start + stmtLen)).toString("utf8").trim();
  }
  const end =
    typeof nextStmtLocation === "number" && nextStmtLocation > start
      ? Math.min(buf.length, nextStmtLocation)
      : buf.length;
  return buf.subarray(start, end).toString("utf8").trim();
}

/**
 * Parses an ordered list of SQL files using libpg-query@18.3.0 with resilient
 * per-statement fallback and explicit UNSUPPORTED tracking.
 */
export async function parseMigrationFiles(files, rootDir) {
  await ensureSqlParserReady();

  const parsedStatements = [];
  const unsupported = [];
  const fileTexts = new Map();
  const parseStats = {
    filesTotal: files.length,
    filesParsedCleanly: 0,
    statementsTotal: 0,
    statementsParsed: 0,
    statementsFailed: 0,
  };

  for (const filePath of files) {
    const relFile = toPosixRelPath(rootDir, filePath);
    let rawText = fs.readFileSync(filePath, "utf8");
    if (rawText.charCodeAt(0) === 0xfeff) {
      rawText = rawText.slice(1);
    }
    fileTexts.set(relFile, rawText);

    if (!rawText.trim() || isCommentOnlySql(rawText)) {
      parseStats.filesParsedCleanly += 1;
      continue;
    }

    const { cleanedSql, unsupported: psqlUnsupported } = stripPsqlMetaCommands(rawText, relFile);
    unsupported.push(...psqlUnsupported);

    if (!cleanedSql.trim() || isCommentOnlySql(cleanedSql)) {
      parseStats.filesParsedCleanly += psqlUnsupported.length === 0 ? 1 : 0;
      continue;
    }

    try {
      const tree = libpg.parseSync(cleanedSql);
      const stmts = tree?.stmts || [];
      const buf = Buffer.from(cleanedSql, "utf8");
      const lineStarts = buildLineByteOffsets(buf);

      for (let i = 0; i < stmts.length; i++) {
        const rawStmt = stmts[i];
        if (!rawStmt?.stmt) continue;
        const stmtLoc = rawStmt.stmt_location || 0;
        const nextLoc = i + 1 < stmts.length ? stmts[i + 1].stmt_location : undefined;
        const line = byteOffsetToLine(lineStarts, stmtLoc);
        const text = extractRawSlice(buf, stmtLoc, rawStmt.stmt_len, nextLoc);
        const stmtType = Object.keys(rawStmt.stmt)[0];

        parseStats.statementsTotal += 1;
        parseStats.statementsParsed += 1;
        parsedStatements.push({
          file: relFile,
          line,
          stmtType,
          node: rawStmt.stmt[stmtType],
          text,
        });
      }
      if (psqlUnsupported.length === 0) {
        parseStats.filesParsedCleanly += 1;
      }
    } catch {
      // Fallback: split statements and parse individually so one bad statement doesn't drop the file.
      const slices = splitSqlStatementsWithLines(cleanedSql);
      let fileFailures = psqlUnsupported.length;

      for (const slice of slices) {
        if (!slice.text || isCommentOnlySql(slice.text)) continue;
        parseStats.statementsTotal += 1;
        try {
          const singleTree = libpg.parseSync(slice.text);
          const singleStmts = singleTree?.stmts || [];
          for (const s of singleStmts) {
            if (!s?.stmt) continue;
            const stmtType = Object.keys(s.stmt)[0];
            parseStats.statementsParsed += 1;
            parsedStatements.push({
              file: relFile,
              line: slice.line,
              stmtType,
              node: s.stmt[stmtType],
              text: slice.text,
            });
          }
        } catch (stmtErr) {
          parseStats.statementsFailed += 1;
          fileFailures += 1;
          unsupported.push({
            type: "PARSE_ERROR",
            file: relFile,
            line: slice.line,
            reason: redactSecret(stmtErr?.message || "libpg-query failed to parse statement"),
            snippet: sanitizeSnippet(slice.text, 120),
          });
        }
      }
      if (fileFailures === 0) {
        parseStats.filesParsedCleanly += 1;
      }
    }
  }

  return {
    parsedStatements,
    unsupported,
    parseStats,
    fileTexts,
  };
}
