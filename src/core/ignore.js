import fs from "node:fs";
import path from "node:path";

/**
 * Converts a simple gitignore/glob pattern into a safe RegExp for POSIX relative paths.
 */
function globToRegex(pattern) {
  const clean = pattern.replace(/\\/g, "/").replace(/^\.\//, "").trim();
  let regexStr = "";
  let i = 0;
  while (i < clean.length) {
    const ch = clean[i];
    const next = clean[i + 1];
    if (ch === "*" && next === "*") {
      if (clean[i + 2] === "/") {
        regexStr += "(?:.*/)?";
        i += 3;
      } else {
        regexStr += ".*";
        i += 2;
      }
      continue;
    }
    if (ch === "*") {
      regexStr += "[^/]*";
      i += 1;
      continue;
    }
    if (ch === "?") {
      regexStr += "[^/]";
      i += 1;
      continue;
    }
    if ("/[].+^${}()|\\".includes(ch)) {
      regexStr += `\\${ch}`;
    } else {
      regexStr += ch;
    }
    i += 1;
  }
  // If pattern has no slash and isn't already wildcard-prefixed, match basename or full relative path
  if (!clean.includes("/")) {
    return new RegExp(`^(?:.*/)?${regexStr}(?:/.*)?$`, "i");
  }
  return new RegExp(`^${regexStr}(?:/.*)?$`, "i");
}

/**
 * Loads `.rlsproofignore` rules if present.
 * Supported entries:
 *  - `# comment`
 *  - path glob (e.g. `supabase/seed.sql`, `tests/**`, `*.test.ts`)
 *  - rule-scoped ignore: `rule:<RULE_ID>:<pathOrObjectGlob>`
 */
export function loadIgnoreConfig(rootDir, customIgnoreFile = null, disabled = false) {
  const empty = {
    pathPatterns: [],
    rulePatterns: [],
    isPathIgnored: () => false,
    isFindingIgnored: () => false,
  };
  if (disabled) return empty;

  const ignorePath = customIgnoreFile
    ? path.resolve(customIgnoreFile)
    : path.join(rootDir, ".rlsproofignore");

  if (!fs.existsSync(ignorePath) || !fs.statSync(ignorePath).isFile()) {
    return empty;
  }

  const lines = fs.readFileSync(ignorePath, "utf8").split(/\r?\n/);
  const pathPatterns = [];
  const rulePatterns = [];

  for (const rawLine of lines) {
    const line = rawLine.trim();
    if (!line || line.startsWith("#")) continue;

    if (line.toLowerCase().startsWith("rule:")) {
      const rest = line.slice(5);
      const colonIdx = rest.indexOf(":");
      if (colonIdx !== -1) {
        const ruleId = rest.slice(0, colonIdx).trim().toUpperCase();
        const targetGlob = rest.slice(colonIdx + 1).trim();
        if (ruleId && targetGlob) {
          rulePatterns.push({
            ruleId,
            raw: line,
            regex: globToRegex(targetGlob),
          });
        }
      } else {
        const ruleId = rest.trim().toUpperCase();
        if (ruleId) {
          rulePatterns.push({ ruleId, raw: line, regex: /^.*$/ });
        }
      }
      continue;
    }

    pathPatterns.push({
      raw: line,
      regex: globToRegex(line),
    });
  }

  function isPathIgnored(relPosixPath) {
    const normalized = String(relPosixPath || "").replace(/\\/g, "/").replace(/^\.\//, "");
    return pathPatterns.some((p) => p.regex.test(normalized));
  }

  function isFindingIgnored(finding) {
    const fileNorm = String(finding.file || "").replace(/\\/g, "/");
    if (isPathIgnored(fileNorm)) return true;

    for (const rp of rulePatterns) {
      if (rp.ruleId !== "*" && rp.ruleId !== finding.ruleId) continue;
      if (rp.regex.test(fileNorm) || rp.regex.test(String(finding.object || ""))) {
        return true;
      }
    }
    return false;
  }

  return {
    ignorePath,
    pathPatterns,
    rulePatterns,
    isPathIgnored,
    isFindingIgnored,
  };
}

/**
 * Checks whether a finding has an inline `rlsproof-ignore <RULE_ID>` comment
 * on the finding line or the line immediately preceding it.
 */
export function hasInlineSuppression(fileText, lineNumber, ruleId) {
  if (!fileText || !lineNumber || lineNumber < 1) return false;
  const lines = fileText.split(/\r?\n/);
  const candidateIndexes = [lineNumber - 1, lineNumber - 2].filter(
    (idx) => idx >= 0 && idx < lines.length
  );
  for (const idx of candidateIndexes) {
    const match = lines[idx].match(/(?:--|\/\/|#)\s*rlsproof-ignore(?:-next-line)?\s*:?\s*([A-Z0-9_,\s*]+)/i);
    if (!match) continue;
    const tokens = match[1]
      .split(/[\s,]+/)
      .map((t) => t.trim().toUpperCase())
      .filter(Boolean);
    if (tokens.includes("*") || tokens.includes("ALL") || tokens.includes(ruleId.toUpperCase())) {
      return true;
    }
  }
  return false;
}

export function loadBaseline(baselinePath) {
  const abs = path.resolve(baselinePath);
  if (!fs.existsSync(abs)) {
    throw new Error(`Baseline file not found: ${abs}`);
  }
  const raw = JSON.parse(fs.readFileSync(abs, "utf8"));
  const list = Array.isArray(raw?.fingerprints) ? raw.fingerprints : [];
  return new Set(list.map((fp) => String(fp)));
}

export function writeBaseline(baselinePath, findings) {
  const abs = path.resolve(baselinePath);
  fs.mkdirSync(path.dirname(abs), { recursive: true });
  const fingerprints = [...new Set(findings.map((f) => f.fingerprint))].sort();
  const payload = {
    tool: "rlsproof",
    version: 1,
    generatedAt: new Date().toISOString(),
    fingerprints,
  };
  fs.writeFileSync(abs, `${JSON.stringify(payload, null, 2)}\n`, "utf8");
  return abs;
}

export function filterFindingsByBaseline(findings, baselineSet) {
  if (!baselineSet || baselineSet.size === 0) {
    return { activeFindings: findings, baselinedCount: 0 };
  }
  const activeFindings = [];
  let baselinedCount = 0;
  for (const f of findings) {
    if (baselineSet.has(f.fingerprint)) {
      baselinedCount += 1;
    } else {
      activeFindings.push(f);
    }
  }
  return { activeFindings, baselinedCount };
}
