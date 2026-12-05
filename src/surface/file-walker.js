import fs from "node:fs";
import path from "node:path";
import { toPosixRelPath } from "../core/findings.js";

const SKIP_DIRS = new Set([
  ".git",
  "node_modules",
  ".next",
  ".nuxt",
  "dist",
  "build",
  ".turbo",
  ".cache",
  "coverage",
  ".vercel",
  ".netlify",
  "out",
  ".svelte-kit",
]);

const SKIP_FILES = new Set([
  "package-lock.json",
  "pnpm-lock.yaml",
  "yarn.lock",
  "bun.lockb",
  "npm-shrinkwrap.json",
]);

const ALLOWED_EXTENSIONS = new Set([
  ".js",
  ".mjs",
  ".cjs",
  ".jsx",
  ".ts",
  ".mts",
  ".cts",
  ".tsx",
  ".vue",
  ".svelte",
  ".html",
  ".toml",
  ".json",
  ".yaml",
  ".yml",
  ".sql",
  ".env",
]);

const MAX_FILE_BYTES = 1024 * 1024; // 1 MB

function isScannableFile(fileName) {
  const lower = fileName.toLowerCase();
  if (SKIP_FILES.has(lower)) return false;
  if (lower === ".env" || lower.startsWith(".env.")) return true;
  const ext = path.extname(lower);
  return ALLOWED_EXTENSIONS.has(ext);
}

/**
 * Safely collects scannable text files under a directory or single file path,
 * skipping build artifacts, lockfiles, oversized files, and .rlsproofignore paths.
 */
export function walkRepoFiles(targetPath, ignoreConfig = null) {
  const abs = path.resolve(targetPath);
  const stat = fs.statSync(abs);

  if (stat.isFile()) {
    const rootDir = path.dirname(abs);
    if (stat.size <= MAX_FILE_BYTES && isScannableFile(path.basename(abs))) {
      return { rootDir, files: [abs] };
    }
    return { rootDir, files: [] };
  }

  const files = [];

  function walk(dir) {
    const entries = fs.readdirSync(dir, { withFileTypes: true });
    for (const entry of entries) {
      if (SKIP_DIRS.has(entry.name)) continue;
      const full = path.join(dir, entry.name);
      const relPosix = toPosixRelPath(abs, full);

      if (ignoreConfig?.isPathIgnored(relPosix)) continue;

      if (entry.isDirectory()) {
        walk(full);
      } else if (entry.isFile()) {
        if (!isScannableFile(entry.name)) continue;
        try {
          const st = fs.statSync(full);
          if (st.size <= MAX_FILE_BYTES) {
            files.push(full);
          }
        } catch {
          // Skip unreadable files cleanly
        }
      }
    }
  }

  walk(abs);
  files.sort((a, b) => a.replace(/\\/g, "/").localeCompare(b.replace(/\\/g, "/")));
  return { rootDir: abs, files };
}
