import fs from "node:fs";
import path from "node:path";
import { RULES } from "./rules.mjs";

const SKIP_DIRS = new Set([".git", "node_modules", "__pycache__", "dist", "build", ".venv", "venv"]);
const MAX_FILE_BYTES = 512 * 1024;
const MAX_DEPTH = 32;
const MAX_FILES = 5000;
const SEVERITY_ORDER = { critical: 4, high: 3, medium: 2, low: 1 };
export const VALID_LEVELS = ["critical", "high", "medium", "low"];

function collectFiles(rootDir, currentDir = rootDir, out = [], depth = 0) {
  if (depth > MAX_DEPTH || out.length >= MAX_FILES) return out;
  let entries;
  try {
    entries = fs.readdirSync(currentDir, { withFileTypes: true });
  } catch {
    return out;
  }
  for (const entry of entries) {
    if (out.length >= MAX_FILES) break;
    if (entry.isSymbolicLink()) continue;
    const fullPath = path.join(currentDir, entry.name);
    if (entry.isDirectory()) {
      if (!SKIP_DIRS.has(entry.name)) {
        collectFiles(rootDir, fullPath, out, depth + 1);
      }
      continue;
    }
    if (!entry.isFile()) continue;
    const ext = path.extname(entry.name).toLowerCase();
    if (![".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx", ".py", ".html", ".htm"].includes(ext)) {
      continue;
    }
    let stat;
    try {
      stat = fs.lstatSync(fullPath);
    } catch {
      continue;
    }
    if (stat.isSymbolicLink() || stat.size > MAX_FILE_BYTES) continue;
    out.push({ fullPath, relPath: path.relative(rootDir, fullPath), ext });
  }
  return out;
}

export function scanDirectory(dirPath) {
  const resolved = path.resolve(dirPath);
  const files = collectFiles(resolved);
  const findings = [];

  for (const file of files) {
    const content = fs.readFileSync(file.fullPath, "utf8");
    const lines = content.split("\n");

    for (const rule of RULES) {
      if (!rule.extensions.has(file.ext)) continue;

      if (typeof rule.fileCheck === "function") {
        const hits = rule.fileCheck(content);
        for (const hit of hits) {
          findings.push({
            ruleId: rule.id,
            severity: rule.severity,
            category: rule.category,
            title: rule.title,
            file: file.relPath,
            line: hit.line,
            snippet: hit.snippet.trim().slice(0, 140),
            remediation: rule.remediation,
          });
        }
      } else if (rule.lineRegex) {
        for (let i = 0; i < lines.length; i++) {
          const line = lines[i];
          if (rule.lineRegex.test(line)) {
            findings.push({
              ruleId: rule.id,
              severity: rule.severity,
              category: rule.category,
              title: rule.title,
              file: file.relPath,
              line: i + 1,
              snippet: line.trim().slice(0, 140),
              remediation: rule.remediation,
            });
          }
        }
      }
    }
  }

  findings.sort((a, b) => (SEVERITY_ORDER[b.severity] - SEVERITY_ORDER[a.severity]) || a.file.localeCompare(b.file) || (a.line - b.line));

  const summary = { total: findings.length, critical: 0, high: 0, medium: 0, low: 0 };
  for (const f of findings) {
    summary[f.severity] += 1;
  }

  return {
    target: resolved,
    filesScanned: files.length,
    summary,
    findings,
  };
}

export function exceedsThreshold(summary, failOn = "medium") {
  const idx = VALID_LEVELS.indexOf(failOn);
  if (idx === -1) {
    throw new RangeError(`Invalid --fail-on level '${failOn}'; expected one of: ${VALID_LEVELS.join(", ")}`);
  }
  return VALID_LEVELS.slice(0, idx + 1).some((lvl) => summary[lvl] > 0);
}
