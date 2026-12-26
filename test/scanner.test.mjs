import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { execFileSync } from "node:child_process";
import { scanDirectory, exceedsThreshold } from "../src/scanner.mjs";
import { formatJson, formatMarkdown } from "../src/format.mjs";

function makeTempDir(files) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "viper-audit-test-"));
  for (const [rel, content] of Object.entries(files)) {
    const full = path.join(dir, rel);
    fs.mkdirSync(path.dirname(full), { recursive: true });
    fs.writeFileSync(full, content, "utf8");
  }
  return dir;
}

test("detects vulnerable patterns across JS, HTML, and Python", () => {
  const dir = makeTempDir({
    "app.js": [
      'const out = execSync("ls " + userInput);',
      'const fn = eval(payload);',
      'db.query(`SELECT * FROM users WHERE id = ${id}`);',
      'const re = new RegExp(userPattern);',
      'const data = await request.json();',
      'await fetch("https://example.com/api");',
    ].join("\n"),
    "page.html": '<script>el.innerHTML = data.name;</script>',
    "script.py": 'import os, tempfile\nos.system("rm -rf " + arg)\nisinstance(val, (int, float))\nfd, tmp = tempfile.mkstemp()\nos.replace(tmp, dst)\n',
  });

  try {
    const report = scanDirectory(dir);
    const ids = new Set(report.findings.map((f) => f.ruleId));
    assert.equal(report.filesScanned, 3);
    assert.ok(ids.has("SEC001"), "expected SEC001");
    assert.ok(ids.has("SEC002"), "expected SEC002");
    assert.ok(ids.has("SEC003"), "expected SEC003");
    assert.ok(ids.has("SEC004"), "expected SEC004");
    assert.ok(ids.has("SEC009"), "expected SEC009");
    assert.ok(ids.has("SEC010"), "expected SEC010");
    assert.ok(ids.has("SEC011"), "expected SEC011");
    assert.ok(ids.has("SEC012"), "expected SEC012");
    assert.ok(ids.has("SEC013"), "expected SEC013");
    assert.ok(exceedsThreshold(report.summary, "high"));
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("produces zero findings on clean hardened code", () => {
  const dir = makeTempDir({
    "clean.js": [
      'const MAX_BODY_BYTES = 16384;',
      'export async function handler(request) {',
      '  const len = Number(request.headers.get("content-length") || 0);',
      '  if (len > MAX_BODY_BYTES) return new Response("Too Large", { status: 413 });',
      '  const body = await request.json();',
      '  const res = await fetch("https://api.example.com/v1", { signal: AbortSignal.timeout(5000) });',
      '  return Response.json({ ok: res.ok, body });',
      '}',
    ].join("\n"),
    "clean.html": '<script>el.textContent = data.name;</script>',
  });

  try {
    const report = scanDirectory(dir);
    assert.equal(report.findings.length, 0);
    assert.equal(exceedsThreshold(report.summary, "low"), false);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("formatters and CLI produce valid JSON and Markdown", () => {
  const dir = makeTempDir({ "bad.html": "<script>x.innerHTML = y;</script>" });
  try {
    const report = scanDirectory(dir);
    const md = formatMarkdown(report);
    assert.ok(md.includes("SEC003"));
    const parsed = JSON.parse(formatJson(report));
    assert.equal(parsed.summary.high, 1);

    assert.throws(
      () => execFileSync(process.execPath, [path.resolve("bin/viper-audit.mjs"), dir, "--json", "--fail-on", "high"]),
      (err) => err.status === 1
    );
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});
