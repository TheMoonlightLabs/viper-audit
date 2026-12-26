/**
 * Defensive static security rules for viper-audit (SEC001-SEC011).
 */

const JS_EXTS = new Set([".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx"]);
const PY_EXTS = new Set([".py"]);
const HTML_EXTS = new Set([".html", ".htm"]);
const ALL_CODE = new Set([...JS_EXTS, ...PY_EXTS, ...HTML_EXTS]);

export const RULES = [
  {
    id: "SEC001",
    severity: "critical",
    category: "command-injection",
    title: "Shell command execution sink",
    remediation: "Avoid shell interpolation; use execFile/spawn with an argument array and shell: false.",
    extensions: new Set([...JS_EXTS, ...PY_EXTS]),
    lineRegex: /\b(?:execSync|exec)\s*\(|shell\s*:\s*true|\bos\.system\s*\(|subprocess\.\w+\([^)]*shell\s*=\s*True/,
  },
  {
    id: "SEC002",
    severity: "critical",
    category: "code-injection",
    title: "Dynamic code evaluation sink",
    remediation: "Remove eval(), new Function(), and vm.runInNewContext() on untrusted input.",
    extensions: JS_EXTS,
    lineRegex: /\beval\s*\(|new\s+Function\s*\(|vm\.runInNewContext\s*\(/,
  },
  {
    id: "SEC003",
    severity: "high",
    category: "dom-xss",
    title: "Unescaped DOM HTML sink",
    remediation: "Use textContent or createElement() instead of innerHTML/outerHTML/document.write.",
    extensions: new Set([...JS_EXTS, ...HTML_EXTS]),
    lineRegex: /\.innerHTML\s*=|\.outerHTML\s*=|\bdocument\.write\s*\(|dangerouslySetInnerHTML/,
  },
  {
    id: "SEC004",
    severity: "high",
    category: "sql-injection",
    title: "Potential SQL string interpolation",
    remediation: "Use parameterized queries/placeholders instead of template literals or string concatenation.",
    extensions: new Set([...JS_EXTS, ...PY_EXTS]),
    lineRegex: /\.(?:query|execute|prepare)\s*\(\s*(?:`[^`]*\$\{|["'][^"']*["']\s*\+|f["'][^"']*\{)/,
  },
  {
    id: "SEC005",
    severity: "high",
    category: "hardcoded-secret",
    title: "Potential hardcoded secret or private key",
    remediation: "Move secrets to environment variables or a secret manager; rotate any exposed key.",
    extensions: ALL_CODE,
    lineRegex: /(?:ghp_[A-Za-z0-9]{20,}|gho_[A-Za-z0-9]{20,}|AKIA[0-9A-Z]{16}|-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----)/,
  },
  {
    id: "SEC006",
    severity: "medium",
    category: "prototype-pollution",
    title: "Prototype-chain access or mutation",
    remediation: "Guard property lookups with Object.hasOwn() and reject __proto__/constructor/prototype keys.",
    extensions: JS_EXTS,
    lineRegex: /__proto__|constructor\s*\.\s*prototype/,
  },
  {
    id: "SEC007",
    severity: "medium",
    category: "weak-crypto",
    title: "Weak hash or non-CSPRNG for security-sensitive value",
    remediation: "Use crypto.randomBytes()/crypto.getRandomValues() and SHA-256+ or Argon2.",
    extensions: new Set([...JS_EXTS, ...PY_EXTS]),
    lineRegex: /createHash\s*\(\s*['"](?:md5|sha1)['"]\s*\)|Math\.random\s*\(\s*\).*(?:token|secret|nonce|key|session)|(?:token|secret|nonce|key|session).*Math\.random\s*\(\s*\)/i,
  },
  {
    id: "SEC008",
    severity: "medium",
    category: "cors-misconfig",
    title: "CORS wildcard combined with credentials",
    remediation: "Never combine Access-Control-Allow-Origin: * with Access-Control-Allow-Credentials: true.",
    extensions: new Set([...JS_EXTS, ...PY_EXTS]),
    fileCheck(content) {
      const hasWildcard = /Access-Control-Allow-Origin['"]?\s*[:=]\s*['"]\*['"]/i.test(content);
      const hasCreds = /Access-Control-Allow-Credentials['"]?\s*[:=]\s*['"]?true['"]?/i.test(content);
      return hasWildcard && hasCreds ? [{ line: 1, snippet: "Access-Control-Allow-Origin: * + Access-Control-Allow-Credentials: true" }] : [];
    },
  },
  {
    id: "SEC009",
    severity: "medium",
    category: "unbounded-body",
    title: "Request body read without Content-Length or byte cap",
    remediation: "Check Content-Length and enforce a streaming byte limit before buffering request.text()/json().",
    extensions: JS_EXTS,
    fileCheck(content) {
      const m = content.match(/\bawait\s+(?:req|request)\.(?:text|json)\s*\(\s*\)/);
      if (!m) return [];
      const hasBound = /content-length|max_?body|maxBytes|getReader\s*\(/i.test(content);
      if (hasBound) return [];
      const line = content.slice(0, m.index).split("\n").length;
      return [{ line, snippet: m[0] }];
    },
  },
  {
    id: "SEC010",
    severity: "low",
    category: "redos",
    title: "Dynamic RegExp construction",
    remediation: "Validate or bound dynamic regex patterns and input lengths to prevent ReDoS.",
    extensions: JS_EXTS,
    lineRegex: /new\s+RegExp\s*\(\s*(?!['"`][^'"`]*['"`]\s*[,)])/,
  },
  {
    id: "SEC011",
    severity: "low",
    category: "missing-timeout",
    title: "Upstream fetch() without AbortSignal timeout",
    remediation: "Pass { signal: AbortSignal.timeout(ms) } to outbound fetch() calls.",
    extensions: JS_EXTS,
    fileCheck(content) {
      const m = content.match(/\bfetch\s*\(\s*['"`]https?:\/\//);
      if (!m) return [];
      if (/AbortSignal|AbortController|signal\s*:/.test(content)) return [];
      const line = content.slice(0, m.index).split("\n").length;
      return [{ line, snippet: m[0] }];
    },
  },
  {
    id: "SEC012",
    severity: "medium",
    category: "type-confusion",
    title: "Python isinstance(..., (int, float)) accepts bool",
    remediation: "Guard numeric checks with `not isinstance(x, bool)` since `bool` subclasses `int` in Python.",
    extensions: PY_EXTS,
    lineRegex: /isinstance\s*\([^,]+,\s*\(\s*(?:int\s*,\s*float|float\s*,\s*int)\s*\)\s*\)/,
  },
  {
    id: "SEC013",
    severity: "medium",
    category: "permission-loss",
    title: "mkstemp() + os.replace() without preserving file mode",
    remediation: "Copy original file permissions with os.chmod(tmp, stat.S_IMODE(path.stat().st_mode)) before os.replace().",
    extensions: PY_EXTS,
    fileCheck(content) {
      const m = content.match(/tempfile\.mkstemp\s*\(/);
      if (!m || !/os\.replace\s*\(/.test(content) || /os\.chmod\s*\(/.test(content)) return [];
      const line = content.slice(0, m.index).split("\n").length;
      return [{ line, snippet: m[0] }];
    },
  },
];
