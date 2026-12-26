# viper-audit

Zero-dependency Node.js 22 defensive static security linter for JavaScript, TypeScript, HTML, and Python repositories.

## Rules

| Rule | Severity | Category | Description |
| --- | --- | --- | --- |
| `SEC001` | critical | command-injection | Shell command execution sinks (`exec`, `execSync`, `shell: true`, `os.system`) |
| `SEC002` | critical | code-injection | Dynamic code evaluation (`eval`, `new Function`, `vm.runInNewContext`) |
| `SEC003` | high | dom-xss | Unescaped DOM HTML sinks (`innerHTML`, `outerHTML`, `document.write`) |
| `SEC004` | high | sql-injection | String interpolation inside `.query()` / `.execute()` / `.prepare()` |
| `SEC005` | high | hardcoded-secret | Hardcoded GitHub/AWS tokens or PEM private keys |
| `SEC006` | medium | prototype-pollution | `__proto__` or `constructor.prototype` access |
| `SEC007` | medium | weak-crypto | MD5/SHA1 hashes or `Math.random()` for tokens/nonces |
| `SEC008` | medium | cors-misconfig | `Access-Control-Allow-Origin: *` with `Access-Control-Allow-Credentials: true` |
| `SEC009` | medium | unbounded-body | `request.text()` / `request.json()` without `Content-Length` or byte cap |
| `SEC010` | low | redos | Dynamic `new RegExp(...)` construction |
| `SEC011` | low | missing-timeout | Outbound `fetch("https://...")` without `AbortSignal` timeout |

## Usage

```bash
node bin/viper-audit.mjs /path/to/repo --md
node bin/viper-audit.mjs /path/to/repo --json --fail-on high
```

## Tests

```bash
npm test
```
