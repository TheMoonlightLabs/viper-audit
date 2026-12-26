#!/usr/bin/env node
import { scanDirectory, exceedsThreshold, VALID_LEVELS } from "../src/scanner.mjs";
import { formatJson, formatMarkdown } from "../src/format.mjs";

const USAGE = "Usage: viper-audit <dir> [--md|--json] [--fail-on critical|high|medium|low]";
const args = process.argv.slice(2);
let target = null;
let mode = "md";
let failOn = "medium";

for (let i = 0; i < args.length; i++) {
  const a = args[i];
  if (a === "--help" || a === "-h") {
    console.log(USAGE);
    process.exit(0);
  } else if (a === "--json") {
    mode = "json";
  } else if (a === "--md") {
    mode = "md";
  } else if (a === "--fail-on") {
    if (!args[i + 1] || args[i + 1].startsWith("-")) {
      console.error(`Missing value for --fail-on\n${USAGE}`);
      process.exit(2);
    }
    failOn = args[++i];
  } else if (a.startsWith("--fail-on=")) {
    failOn = a.slice("--fail-on=".length);
  } else if (a.startsWith("-")) {
    console.error(`Unknown flag: ${a}\n${USAGE}`);
    process.exit(2);
  } else {
    if (target !== null) {
      console.error(`Unexpected extra argument: ${a}\n${USAGE}`);
      process.exit(2);
    }
    target = a;
  }
}

if (!target) {
  console.error(USAGE);
  process.exit(2);
}
if (!VALID_LEVELS.includes(failOn)) {
  console.error(`Invalid --fail-on level '${failOn}'; expected: ${VALID_LEVELS.join(", ")}`);
  process.exit(2);
}

try {
  const report = scanDirectory(target);
  console.log(mode === "json" ? formatJson(report) : formatMarkdown(report));
  process.exit(exceedsThreshold(report.summary, failOn) ? 1 : 0);
} catch (err) {
  console.error(`viper-audit error: ${err.message}`);
  process.exit(2);
}
