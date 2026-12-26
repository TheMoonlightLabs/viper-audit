export function formatJson(report) {
  return JSON.stringify(report, null, 2);
}

export function formatMarkdown(report) {
  const s = report.summary;
  const lines = [
    `# viper-audit Report`,
    ``,
    `- **Target:** \`${report.target}\``,
    `- **Files scanned:** ${report.filesScanned}`,
    `- **Findings:** ${s.total} (critical: ${s.critical}, high: ${s.high}, medium: ${s.medium}, low: ${s.low})`,
    ``,
  ];

  if (report.findings.length === 0) {
    lines.push("No static security issues detected.");
    return lines.join("\n");
  }

  lines.push("| Severity | Rule | Location | Issue |");
  lines.push("| --- | --- | --- | --- |");
  for (const f of report.findings) {
    lines.push(`| ${f.severity} | \`${f.ruleId}\` | \`${f.file}:${f.line}\` | ${f.title} |`);
  }
  lines.push("");
  for (const f of report.findings) {
    lines.push(`### ${f.ruleId} (${f.severity}) — \`${f.file}:${f.line}\``);
    lines.push(`- **Issue:** ${f.title}`);
    lines.push(`- **Snippet:** \`${f.snippet.replace(/`/g, "'")}\``);
    lines.push(`- **Remediation:** ${f.remediation}`);
    lines.push("");
  }
  return lines.join("\n");
}
