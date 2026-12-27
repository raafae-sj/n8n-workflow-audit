const pad = (s, n) => String(s).padEnd(n);

/** Human-readable report. */
export function formatText(results) {
  const lines = [];
  for (const r of results) {
    lines.push(`${r.source}  (${r.name})`);
    if (r.findings.length === 0) {
      lines.push('  No findings.');
    } else {
      const wRule = Math.max(...r.findings.map((f) => f.rule.length));
      for (const f of r.findings) {
        lines.push(
          `  ${pad(f.severity.toUpperCase(), 6)} ${pad(f.rule, wRule)}  ${f.node ? `${f.node} → ` : ''}${f.path}`
        );
        lines.push(`         ${f.message}`);
      }
    }
    lines.push('');
  }
  const s = { high: 0, medium: 0, low: 0, info: 0, total: 0 };
  for (const r of results) for (const f of r.findings) { s[f.severity] += 1; s.total += 1; }
  lines.push(`${results.length} workflow(s), ${s.total} finding(s): ${s.high} high, ${s.medium} medium, ${s.low} low`);
  return lines.join('\n');
}

/** Machine-readable report. */
export function toJson(results) {
  const s = { high: 0, medium: 0, low: 0, info: 0, total: 0 };
  for (const r of results) for (const f of r.findings) { s[f.severity] += 1; s.total += 1; }
  return JSON.stringify({ results, summary: s }, null, 2);
}
