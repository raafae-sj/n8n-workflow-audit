import { RULES, SEVERITY_ORDER } from './rules.js';

/** Validate that a parsed value looks like an n8n workflow. */
export function isWorkflow(value) {
  return !!value && typeof value === 'object' && !Array.isArray(value) && Array.isArray(value.nodes) && value.nodes.length > 0;
}

/** Run every rule over one workflow and return { source, name, findings }. */
export function auditWorkflow(workflow, source = 'workflow') {
  if (!isWorkflow(workflow)) throw new Error(`${source}: not an n8n workflow (no "nodes" array)`);

  const findings = [];
  for (const rule of RULES) {
    for (const f of rule.run(workflow)) {
      findings.push({ rule: rule.id, severity: rule.severity, ...f });
    }
  }
  findings.sort((a, b) => SEVERITY_ORDER[b.severity] - SEVERITY_ORDER[a.severity]);

  return { source, name: workflow.name ?? '(unnamed)', findings };
}

/** Summarise severities across one or more audit results. */
export function summarise(results) {
  const summary = { info: 0, low: 0, medium: 0, high: 0, total: 0 };
  for (const r of results) {
    for (const f of r.findings) {
      summary[f.severity] = (summary[f.severity] ?? 0) + 1;
      summary.total += 1;
    }
  }
  return summary;
}

/** Highest severity found, or null when there are no findings. */
export function worstSeverity(summary) {
  for (const s of ['high', 'medium', 'low', 'info']) {
    if (summary[s] > 0) return s;
  }
  return null;
}

/** True when any finding is at or above the given threshold. */
export function meetsThreshold(summary, threshold) {
  if (threshold === 'never') return false;
  const min = SEVERITY_ORDER[threshold];
  if (min === undefined) throw new Error(`Unknown severity threshold: ${threshold}`);
  return ['high', 'medium', 'low', 'info'].some((s) => summary[s] > 0 && SEVERITY_ORDER[s] >= min);
}
