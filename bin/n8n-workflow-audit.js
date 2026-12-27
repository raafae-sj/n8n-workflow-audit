#!/usr/bin/env node
import { readFile } from 'node:fs/promises';
import { auditWorkflow, summarise, meetsThreshold } from '../src/audit.js';
import { formatText, toJson } from '../src/report.js';
import { RULES } from '../src/rules.js';

const USAGE = `Usage: n8n-workflow-audit <workflow.json> [more.json ...] [options]

Options:
  --json               machine-readable output
  --fail-on <level>    exit 1 when a finding is at or above: high (default), medium, low, info, never
  --list-rules         print the rules and exit
  --help               show this help

Exit codes: 0 no finding at the threshold, 1 finding at the threshold, 2 bad usage or unreadable file.`;

function parseArgs(argv) {
  const args = { files: [], json: false, failOn: 'high', listRules: false, help: false };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === '--json') args.json = true;
    else if (a === '--help' || a === '-h') args.help = true;
    else if (a === '--list-rules') args.listRules = true;
    else if (a === '--fail-on') {
      args.failOn = argv[++i];
      if (!args.failOn) throw new Error('--fail-on needs a level');
    } else if (a.startsWith('-')) throw new Error(`Unknown option: ${a}`);
    else args.files.push(a);
  }
  return args;
}

try {
  const args = parseArgs(process.argv.slice(2));

  if (args.help || args.listRules || args.files.length === 0) {
    if (args.listRules) {
      for (const r of RULES) console.log(`${r.severity.padEnd(6)} ${r.id.padEnd(26)} ${r.title}`);
      process.exit(0);
    }
    console.log(USAGE);
    process.exit(args.help ? 0 : 2);
  }

  const results = [];
  for (const file of args.files) {
    const raw = JSON.parse(await readFile(file, 'utf8'));
    const workflows = Array.isArray(raw) ? raw : [raw];
    workflows.forEach((wf, i) => {
      const source = workflows.length > 1 ? `${file}#${i + 1}` : file;
      results.push(auditWorkflow(wf, source));
    });
  }

  console.log(args.json ? toJson(results) : formatText(results));
  const summary = summarise(results);
  process.exit(meetsThreshold(summary, args.failOn) ? 1 : 0);
} catch (e) {
  console.error(`Error: ${e.message}\n${USAGE}`);
  process.exit(2);
}
