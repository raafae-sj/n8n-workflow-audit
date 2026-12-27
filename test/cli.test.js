import { test } from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

const CLI = fileURLToPath(new URL('../bin/n8n-workflow-audit.js', import.meta.url));
const fixture = (name) => fileURLToPath(new URL(`./fixtures/${name}`, import.meta.url));

const run = (...args) => spawnSync(process.execPath, [CLI, ...args], { encoding: 'utf8' });

test('clean workflow exits 0', () => {
  const r = run(fixture('clean-workflow.json'));
  assert.equal(r.status, 0);
  assert.match(r.stdout, /No findings\./);
  assert.match(r.stdout, /0 high, 0 medium, 0 low/);
});

test('risky workflow exits 1 on the default high threshold', () => {
  const r = run(fixture('risky-workflow.json'));
  assert.equal(r.status, 1);
  assert.match(r.stdout, /HIGH/);
  assert.match(r.stdout, /Telegram Bot/);
});

test('--fail-on never exits 0 even with findings', () => {
  const r = run(fixture('risky-workflow.json'), '--fail-on', 'never');
  assert.equal(r.status, 0);
});

test('--json output parses and carries the summary', () => {
  const r = run(fixture('risky-workflow.json'), '--json');
  assert.equal(r.status, 1);
  const data = JSON.parse(r.stdout);
  assert.equal(data.results.length, 1);
  assert.ok(data.summary.high >= 1);
  assert.ok(data.results[0].findings.every((f) => f.rule && f.severity && f.message));
});

test('several workflow files are audited together', () => {
  const r = run(fixture('clean-workflow.json'), fixture('risky-workflow.json'), '--json');
  const data = JSON.parse(r.stdout);
  assert.equal(data.results.length, 2);
  assert.equal(data.results[0].findings.length, 0);
  assert.ok(data.results[1].findings.length > 0);
});

test('missing file, bad JSON and no arguments exit 2', () => {
  const missing = run('/nonexistent/workflow.json');
  assert.equal(missing.status, 2);
  assert.match(missing.stderr, /Error:/);

  const noArgs = run();
  assert.equal(noArgs.status, 2);
  assert.match(noArgs.stdout, /Usage: n8n-workflow-audit/);

  const badJson = run(fileURLToPath(new URL('./fixtures/not-json.txt', import.meta.url)));
  assert.equal(badJson.status, 2);
  assert.match(badJson.stderr, /Error:/);
});

test('--help and --list-rules exit 0', () => {
  assert.equal(run('--help').status, 0);
  const rules = run('--list-rules');
  assert.equal(rules.status, 0);
  assert.match(rules.stdout, /secret-value/);
  assert.match(rules.stdout, /execute-command-node/);
});

test('a Node error message includes the usage text on stderr', () => {
  const r = run(fixture('clean-workflow.json'), '--fail-on', 'critical');
  assert.equal(r.status, 2);
  assert.match(r.stderr, /Unknown severity threshold/);
  assert.match(r.stderr, /Usage: n8n-workflow-audit/);
});
