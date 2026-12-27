import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { auditWorkflow, summarise, worstSeverity, meetsThreshold, isWorkflow } from '../src/audit.js';
import { walkStrings, RULES } from '../src/rules.js';

const risky = JSON.parse(readFileSync(new URL('./fixtures/risky-workflow.json', import.meta.url), 'utf8'));
const clean = JSON.parse(readFileSync(new URL('./fixtures/clean-workflow.json', import.meta.url), 'utf8'));

const ids = (result) => result.findings.map((f) => f.rule);

test('walkStrings yields every nested string with its path', () => {
  const seen = [...walkStrings({ a: 'one', b: { c: ['two'] } })];
  assert.deepEqual(seen, [
    { value: 'one', path: ['a'] },
    { value: 'two', path: ['b', 'c', 0] },
  ]);
});

test('a clean workflow reports no findings', () => {
  const result = auditWorkflow(clean, 'clean.json');
  assert.deepEqual(result.findings, []);
  assert.equal(summarise([result]).total, 0);
  assert.equal(worstSeverity(summarise([result])), null);
});

test('risky fixture: every expected rule fires on the right node', () => {
  const result = auditWorkflow(risky, 'risky.json');
  const byRule = (id) => result.findings.filter((f) => f.rule === id);

  assert.equal(byRule('secret-value').length, 2); // parameter token + pinData bearer
  assert.ok(byRule('secret-value').some((f) => f.node === 'Telegram Bot' && f.path === 'parameters.token'));
  assert.ok(byRule('secret-value').some((f) => f.path.startsWith('pinData.')));

  assert.ok(byRule('secret-parameter').some((f) => f.node === 'Pinned secret' && f.path === 'parameters.options.password'));
  assert.deepEqual(byRule('execute-command-node').map((f) => f.node), ['Run script']);
  assert.deepEqual(byRule('webhook-without-auth').map((f) => f.node), ['Public Webhook']);
  assert.deepEqual(byRule('code-reads-environment').map((f) => f.node), ['Read config']);
  assert.deepEqual(byRule('plain-http-url').map((f) => f.node), ['Plain HTTP call']);
  assert.deepEqual(byRule('http-without-error-handling').map((f) => f.node), ['Plain HTTP call']);
});

test('findings never repeat the secret value', () => {
  const result = auditWorkflow(risky, 'risky.json');
  const json = JSON.stringify(result);
  assert.ok(!json.includes('AAFakeTestTokenForTheAuditToolOnly'));
  assert.ok(!json.includes('eyFake.eyFakePayload'));
  assert.ok(!json.includes('not-a-real-password-but-literal'));
});

test('findings are sorted from high to low severity', () => {
  const result = auditWorkflow(risky, 'risky.json');
  const order = { info: 0, low: 1, medium: 2, high: 3 };
  const sev = result.findings.map((f) => order[f.severity]);
  assert.deepEqual(sev, [...sev].sort((a, b) => b - a));
  assert.equal(result.findings[0].severity, 'high');
});

test('a non-workflow value is rejected with a clear error', () => {
  assert.equal(isWorkflow({ nodes: [] }), false);
  assert.throws(() => auditWorkflow({ hello: 'world' }, 'x.json'), /not an n8n workflow/);
});

test('webhook authentication options', () => {
  const wf = (auth) => ({ nodes: [{ name: 'W', type: 'n8n-nodes-base.webhook', parameters: auth === undefined ? {} : { authentication: auth } }] });
  assert.equal(auditWorkflow(wf(undefined)).findings.length, 1);
  assert.equal(auditWorkflow(wf('none')).findings.length, 1);
  assert.equal(auditWorkflow(wf('headerAuth')).findings.length, 0);
  assert.equal(auditWorkflow(wf('basicAuth')).findings.length, 0);
});

test('plain http loopback is allowed, remote http is not, https is fine', () => {
  const wf = (url) => ({ nodes: [{ name: 'H', type: 'n8n-nodes-base.httpRequest', onError: 'continueRegularOutput', parameters: { url } }] });
  assert.equal(auditWorkflow(wf('http://localhost:8080/health')).findings.length, 0);
  assert.equal(auditWorkflow(wf('http://192.0.2.10/api')).findings.length, 1);
  assert.equal(auditWorkflow(wf('https://example.com/api')).findings.length, 0);
});

test('error handling: onError and retryOnFail both count', () => {
  const wf = (extra) => ({ nodes: [{ name: 'H', type: 'n8n-nodes-base.httpRequest', parameters: { url: 'https://example.com' }, ...extra }] });
  assert.equal(auditWorkflow(wf({})).findings.length, 1);
  assert.equal(auditWorkflow(wf({ onError: 'stopWorkflow' })).findings.length, 1);
  assert.equal(auditWorkflow(wf({ onError: 'continueRegularOutput' })).findings.length, 0);
  assert.equal(auditWorkflow(wf({ retryOnFail: true })).findings.length, 0);
});

test('secret-parameter ignores expressions and short values', () => {
  const wf = (password) => ({ nodes: [{ name: 'N', type: 'n8n-nodes-base.httpRequest', onError: 'continueRegularOutput', parameters: { options: { password } } }] });
  assert.equal(auditWorkflow(wf('={{ $json.password }}')).findings.length, 0);
  assert.equal(auditWorkflow(wf('abc')).findings.length, 0);
  assert.equal(auditWorkflow(wf('a-literal-password-value')).findings.length, 1);
});

test('code-reads-environment catches $env and process.env', () => {
  const wf = (code) => ({ nodes: [{ name: 'C', type: 'n8n-nodes-base.code', parameters: { jsCode: code } }] });
  assert.equal(auditWorkflow(wf('return [{ json: { a: 1 } }];')).findings.length, 0);
  assert.equal(auditWorkflow(wf('const k = process.env.KEY; return [{ json: { k } }];')).findings.length, 1);
  assert.equal(auditWorkflow(wf('const k = $env.KEY; return [{ json: { k } }];')).findings.length, 1);
});

test('summarise, worstSeverity and meetsThreshold', () => {
  const results = [auditWorkflow(risky, 'risky.json'), auditWorkflow(clean, 'clean.json')];
  const s = summarise(results);
  assert.ok(s.high >= 2 && s.total === s.high + s.medium + s.low + s.info);
  assert.equal(worstSeverity(s), 'high');
  assert.equal(meetsThreshold(s, 'high'), true);
  assert.equal(meetsThreshold(s, 'never'), false);
  assert.equal(meetsThreshold(summarise([auditWorkflow(clean, 'c.json')]), 'low'), false);
  assert.throws(() => meetsThreshold(s, 'critical'), /Unknown severity threshold/);
});

test('every rule is listed with a severity and title', () => {
  for (const r of RULES) {
    assert.ok(r.id && ['high', 'medium', 'low', 'info'].includes(r.severity) && r.title);
  }
});
