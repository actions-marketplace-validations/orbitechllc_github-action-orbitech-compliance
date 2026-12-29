'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { run } = require('../index.js');

const fixtures = JSON.parse(fs.readFileSync(path.join(__dirname, 'fixtures.json'), 'utf8'));
const KEY = 'test-secret-value-123';

function readOutputs(file) {
  const out = {};
  if (!fs.existsSync(file)) return out;
  const lines = fs.readFileSync(file, 'utf8').split(String.fromCharCode(10));
  for (let i = 0; i < lines.length; i++) {
    const sep = lines[i].indexOf('<<');
    if (sep < 0) continue;
    const name = lines[i].slice(0, sep);
    const end = lines[i].slice(sep + 2);
    const value = [];
    while (++i < lines.length && lines[i] !== end) value.push(lines[i]);
    out[name] = value.join(String.fromCharCode(10));
  }
  return out;
}

async function scenario(t, inputs = {}, handler) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'orbitech-test-'));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  const workspace = path.join(dir, 'workspace');
  fs.mkdirSync(workspace);
  fs.copyFileSync(path.join(__dirname, '..', 'examples', 'sbom.cyclonedx.json'), path.join(workspace, 'sbom.json'));
  const env = {
    GITHUB_WORKSPACE: workspace, RUNNER_TEMP: workspace,
    GITHUB_OUTPUT: path.join(dir, 'output'), GITHUB_STEP_SUMMARY: path.join(dir, 'summary'),
    'INPUT_API-KEY': KEY
  };
  for (const [k, v] of Object.entries(inputs)) env['INPUT_' + k.toUpperCase()] = v;
  const calls = [];
  const logs = [];
  const fetchImpl = async (url, options) => {
    calls.push({ url, options, body: options.body ? JSON.parse(options.body) : undefined });
    if (handler) return handler(url, options);
    const data = url.endsWith('/sbom-shield/audit') ? fixtures.sbom : fixtures.domain;
    return new Response(JSON.stringify(data), { status: 200 });
  };
  const prepare = inputs;
  const execute = async () => {
    const code = await run(env, fetchImpl, line => logs.push(line));
    const outputs = readOutputs(env.GITHUB_OUTPUT);
    return {
      code, outputs, calls, logs,
      summary: fs.existsSync(env.GITHUB_STEP_SUMMARY) ? fs.readFileSync(env.GITHUB_STEP_SUMMARY, 'utf8') : '',
      report: outputs['report-path'] ? fs.readFileSync(outputs['report-path'], 'utf8') : ''
    };
  };
  return { dir, workspace, env, execute, calls };
}

test('audits SBOM and checks domain, writing outputs and summary', async t => {
  const s = await scenario(t, { 'sbom-path': 'sbom.json', domain: 'example.com', 'license-policy': 'enterprise-saas' });
  const r = await s.execute();
  assert.equal(r.code, 0);
  assert.equal(r.calls.length, 2);
  assert.equal(r.calls[0].url, 'https://api.orbitechllc.com/v1/sbom-shield/audit');
  assert.equal(r.calls[1].url, 'https://api.orbitechllc.com/v1/domain-posture/assess');
  for (const c of r.calls) {
    assert.equal(c.options.method, 'POST');
    assert.equal(c.options.headers['X-API-Key'], KEY);
    assert.equal(c.options.redirect, 'error');
  }
  assert.deepEqual(JSON.parse(r.calls[0].body.sbom), JSON.parse(fs.readFileSync(path.join(s.workspace, 'sbom.json'))));
  assert.deepEqual(r.calls[0].body.policy, { preset: 'enterprise-saas' });
  assert.deepEqual(r.calls[1].body, { domain: 'example.com' });
  assert.equal(r.outputs['sbom-verdict'], 'FAIL');
  assert.equal(r.outputs['sbom-vulnerabilities'], '2');
  assert.equal(r.outputs['sbom-high'], '1');
  assert.equal(r.outputs['sbom-critical'], '0');
  assert.equal(r.outputs['sbom-completeness-score'], '45');
  assert.equal(r.outputs['domain-score'], '54');
  assert.equal(r.outputs['domain-grade'], 'D');
  assert.equal(r.outputs['threshold-exceeded'], 'false');
  assert.match(r.summary, /Orbitech SBOM audit/);
  assert.match(r.summary, /Orbitech domain security check/);
  assert.deepEqual(Object.keys(JSON.parse(r.report)), ['sbom', 'domain']);
  assert.equal(r.logs[0], '::add-mask::' + KEY);
  assert.equal(r.logs.filter(l => l.includes(KEY)).length, 1);
});

test('applies severity and verdict thresholds', async t => {
  for (const [level, expected] of [['none', 0], ['critical', 0], ['high', 1], ['medium', 1], ['low', 1]]) {
    const s = await scenario(t, { 'sbom-path': 'sbom.json', 'fail-on': level });
    const r = await s.execute();
    assert.equal(r.code, expected, level);
    assert.equal(r.calls.length, 1);
    assert.equal(r.outputs['threshold-exceeded'], String(expected === 1));
  }
  const s = await scenario(t, { 'sbom-path': 'sbom.json', 'fail-on-verdict': 'true' });
  assert.equal((await s.execute()).code, 1);
});

test('checks domain alone and applies minimum score', async t => {
  for (const [score, expected] of [['', 0], ['54', 0], ['55', 1]]) {
    const s = await scenario(t, { domain: 'example.com', 'domain-min-score': score });
    const r = await s.execute();
    assert.equal(r.code, expected);
    assert.equal(r.calls.length, 1);
  }
});

test('accepts SPDX JSON', async t => {
  const s = await scenario(t, { 'sbom-path': 'spdx.json' });
  fs.writeFileSync(path.join(s.workspace, 'spdx.json'), JSON.stringify({ spdxVersion: 'SPDX-2.3', name: 'demo', packages: [] }));
  assert.equal((await s.execute()).code, 0);
  assert.equal(s.calls.length, 1);
});

test('rejects invalid inputs before sending requests', async t => {
  const cases = [
    { 'auto-sbom': 'false' },
    { 'auto-sbom': 'sometimes' },
    {},
    { domain: 'https://example.com/path' },
    { 'sbom-path': 'missing.json' },
    { 'sbom-path': '../outside.json' },
    { domain: 'example.com', 'domain-min-score': '101' },
    { 'sbom-path': 'sbom.json', 'fail-on': 'severe' },
    { domain: 'example.com', 'fail-on': 'high' },
    { 'api-key': '', domain: 'example.com' },
    { 'sbom-path': 'missing.json', domain: 'example.com' }
  ];
  for (const c of cases) {
    const s = await scenario(t, c);
    fs.writeFileSync(path.join(s.dir, 'outside.json'), '{}');
    assert.equal((await s.execute()).code, 1, JSON.stringify(c));
    assert.equal(s.calls.length, 0);
  }
  for (const content of ['not json', '{}', '[]']) {
    const s = await scenario(t, { 'sbom-path': 'sbom.json' });
    fs.writeFileSync(path.join(s.workspace, 'sbom.json'), content);
    assert.equal((await s.execute()).code, 1);
    assert.equal(s.calls.length, 0);
  }
});

test('rejects symlinks that leave the workspace', async t => {
  const s = await scenario(t, { 'sbom-path': 'link.json' });
  fs.writeFileSync(path.join(s.dir, 'outside.json'), '{}');
  fs.symlinkSync(path.join(s.dir, 'outside.json'), path.join(s.workspace, 'link.json'));
  assert.equal((await s.execute()).code, 1);
  assert.equal(s.calls.length, 0);
});

test('fails on API errors and continues with the other check', async t => {
  let n = 0;
  const s = await scenario(t, { 'sbom-path': 'sbom.json', domain: 'example.com' }, async () => {
    n++;
    if (n === 1) return new Response('denied ' + KEY, { status: 402 });
    return new Response(JSON.stringify(fixtures.domain));
  });
  const r = await s.execute();
  assert.equal(r.code, 1);
  assert.equal(r.calls.length, 2);
  assert.equal(r.outputs['domain-score'], '54');
  assert.match(r.summary, /HTTP 402/);
  assert.ok(!r.summary.includes(KEY));

  for (const handler of [
    async () => new Response('not json'),
    async () => new Response('{}'),
    async () => { throw new Error('network ' + KEY); }
  ]) {
    const x = await scenario(t, { domain: 'example.com' }, handler);
    const y = await x.execute();
    assert.equal(y.code, 1);
    assert.equal(y.logs.filter(l => l.includes(KEY) && !l.startsWith('::add-mask::')).length, 0);
  }
});

test('redacts echoed keys and neutralizes summary markup', async t => {
  const s = await scenario(t, { domain: 'example.com' }, async () => {
    const d = structuredClone(fixtures.domain);
    d.remediations = [{ severity: 'HIGH', issue: '<script>' + KEY + '</script>', recommendation: 'a|b' }];
    return new Response(JSON.stringify(d));
  });
  const r = await s.execute();
  assert.equal(r.code, 0);
  for (const text of [r.summary, r.report, JSON.stringify(r.outputs)]) assert.ok(!text.includes(KEY));
  assert.ok(!r.summary.includes('<script>'));
  assert.ok(r.summary.includes('a&#124;b'));
});

test('masks whitespace-padded and special-character keys', async t => {
  const value = '  secret%key' + String.fromCharCode(10);
  const s = await scenario(t, { 'api-key': value, domain: 'example.com' });
  const r = await s.execute();
  assert.equal(r.code, 0);
  assert.ok(r.logs.includes('::add-mask::secret%25key'));
  assert.equal(r.calls[0].options.headers['X-API-Key'], 'secret%key');
});
