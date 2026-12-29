'use strict';
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const crypto = require('node:crypto');

const BASE = 'https://api.orbitechllc.com';
const SEVERITIES = ['critical', 'high', 'medium', 'low'];
const NL = String.fromCharCode(10);

function escapeCommand(value) {
  return String(value).replace(/%/g, '%25').replace(/\r/g, '%0D').replace(/\n/g, '%0A');
}
const isObject = (v) => v !== null && typeof v === 'object' && !Array.isArray(v);

async function run(env = process.env, fetchImpl = globalThis.fetch, log = console.log) {
  const rawKey = env['INPUT_API-KEY'] ?? env.INPUT_API_KEY ?? '';
  const key = rawKey.trim();
  const secrets = new Set([rawKey, key, ...rawKey.split(/\r?\n/)].filter(Boolean));
  for (const s of [...secrets]) {
    secrets.add(encodeURIComponent(s));
    secrets.add(JSON.stringify(s).slice(1, -1));
  }
  const redactValues = [...secrets].sort((a, b) => b.length - a.length);
  for (const s of secrets) log('::add-mask::' + escapeCommand(s));

  const redact = (value) => {
    let s = String(value);
    for (const secret of redactValues) s = s.split(secret).join('[REDACTED]');
    return s;
  };
  const scrub = (value) => {
    if (typeof value === 'string') return redact(value);
    if (Array.isArray(value)) return value.map(scrub);
    if (isObject(value)) return Object.fromEntries(Object.entries(value).map(([k, v]) => [redact(k), scrub(v)]));
    return value;
  };
  const say = (level, message) => {
    const token = crypto.randomUUID();
    log('::stop-commands::' + token);
    log((level ? '[' + level + '] ' : '') + redact(message).replace(/[\r\n]/g, ' '));
    log('::' + token + '::');
  };
  const get = (name, fallback = '') => String(env['INPUT_' + name.toUpperCase()] ?? fallback).trim();
  const set = (name, value) => {
    if (!env.GITHUB_OUTPUT) return;
    const delimiter = 'orbitech_' + crypto.randomUUID();
    fs.appendFileSync(env.GITHUB_OUTPUT, [name + '<<' + delimiter, redact(value ?? ''), delimiter, ''].join(NL));
  };
  const appendSummary = (lines) => {
    if (env.GITHUB_STEP_SUMMARY) fs.appendFileSync(env.GITHUB_STEP_SUMMARY, redact(lines.join(NL)) + NL + NL);
  };
  const cell = (value) => {
    let out = '';
    for (const c of redact(value ?? '')) {
      const code = c.charCodeAt(0);
      if (c === String.fromCharCode(10) || c === String.fromCharCode(13)) out += ' ';
      else if (/[A-Za-z0-9 ., :@/()+=-]/.test(c) || code > 127) out += c;
      else out += '&#' + code + ';';
    }
    return out.slice(0, 600);
  };

  const reports = {};
  const failures = [];
  const errors = [];

  async function call(service, endpoint, body) {
    let response;
    try {
      response = await fetchImpl(BASE + endpoint, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'X-API-Key': key, 'User-Agent': 'orbitech-github-action/1.0.0' },
        body: JSON.stringify(body),
        redirect: 'error',
        signal: AbortSignal.timeout(60000)
      });
    } catch (e) {
      throw new Error(service + ': request failed or timed out (' + (e && e.name ? e.name : 'Error') + ').');
    }
    if (!response.ok) {
      if ([401, 402, 403].includes(response.status)) {
        throw new Error(service + ': HTTP ' + response.status + '. Check your API key and credit balance at ' + BASE + '.');
      }
      throw new Error(service + ': API returned HTTP ' + response.status + '.');
    }
    let data;
    try { data = await response.json(); }
    catch { throw new Error(service + ': API returned an invalid JSON response.'); }
    if (!isObject(data)) throw new Error(service + ': API returned an unexpected response.');
    return scrub(data);
  }

  try {
    if (!key) throw new Error('api-key is required. Pass your Orbitech API key from a repository secret.');
    if (/[\r\n]/.test(key)) throw new Error('api-key must be a single line.');
    const sbomPath = get('sbom-path');
    const domain = get('domain');
    if (!sbomPath && !domain) throw new Error('Provide sbom-path, domain, or both.');

    const failOn = get('fail-on', 'none').toLowerCase() || 'none';
    if (failOn !== 'none' && !SEVERITIES.includes(failOn)) {
      throw new Error('fail-on must be none, critical, high, medium, or low.');
    }
    const minInput = get('domain-min-score');
    let minScore = null;
    if (minInput !== '') {
      minScore = Number(minInput);
      if (!/^\d+(\.\d+)?$/.test(minInput) || !Number.isFinite(minScore) || minScore < 0 || minScore > 100) {
        throw new Error('domain-min-score must be a number from 0 to 100.');
      }
    }
    const verdictInput = get('fail-on-verdict', 'false').toLowerCase() || 'false';
    if (!['true', 'false'].includes(verdictInput)) throw new Error('fail-on-verdict must be true or false.');
    const policy = get('license-policy');
    if (policy && !['strict-commercial', 'enterprise-saas', 'permissive-only'].includes(policy)) {
      throw new Error('license-policy must be strict-commercial, enterprise-saas, or permissive-only.');
    }

    let sbomBody;
    if (sbomPath) {
      const workspace = fs.realpathSync(env.GITHUB_WORKSPACE || process.cwd());
      let file;
      try { file = fs.realpathSync(path.resolve(workspace, sbomPath)); }
      catch { throw new Error('The SBOM file could not be found.'); }
      const relative = path.relative(workspace, file);
      if (!relative || relative === '..' || relative.startsWith('..' + path.sep) || path.isAbsolute(relative)) {
        throw new Error('sbom-path must point to a file inside the workspace.');
      }
      let content;
      try {
        if (!fs.statSync(file).isFile()) throw new Error('not a file');
        content = fs.readFileSync(file, 'utf8');
        if (content.charCodeAt(0) === 0xFEFF) content = content.slice(1);
      } catch { throw new Error('The SBOM file could not be read.'); }
      let parsed;
      try { parsed = JSON.parse(content); }
      catch { throw new Error('The SBOM file must contain valid JSON.'); }
      if (!isObject(parsed) || !(parsed.bomFormat === 'CycloneDX' || typeof parsed.spdxVersion === 'string')) {
        throw new Error('The SBOM file must be a CycloneDX or SPDX JSON document.');
      }
      sbomBody = { sbom: content };
      if (policy) sbomBody.policy = { preset: policy };
    }
    if (domain) {
      const labels = domain.split('.');
      if (domain.length > 253 || labels.length < 2 ||
          labels.some(l => !/^[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?$/.test(l))) {
        throw new Error('domain must be a bare domain name, such as example.com.');
      }
    }
    if (!sbomPath && (failOn !== 'none' || policy || verdictInput === 'true')) {
      throw new Error('SBOM policy and failure settings require sbom-path.');
    }
    if (!domain && minScore !== null) throw new Error('domain-min-score requires domain.');

    if (sbomBody) {
      try {
        const r = await call('SBOMShield', '/v1/sbom-shield/audit', sbomBody);
        if (typeof r.verdict !== 'string' || !isObject(r.cves) || !Array.isArray(r.cves.vulnerabilities) || !isObject(r.ntia)) {
          throw new Error('SBOMShield: API returned an unexpected report.');
        }
        reports.sbom = r;
        const v = r.cves.vulnerabilities;
        const counts = Object.fromEntries(SEVERITIES.map(s => [s, 0]));
        let unknown = 0;
        for (const item of v) {
          if (!isObject(item)) throw new Error('SBOMShield: API returned an unexpected vulnerability entry.');
        }
        for (const item of v) {
          const s = String(item.severity || '').toLowerCase();
          if (SEVERITIES.includes(s)) counts[s]++;
          else if (s === 'moderate') counts.medium++;
          else unknown++;
        }
        set('sbom-verdict', r.verdict);
        set('sbom-vulnerabilities', v.length);
        set('sbom-critical', counts.critical);
        set('sbom-high', counts.high);
        set('sbom-completeness-score', r.ntia.score);
        say('', 'SBOMShield: ' + r.verdict + '; ' + v.length + ' vulnerabilities (' + counts.critical + ' critical, ' + counts.high + ' high).');

        if (failOn !== 'none') {
          const matching = SEVERITIES.slice(0, SEVERITIES.indexOf(failOn) + 1).reduce((n, s) => n + counts[s], 0);
          if (matching > 0) failures.push('SBOMShield: vulnerability count at or above ' + failOn + ' severity: ' + matching + '.');
        }
        if (verdictInput === 'true' && r.verdict.toUpperCase() === 'FAIL') {
          failures.push('SBOMShield returned an overall FAIL verdict.');
        }
        const executive = isObject(r.executiveSummary) ? r.executiveSummary : {};
        const warnings = [
          ...(Array.isArray(r.cves.warnings) ? r.cves.warnings : []),
          ...(Array.isArray(r.parseWarnings) ? r.parseWarnings : [])
        ].map(w => typeof w === 'string' ? w : JSON.stringify(w));
        if (unknown) warnings.push(unknown + ' vulnerabilities have an unknown severity.');
        for (const w of warnings.slice(0, 20)) say('warning', w);

        const row = (values) => '| ' + values.map(cell).join(' | ') + ' |';
        appendSummary([
          '## Orbitech SBOM audit', '',
          '| Verdict | Components | Critical | High | Medium | Low | Completeness | License violations |',
          '| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |',
          row([r.verdict, executive.totalComponents, counts.critical, counts.high, counts.medium, counts.low,
            String(r.ntia.score) + '/' + String(r.ntia.maxScore ?? 100), executive.licenseViolations]), '',
          ...(v.length ? ['| Vulnerability | Severity | Component | Fixed versions |', '| --- | --- | --- | --- |',
            ...v.slice(0, 50).map(x => row([x.id, x.severity, String(x.componentName ?? '') + '@' + String(x.componentVersion ?? ''),
              (Array.isArray(x.fixedVersions) ? x.fixedVersions : []).join(', ')])), '',
            ...(v.length > 50 ? ['Showing 50 of ' + v.length + ' vulnerabilities. The full list is in the report file.', ''] : [])] : []),
          ...(Array.isArray(executive.reasons) ? executive.reasons.slice(0, 20).map(x => '- ' + cell(x)) : []),
          ...warnings.slice(0, 20).map(w => '- Warning: ' + cell(w))
        ]);
      } catch (e) { errors.push(e.message); }
    }

    if (domain) {
      try {
        const r = await call('DomainPosture', '/v1/domain-posture/assess', { domain });
        if (typeof r.overallScore !== 'number' || !Number.isFinite(r.overallScore)) {
          throw new Error('DomainPosture: API returned an unexpected report.');
        }
        reports.domain = r;
        set('domain-score', r.overallScore);
        set('domain-grade', r.grade);
        set('domain-risk', r.riskTier);
        say('', 'DomainPosture: ' + r.overallScore + '/100; grade ' + r.grade + '; risk ' + r.riskTier + '.');
        if (minScore !== null && r.overallScore < minScore) {
          failures.push('DomainPosture score ' + r.overallScore + ' is below the minimum of ' + minScore + '.');
        }
        const row = (values) => '| ' + values.map(cell).join(' | ') + ' |';
        const pillars = isObject(r.pillars) ? Object.entries(r.pillars).filter(([, p]) => isObject(p)) : [];
        const remedies = Array.isArray(r.remediations) ? r.remediations.filter(isObject) : [];
        appendSummary([
          '## Orbitech domain security check', '',
          '| Domain | Score | Grade | Risk |', '| --- | ---: | --- | --- |',
          row([r.domain || domain, String(r.overallScore) + '/100', r.grade, r.riskTier]), '',
          ...(pillars.length ? ['| Area | Score |', '| --- | ---: |',
            ...pillars.map(([k, p]) => row([p.label || k, String(p.score) + '/' + String(p.maxScore)])), ''] : []),
          ...(remedies.length ? ['| Severity | Issue | Recommendation |', '| --- | --- | --- |',
            ...remedies.slice(0, 50).map(x => row([x.severity, x.issue, x.recommendation])), ''] : [])
        ]);
      } catch (e) { errors.push(e.message); }
    }
  } catch (e) {
    errors.push(e.message);
  }

  try {
    if (Object.keys(reports).length) {
      const dir = fs.mkdtempSync(path.join(env.RUNNER_TEMP || os.tmpdir(), 'orbitech-'));
      const report = path.join(dir, 'report.json');
      fs.writeFileSync(report, JSON.stringify(reports, null, 2) + NL, { mode: 0o600 });
      set('report-path', report);
    }
    set('threshold-exceeded', failures.length ? 'true' : 'false');
    if (failures.length || errors.length) {
      appendSummary(['### Check failures', '', ...[...failures, ...errors].map(x => '- ' + cell(x))]);
    }
  } catch (e) {
    errors.push(e.message);
  }
  for (const message of [...failures, ...errors]) say('error', message);
  return failures.length || errors.length ? 1 : 0;
}

module.exports = { run };
if (require.main === module) {
  run().then(code => { process.exitCode = code; }).catch(() => {
    console.log('[error] Orbitech action failed unexpectedly.');
    process.exitCode = 1;
  });
}
