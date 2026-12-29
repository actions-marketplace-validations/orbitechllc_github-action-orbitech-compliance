'use strict';
const fs = require('node:fs');
const path = require('node:path');
const fixtures = JSON.parse(fs.readFileSync(path.join(__dirname, 'fixtures.json'), 'utf8'));
globalThis.fetch = async (url, options) => {
  if (options.headers['X-API-Key'] !== 'dummy-ci-key-not-a-secret') throw new Error('Unexpected test key');
  const data = String(url).endsWith('/sbom-shield/audit') ? fixtures.sbom : fixtures.domain;
  return new Response(JSON.stringify(data), { status: 200 });
};
