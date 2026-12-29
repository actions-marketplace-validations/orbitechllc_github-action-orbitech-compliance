'use strict';
const fs = require('node:fs');
const path = require('node:path');
const original = globalThis.fetch;
globalThis.fetch = async (...args) => {
  const response = await original(...args);
  fs.writeFileSync(path.join(process.env.RUNNER_TEMP, 'orbitech-live-status'), String(response.status));
  return response;
};
