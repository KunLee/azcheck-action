'use strict';

const assert = require('node:assert/strict');
const fs = require('fs');
const os = require('os');
const path = require('path');
const test = require('node:test');
const {
  BICEP_VERSION,
  DEFAULT_PATH,
  MAX_BODY_BYTES,
  bicepAssetName,
  buildRequestBody,
  checkUrl,
  compileArgs,
  discoverTemplates,
  ensureBicep,
  extractJson,
  gateFailures,
  isValidArtifactUri,
  matchGlob,
  mergeSarif,
  parseFailOn,
  parseMinScore,
  parseParametersSpec,
  parseRetryAfter,
  postCheck,
  readSarifScores,
  redact,
  resolveParameterPaths,
  rewriteSarifUris,
  run,
} = require('../src/azcheck');

const root = path.join(__dirname, '..');

function headers(map) {
  const lower = {};
  for (const [key, value] of Object.entries(map || {})) lower[key.toLowerCase()] = value;
  return { get: (name) => lower[String(name).toLowerCase()] ?? null };
}

function mockFetch(responses) {
  const calls = [];
  const impl = async (url, init) => {
    calls.push({ url, init });
    const next = responses[calls.length - 1];
    if (!next) throw new Error(`unexpected fetch ${calls.length}: ${url}`);
    return {
      status: next.status,
      ok: next.status >= 200 && next.status < 300,
      headers: headers(next.headers),
      text: async () => next.body,
      arrayBuffer: async () => Buffer.from(next.body),
    };
  };
  impl.calls = calls;
  return impl;
}

test('glob matches bicep and azuredeploy without crossing segments', () => {
  assert.equal(matchGlob('main.bicep', '**/*.bicep'), true);
  assert.equal(matchGlob('infra/main.bicep', '**/*.bicep'), true);
  assert.equal(matchGlob('infra/main.bicep', '*.bicep'), false);
  assert.equal(matchGlob('infra/azuredeploy.json', '**/azuredeploy.json'), true);
  assert.equal(matchGlob('infra/azuredeploy.parameters.json', '**/azuredeploy.json'), false);
  assert.equal(matchGlob('infra/nested/app.json', 'infra/**'), true);
});

test('discovery keeps ARM templates and leaves parameters and notes alone', async () => {
  const workspace = fs.mkdtempSync(path.join(os.tmpdir(), 'azcheck-discover-'));
  fs.mkdirSync(path.join(workspace, 'infra'), { recursive: true });
  fs.mkdirSync(path.join(workspace, 'node_modules', 'pkg'), { recursive: true });
  fs.writeFileSync(path.join(workspace, 'infra', 'main.bicep'), 'param name string\n');
  fs.writeFileSync(path.join(workspace, 'infra', 'main.bicepparam'), "using 'main.bicep'\n");
  fs.writeFileSync(path.join(workspace, 'infra', 'azuredeploy.json'), '{"$schema":"https://schema.management.azure.com/schemas/2019-04-01/deploymentTemplate.json#","resources":[]}\n');
  fs.writeFileSync(path.join(workspace, 'infra', 'azuredeploy.parameters.json'), '{"$schema":"https://schema.management.azure.com/schemas/2019-04-01/deploymentParameters.json#","parameters":{}}\n');
  fs.writeFileSync(path.join(workspace, 'app.json'), '{"$schema":"https://schema.management.azure.com/schemas/2019-04-01/deploymentTemplate.json#","resources":[]}\n');
  fs.writeFileSync(path.join(workspace, 'notes.json'), '{"note":true}\n');
  fs.writeFileSync(path.join(workspace, 'node_modules', 'pkg', 'hidden.bicep'), 'param name string\n');
  fs.writeFileSync(path.join(workspace, 'resources.json'), '[{"type":"Microsoft.Storage/storageAccounts","apiVersion":"2023-01-01"}]\n');

  const found = await discoverTemplates(workspace, DEFAULT_PATH);
  assert.deepEqual(found.templates.map((file) => file.rel), ['app.json', 'infra/azuredeploy.json', 'infra/main.bicep']);
  assert.deepEqual(found.parameterFiles, ['infra/azuredeploy.parameters.json', 'infra/main.bicepparam']);

  const exact = await discoverTemplates(workspace, 'resources.json');
  assert.deepEqual(exact.templates.map((file) => file.rel), ['resources.json']);

  const notes = await discoverTemplates(workspace, 'notes.json');
  assert.deepEqual(notes.templates, []);
  assert.equal(notes.notices.length, 1);
});

test('oversized ARM files are skipped before the API call', async () => {
  const workspace = fs.mkdtempSync(path.join(os.tmpdir(), 'azcheck-big-'));
  const header = '{"$schema":"https://schema.management.azure.com/schemas/2019-04-01/deploymentTemplate.json#","pad":"';
  fs.writeFileSync(path.join(workspace, 'big.json'), `${header}${'a'.repeat(MAX_BODY_BYTES)}"}`);
  const found = await discoverTemplates(workspace, DEFAULT_PATH);
  assert.equal(found.templates.length, 1);
  assert.match(found.templates[0].skip, /over the 2 MB limit/);
});

test('parameter specs pair sidecars, one file, a map, and globs', async () => {
  const workspace = fs.mkdtempSync(path.join(os.tmpdir(), 'azcheck-params-'));
  fs.mkdirSync(path.join(workspace, 'infra'));
  fs.writeFileSync(path.join(workspace, 'infra', 'main.bicepparam'), '{}\n');
  fs.writeFileSync(path.join(workspace, 'infra', 'main.parameters.json'), '{}\n');
  fs.writeFileSync(path.join(workspace, 'infra', 'azuredeploy.parameters.json'), '{}\n');
  const templates = [
    { rel: 'infra/main.bicep', kind: 'bicep' },
    { rel: 'infra/azuredeploy.json', kind: 'arm' },
  ];
  const parameterFiles = [
    'infra/azuredeploy.parameters.json',
    'infra/main.bicepparam',
    'infra/main.parameters.json',
  ];

  const sidecar = await resolveParameterPaths({
    workspace, templates, parameterFiles, spec: parseParametersSpec(''),
  });
  assert.equal(sidecar[0].parameters, 'infra/main.bicepparam');
  assert.equal(sidecar[1].parameters, 'infra/azuredeploy.parameters.json');

  const one = await resolveParameterPaths({
    workspace, templates, parameterFiles, spec: parseParametersSpec('infra/azuredeploy.parameters.json'),
  });
  assert.equal(one[0].parameters, 'infra/azuredeploy.parameters.json');
  assert.equal(one[1].parameters, 'infra/azuredeploy.parameters.json');

  const mapped = await resolveParameterPaths({
    workspace,
    templates,
    parameterFiles,
    spec: parseParametersSpec('infra/main.bicep=infra/main.parameters.json\n'),
  });
  assert.equal(mapped[0].parameters, 'infra/main.parameters.json');
  assert.equal(mapped[1].parameters, 'infra/azuredeploy.parameters.json');

  const globs = await resolveParameterPaths({
    workspace,
    templates,
    parameterFiles,
    spec: parseParametersSpec('**/*.parameters.json'),
  });
  assert.equal(globs[0].parameters, 'infra/main.parameters.json');
  assert.equal(globs[1].parameters, 'infra/azuredeploy.parameters.json');
});

test('request body wraps ARM parameters-file shape only when parameters exist', () => {
  const plain = buildRequestBody('{"resources":[]}', null);
  assert.deepEqual(JSON.parse(plain), { resources: [] });
  const wrapped = JSON.parse(buildRequestBody(
    '{"resources":[]}',
    '{"$schema":"https://schema.management.azure.com/schemas/2019-04-01/deploymentParameters.json#","contentVersion":"1.0.0.0","parameters":{"name":{"value":"kv"}}}',
  ));
  assert.deepEqual(wrapped.parameters.parameters.name.value, 'kv');
  assert.deepEqual(wrapped.template, { resources: [] });
});

test('artifactUri accepts repo-relative paths and rejects traversal', () => {
  assert.equal(isValidArtifactUri('infra/main.bicep'), true);
  assert.equal(isValidArtifactUri('/infra/main.bicep'), false);
  assert.equal(isValidArtifactUri('infra/../../main.bicep'), false);
  assert.equal(isValidArtifactUri('C:/infra/main.bicep'), false);
  assert.equal(isValidArtifactUri(`infra/${'a'.repeat(260)}.bicep`), false);
});

test('SARIF rewrite and merge keep one run and the source path', () => {
  const first = rewriteSarifUris({
    $schema: 'https://example.test/sarif.json',
    version: '2.1.0',
    runs: [{
      tool: { driver: { name: 'azcheck-api', version: '0.2.0', informationUri: 'https://example.test', rules: [{ id: 'AZR-ST-001', shortDescription: { text: 'https' } }] } },
      results: [{ ruleId: 'AZR-ST-001', message: { text: 'no' }, locations: [{ physicalLocation: { artifactLocation: { uri: 'azure-template.json' }, region: { startLine: 1 } } }] }],
    }],
  }, 'infra/main.bicep');
  const second = rewriteSarifUris({
    version: '2.1.0',
    runs: [{
      tool: { driver: { name: 'azcheck-api', rules: [{ id: 'AZR-KV-001' }, { id: 'AZR-ST-001' }] } },
      results: [{ ruleId: 'AZR-KV-001', locations: [] }],
    }],
  }, 'nested/app.json');
  const merged = mergeSarif([
    { rel: 'infra/main.bicep', sarif: first },
    { rel: 'nested/app.json', sarif: second },
  ]);
  assert.equal(merged.version, '2.1.0');
  assert.equal(merged.runs.length, 1);
  assert.equal(merged.runs[0].tool.driver.version, '0.2.0');
  assert.deepEqual(merged.runs[0].tool.driver.rules.map((rule) => rule.id), ['AZR-ST-001', 'AZR-KV-001']);
  assert.equal(merged.runs[0].results[0].locations[0].physicalLocation.artifactLocation.uri, 'infra/main.bicep');
  assert.equal(merged.runs[0].results[1].locations[0].physicalLocation.artifactLocation.uri, 'nested/app.json');
});

test('SARIF properties supply scores, with a fallback when the new fields are absent', () => {
  const full = readSarifScores({
    runs: [{
      properties: {
        complianceScore: 80,
        governanceScore: 70,
        severityCounts: { critical: 1, high: 2, medium: 0, low: 0, info: 4 },
      },
      results: [{ level: 'error', properties: { severity: 'Low' } }],
    }],
  });
  assert.equal(full.complianceScore, 80);
  assert.equal(full.governanceScore, 70);
  assert.equal(full.bySeverity.critical, 1);
  assert.equal(full.bySeverity.high, 2);
  assert.equal(full.findings, 7);

  const derived = readSarifScores({
    runs: [{
      properties: { complianceScore: 90, reportId: 'r', privacy: 'none' },
      results: [
        { level: 'error', properties: { severity: 'Critical' } },
        { level: 'error' },
        { level: 'warning' },
        { level: 'note' },
        { level: 'none' },
      ],
    }],
  });
  assert.equal(derived.governanceScore, null);
  assert.deepEqual(derived.bySeverity, { critical: 1, high: 1, medium: 1, low: 1, info: 1 });

  assert.throws(() => readSarifScores({ runs: [{ properties: {}, results: [] }] }), /complianceScore/);
});

test('fail-on and min-score gates', () => {
  const summary = { bySeverity: { critical: 0, high: 1, medium: 0, low: 2, info: 3 } };
  const scanned = [{ summary, complianceScore: 80 }];
  assert.deepEqual(gateFailures({ failOn: 'critical', minScore: null, scanned }), []);
  assert.equal(gateFailures({ failOn: 'high', minScore: null, scanned }).length, 1);
  assert.equal(gateFailures({ failOn: 'low', minScore: null, scanned }).length, 1);
  assert.deepEqual(gateFailures({ failOn: 'none', minScore: 80, scanned }), []);
  assert.equal(gateFailures({ failOn: 'none', minScore: 90, scanned }).length, 1);
  assert.equal(gateFailures({ failOn: 'none', minScore: 0, scanned: [] }).length, 1);
  assert.equal(parseFailOn('High'), 'high');
  assert.equal(parseMinScore(''), null);
  assert.equal(parseMinScore('100'), 100);
  assert.throws(() => parseMinScore('101'), /0 to 100/);
  assert.throws(() => parseFailOn('info'), /fail-on/);
});

test('Retry-After accepts delta seconds and HTTP dates', () => {
  assert.equal(parseRetryAfter('0'), 0);
  assert.equal(parseRetryAfter('1.5'), 1500);
  assert.equal(parseRetryAfter(null), null);
  const now = Date.parse('2026-12-06T00:00:00Z');
  assert.equal(parseRetryAfter('Sun, 06 Dec 2026 00:00:02 GMT', now), 2000);
  assert.equal(parseRetryAfter('Sat, 05 Dec 2026 00:00:00 GMT', now), 0);
});

test('retries 429 and 503 and does not retry a 400', async () => {
  const retry = mockFetch([
    { status: 429, headers: { 'retry-after': '2' }, body: JSON.stringify({ status: 429, detail: 'slow down', error: 'rate_limited' }) },
    { status: 200, body: JSON.stringify({ summary: { complianceScore: 100 } }) },
  ]);
  const waits = [];
  const body = await postCheck({
    origin: 'http://127.0.0.1:9',
    host: 'azcheck.p.rapidapi.com',
    key: 'super-secret',
    body: '{"resources":[]}',
    format: 'sarif',
    artifactUri: 'infra/main.json',
    fetchImpl: retry,
    sleepImpl: async (ms) => { waits.push(ms); },
  });
  assert.equal(body.summary.complianceScore, 100);
  assert.deepEqual(waits, [2000]);
  assert.equal(retry.calls.length, 2);
  assert.equal(retry.calls[0].init.headers['X-RapidAPI-Key'], 'super-secret');
  assert.equal(retry.calls[0].init.headers['X-RapidAPI-Host'], 'azcheck.p.rapidapi.com');
  assert.equal(retry.calls[0].url.includes('super-secret'), false);
  assert.match(retry.calls[0].url, /format=sarif/);
  assert.match(retry.calls[0].url, /artifactUri=/);

  const busy = mockFetch([
    { status: 503, headers: { 'retry-after': '0' }, body: JSON.stringify({ detail: 'busy', error: 'busy' }) },
    { status: 200, body: '{"ok":true}' },
  ]);
  await postCheck({
    origin: 'https://azcheck.p.rapidapi.com',
    host: 'azcheck.p.rapidapi.com',
    key: 'k',
    body: '{}',
    format: 'sarif',
    artifactUri: 'infra/main.bicep',
    fetchImpl: busy,
    sleepImpl: async () => {},
  });
  assert.equal(busy.calls.length, 2);

  const rejected = mockFetch([
    { status: 400, body: JSON.stringify({ detail: 'bad input', error: 'invalid_request' }) },
  ]);
  await assert.rejects(
    () => postCheck({
      origin: 'https://azcheck.p.rapidapi.com',
      host: 'azcheck.p.rapidapi.com',
      key: 'k',
      body: '{}',
      format: 'json',
      fetchImpl: rejected,
      sleepImpl: async () => { throw new Error('should not sleep'); },
    }),
    /invalid_request/,
  );
  assert.equal(rejected.calls.length, 1);
});

test('backoff is used when Retry-After is missing and attempts are capped', async () => {
  const fetchImpl = mockFetch([
    { status: 429, body: '{"detail":"again"}' },
    { status: 429, body: '{"detail":"again"}' },
    { status: 429, body: '{"detail":"again"}' },
  ]);
  const waits = [];
  await assert.rejects(
    () => postCheck({
      origin: 'https://azcheck.p.rapidapi.com',
      host: 'azcheck.p.rapidapi.com',
      key: 'k',
      body: '{}',
      format: 'json',
      fetchImpl,
      sleepImpl: async (ms) => { waits.push(ms); },
      maxAttempts: 3,
    }),
    /Gave up after 3 attempts/,
  );
  assert.deepEqual(waits, [1000, 2000]);
});

test('check URL is the contract endpoint', () => {
  const url = new URL(checkUrl('https://azcheck.p.rapidapi.com', 'sarif', 'infra/main.bicep'));
  assert.equal(url.pathname, '/v1/check');
  assert.equal(url.searchParams.get('format'), 'sarif');
  assert.equal(url.searchParams.get('artifactUri'), 'infra/main.bicep');
});

test('bicep asset names and compiler arguments', () => {
  assert.equal(bicepAssetName({ platform: 'linux', arch: 'x64', musl: false }), 'bicep-linux-x64');
  assert.equal(bicepAssetName({ platform: 'linux', arch: 'x64', musl: true }), 'bicep-linux-musl-x64');
  assert.equal(bicepAssetName({ platform: 'linux', arch: 'arm64', musl: false }), 'bicep-linux-arm64');
  assert.equal(bicepAssetName({ platform: 'darwin', arch: 'arm64' }), 'bicep-osx-arm64');
  assert.equal(bicepAssetName({ platform: 'win32', arch: 'x64' }), 'bicep-win-x64.exe');
  assert.deepEqual(compileArgs({ kind: 'bicep' }, '/t/main.bicep', 'template'), ['build', '/t/main.bicep', '--stdout']);
  assert.deepEqual(compileArgs({ kind: 'az' }, '/t/main.bicep', 'template'), ['bicep', 'build', '--file', '/t/main.bicep', '--stdout']);
  assert.deepEqual(
    compileArgs({ kind: 'bicep' }, '/t/main.bicepparam', 'params', '/tmp/params.json'),
    ['build-params', '/t/main.bicepparam', '--outfile', '/tmp/params.json'],
  );
  assert.equal(extractJson('\nwarning\n{"resources":[]}\n'), '{"resources":[]}');
});

test('CI installer pins the same Bicep version as the action', () => {
  const script = fs.readFileSync(path.join(root, 'scripts', 'ci-install-bicep.sh'), 'utf8');
  assert.match(script, new RegExp(`version="${BICEP_VERSION}"`));
  assert.match(script, /bicep-linux-x64/);
});

test('downloads a Bicep CLI when bicep and Azure CLI are missing', async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'azcheck-bicep-'));
  const script = '#!/bin/sh\nif [ "$1" = "--version" ]; then echo "Bicep CLI version test"; exit 0; fi\nexit 1\n';
  let requested = '';
  const tool = await ensureBicep({ RUNNER_TEMP: dir }, {
    probe: async () => false,
    fetch: async (url) => {
      requested = url;
      return { ok: true, status: 200, arrayBuffer: async () => Buffer.from(script) };
    },
  });
  assert.match(requested, new RegExp(`/v${BICEP_VERSION}/bicep-linux-`));
  assert.equal(tool.kind, 'bicep');
  const version = await tool.spawn(tool.command, ['--version']);
  assert.equal(version.code, 0);
  assert.match(version.stdout, /Bicep CLI version test/);
});

test('redacts the API key and an empty workspace still writes SARIF', async () => {
  assert.equal(redact('key=super-secret tail', 'super-secret'), 'key=*** tail');
  const workspace = fs.mkdtempSync(path.join(os.tmpdir(), 'azcheck-empty-'));
  const output = path.join(workspace, 'output.txt');
  const summary = path.join(workspace, 'summary.md');
  const code = await run({
    INPUT_RAPIDAPI_KEY: 'super-secret',
    INPUT_FAIL_ON: 'none',
    INPUT_PATH: DEFAULT_PATH,
    GITHUB_WORKSPACE: workspace,
    GITHUB_OUTPUT: output,
    GITHUB_STEP_SUMMARY: summary,
  });
  assert.equal(code, 0);
  const sarif = JSON.parse(fs.readFileSync(path.join(workspace, 'azcheck.sarif'), 'utf8'));
  assert.equal(sarif.version, '2.1.0');
  assert.equal(sarif.runs[0].results.length, 0);
  const written = fs.readFileSync(output, 'utf8');
  assert.match(written, /sarif-file=azcheck\.sarif/);
  assert.match(written, /findings=0/);
  assert.match(written, /min-compliance-score=\n/);
  assert.equal(written.includes('super-secret'), false);
  assert.match(fs.readFileSync(summary, 'utf8'), /No templates were scanned/);

  const escaped = await run({
    INPUT_RAPIDAPI_KEY: 'super-secret',
    INPUT_SARIF_FILE: '../out.sarif',
    GITHUB_WORKSPACE: workspace,
  });
  assert.equal(escaped, 1);
});
