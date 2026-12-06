'use strict';

const assert = require('node:assert/strict');
const fs = require('fs');
const os = require('os');
const path = require('path');
const test = require('node:test');
const crypto = require('crypto');
const {
  BICEP_VERSION,
  BICEP_SHA256,
  DEFAULT_PATH,
  MAX_BODY_BYTES,
  bicepAssetName,
  buildRequestBody,
  checkUrl,
  compileArgs,
  decodeBuffer,
  discoverTemplates,
  ensureBicep,
  extractJson,
  gateFailures,
  input,
  inputEnvName,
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
  renderSummary,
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
  fs.writeFileSync(path.join(workspace, 'payload.txt'), '[{"type":"Microsoft.Storage/storageAccounts","apiVersion":"2023-01-01"}]\n');
  fs.writeFileSync(path.join(workspace, 'infra', 'main.json'), `${JSON.stringify({
    $schema: 'https://schema.management.azure.com/schemas/2019-04-01/deploymentTemplate.json#',
    metadata: { _generator: { name: 'bicep', version: '0.49.2' } },
    resources: [],
  })}\n`);
  fs.mkdirSync(path.join(workspace, 'other'));
  fs.writeFileSync(path.join(workspace, 'other', 'compiled.json'), `${JSON.stringify({
    $schema: 'https://schema.management.azure.com/schemas/2019-04-01/deploymentTemplate.json#',
    metadata: { _generator: { name: 'bicep' } },
    resources: [],
  })}\n`);

  const found = await discoverTemplates(workspace, DEFAULT_PATH);
  assert.deepEqual(found.templates.map((file) => file.rel), ['app.json', 'infra/azuredeploy.json', 'infra/main.bicep', 'other/compiled.json']);
  assert.ok(found.notices.some((notice) => notice.includes('infra/main.json') && notice.includes('infra/main.bicep')));
  assert.deepEqual(found.parameterFiles, ['infra/azuredeploy.parameters.json', 'infra/main.bicepparam']);

  const explicitJson = await discoverTemplates(workspace, 'infra/main.json');
  assert.deepEqual(explicitJson.templates.map((file) => file.rel), ['infra/main.json']);
  const exactText = await discoverTemplates(workspace, 'payload.txt');
  assert.deepEqual(exactText.templates.map((file) => file.rel), ['payload.txt']);

  const exact = await discoverTemplates(workspace, 'resources.json');
  assert.deepEqual(exact.templates.map((file) => file.rel), ['resources.json']);

  const notes = await discoverTemplates(workspace, 'notes.json');
  assert.deepEqual(notes.templates, []);
  assert.equal(notes.notices.length, 1);
});

test('oversize fails the step unless oversize=warn', async () => {
  const workspace = fs.mkdtempSync(path.join(os.tmpdir(), 'azcheck-oversize-'));
  const header = '{"$schema":"https://schema.management.azure.com/schemas/2019-04-01/deploymentTemplate.json#","pad":"';
  fs.writeFileSync(path.join(workspace, 'big.json'), `${header}${'a'.repeat(MAX_BODY_BYTES)}"}`);
  const base = {
    'INPUT_RAPIDAPI-KEY': 'super-secret',
    'INPUT_FAIL-ON': 'none',
    INPUT_PATH: 'big.json',
    GITHUB_WORKSPACE: workspace,
    GITHUB_STEP_SUMMARY: path.join(workspace, 'summary.md'),
  };
  assert.equal(await run(base), 1);
  assert.match(fs.readFileSync(base.GITHUB_STEP_SUMMARY, 'utf8'), /over the 2 MB limit/);
  fs.writeFileSync(base.GITHUB_STEP_SUMMARY, '');
  assert.equal(await run({ ...base, INPUT_OVERSIZE: 'warn' }), 0);
});

test('oversize applies to compiled output, HTTP 413, and the resource cap', async () => {
  const arm = '{"$schema":"https://schema.management.azure.com/schemas/2019-04-01/deploymentTemplate.json#","resources":[]}\n';
  const passSarif = JSON.stringify({
    version: '2.1.0',
    runs: [{
      tool: { driver: { name: 'azcheck-api', rules: [] } },
      properties: {
        complianceScore: 100,
        severityCounts: { status: 'pass', bySeverity: { critical: 0, high: 0, medium: 0, low: 0, info: 0 } },
      },
      results: [],
    }],
  });
  const problem = (status, error, detail) => ({
    status,
    headers: {},
    body: JSON.stringify({ status, error, title: 'Problem', detail }),
  });

  const compiled = fs.mkdtempSync(path.join(os.tmpdir(), 'azcheck-compiled-'));
  fs.writeFileSync(path.join(compiled, 'main.bicep'), "param name string = 'x'\n");
  const huge = `{"$schema":"https://schema.management.azure.com/schemas/2019-04-01/deploymentTemplate.json#","resources":[],"pad":"${'a'.repeat(MAX_BODY_BYTES)}"}`;
  const bicepSpawn = async (command, args) => {
    if (args.includes('--version') || args.includes('version')) return { code: 0, stdout: 'Bicep CLI version 0.49.2\n', stderr: '' };
    if (args[0] === 'build' && args.includes('--stdout')) return { code: 0, stdout: huge, stderr: '' };
    return { code: 1, stdout: '', stderr: `unexpected ${command} ${args.join(' ')}` };
  };
  const compiledFetch = mockFetch([]);
  const compiledEnv = {
    'INPUT_RAPIDAPI-KEY': 'super-secret',
    'INPUT_FAIL-ON': 'none',
    INPUT_PATH: 'main.bicep',
    GITHUB_WORKSPACE: compiled,
    GITHUB_STEP_SUMMARY: path.join(compiled, 'summary.md'),
  };
  assert.equal(await run(compiledEnv, { spawn: bicepSpawn, fetch: compiledFetch }), 1);
  assert.match(fs.readFileSync(compiledEnv.GITHUB_STEP_SUMMARY, 'utf8'), /request body is \d+ bytes, over the 2 MB limit/);
  assert.equal(compiledFetch.calls.length, 0);
  fs.writeFileSync(compiledEnv.GITHUB_STEP_SUMMARY, '');
  assert.equal(await run({ ...compiledEnv, INPUT_OVERSIZE: 'warn' }, { spawn: bicepSpawn, fetch: compiledFetch }), 0);
  assert.match(fs.readFileSync(compiledEnv.GITHUB_STEP_SUMMARY, 'utf8'), /#### Skipped/);

  const limited = fs.mkdtempSync(path.join(os.tmpdir(), 'azcheck-413-'));
  fs.writeFileSync(path.join(limited, 'a-wide.json'), arm);
  fs.writeFileSync(path.join(limited, 'ok.json'), arm);
  const limitedEnv = {
    'INPUT_RAPIDAPI-KEY': 'super-secret',
    'INPUT_FAIL-ON': 'none',
    INPUT_PATH: '*.json',
    GITHUB_WORKSPACE: limited,
    GITHUB_STEP_SUMMARY: path.join(limited, 'summary.md'),
  };
  const tooLarge = problem(413, 'payload_too_large', 'Request body exceeds 2097152 bytes.');
  const accepted = { status: 200, headers: {}, body: passSarif };
  const failFetch = mockFetch([tooLarge, accepted]);
  assert.equal(await run(limitedEnv, { fetch: failFetch }), 1);
  const failedSummary = fs.readFileSync(limitedEnv.GITHUB_STEP_SUMMARY, 'utf8');
  assert.match(failedSummary, /payload_too_large/);
  assert.match(failedSummary, /#### Errors/);
  assert.match(failedSummary, /ok\.json/);
  fs.writeFileSync(limitedEnv.GITHUB_STEP_SUMMARY, '');
  const warnFetch = mockFetch([tooLarge, accepted]);
  assert.equal(await run({ ...limitedEnv, INPUT_OVERSIZE: 'warn' }, { fetch: warnFetch }), 0);
  const warnedSummary = fs.readFileSync(limitedEnv.GITHUB_STEP_SUMMARY, 'utf8');
  assert.match(warnedSummary, /#### Skipped/);
  assert.match(warnedSummary, /payload_too_large/);
  assert.doesNotMatch(warnedSummary, /#### Errors/);

  const capped = fs.mkdtempSync(path.join(os.tmpdir(), 'azcheck-cap-'));
  fs.writeFileSync(path.join(capped, 'many.json'), arm);
  const capEnv = {
    'INPUT_RAPIDAPI-KEY': 'super-secret',
    'INPUT_FAIL-ON': 'none',
    INPUT_PATH: 'many.json',
    GITHUB_WORKSPACE: capped,
    GITHUB_STEP_SUMMARY: path.join(capped, 'summary.md'),
  };
  const cap = problem(400, 'invalid_request', 'A single check accepts at most 2000 resources.');
  assert.equal(await run(capEnv, { fetch: mockFetch([cap]) }), 1);
  assert.match(fs.readFileSync(capEnv.GITHUB_STEP_SUMMARY, 'utf8'), /at most 2000 resources/);
  fs.writeFileSync(capEnv.GITHUB_STEP_SUMMARY, '');
  assert.equal(await run({ ...capEnv, INPUT_OVERSIZE: 'warn' }, { fetch: mockFetch([cap]) }), 0);
  assert.match(fs.readFileSync(capEnv.GITHUB_STEP_SUMMARY, 'utf8'), /#### Skipped/);

  const invalid = problem(400, 'invalid_request', 'Body must be an ARM template object.');
  fs.writeFileSync(capEnv.GITHUB_STEP_SUMMARY, '');
  assert.equal(await run({ ...capEnv, INPUT_OVERSIZE: 'warn' }, { fetch: mockFetch([invalid]) }), 1);
  assert.match(fs.readFileSync(capEnv.GITHUB_STEP_SUMMARY, 'utf8'), /#### Errors/);
});

test('API error bodies are redacted in the job summary and the log', async () => {
  const workspace = fs.mkdtempSync(path.join(os.tmpdir(), 'azcheck-redact-'));
  fs.writeFileSync(
    path.join(workspace, 'main.json'),
    '{"$schema":"https://schema.management.azure.com/schemas/2019-04-01/deploymentTemplate.json#","resources":[]}\n',
  );
  const summaryPath = path.join(workspace, 'summary.md');
  const lines = [];
  const original = console.log;
  console.log = (...args) => {
    lines.push(args.map(String).join(' '));
  };
  let code;
  try {
    code = await run({
      'INPUT_RAPIDAPI-KEY': 'super-secret',
      'INPUT_FAIL-ON': 'none',
      INPUT_PATH: 'main.json',
      GITHUB_WORKSPACE: workspace,
      GITHUB_STEP_SUMMARY: summaryPath,
    }, {
      fetch: async () => ({
        status: 400,
        headers: { get: () => null },
        text: async () => JSON.stringify({ detail: 'rejected super-secret' }),
      }),
    });
  } finally {
    console.log = original;
  }
  assert.equal(code, 1);
  const summary = fs.readFileSync(summaryPath, 'utf8');
  assert.equal(summary.includes('super-secret'), false);
  assert.match(summary, /rejected \*\*\*/);
  const leaked = lines.filter((line) => line.includes('super-secret') && !line.startsWith('::add-mask::'));
  assert.deepEqual(leaked, []);
});

test('UTF-16 LE and BE templates are decoded and sent as UTF-8', async () => {
  const fixtures = path.join(root, 'test', 'fixtures', 'encoding');
  const le = fs.readFileSync(path.join(fixtures, 'utf16-le.json'));
  const be = fs.readFileSync(path.join(fixtures, 'utf16-be.json'));
  assert.deepEqual([...le.subarray(0, 2)], [0xff, 0xfe]);
  assert.deepEqual([...be.subarray(0, 2)], [0xfe, 0xff]);
  for (const bytes of [le, be]) {
    const text = decodeBuffer(bytes);
    assert.equal(text.includes('\u0000'), false);
    assert.equal(text.charCodeAt(0), 0x7b);
    const doc = JSON.parse(text);
    assert.equal(doc.resources[0].type, 'Microsoft.Storage/storageAccounts');
  }
  assert.equal(JSON.parse(decodeBuffer(le)).resources[0].name, 'utf16le');
  assert.equal(JSON.parse(decodeBuffer(be)).resources[0].name, 'utf16be');

  const found = await discoverTemplates(fixtures, DEFAULT_PATH);
  assert.deepEqual(found.templates.map((file) => file.rel).sort(), ['utf16-be.json', 'utf16-le.json']);

  const pass = JSON.stringify({
    version: '2.1.0',
    runs: [{
      tool: { driver: { name: 'azcheck-api', rules: [] } },
      properties: {
        complianceScore: 100,
        severityCounts: { status: 'pass', bySeverity: { critical: 0, high: 0, medium: 0, low: 0, info: 0 } },
      },
      results: [],
    }],
  });
  const fetchImpl = mockFetch([
    { status: 200, body: pass },
    { status: 200, body: pass },
  ]);
  const summary = path.join(os.tmpdir(), `azcheck-utf16-${process.pid}.md`);
  fs.writeFileSync(summary, '');
  assert.equal(await run({
    'INPUT_RAPIDAPI-KEY': 'super-secret',
    'INPUT_FAIL-ON': 'none',
    GITHUB_WORKSPACE: fixtures,
    GITHUB_STEP_SUMMARY: summary,
  }, { fetch: fetchImpl }), 0);
  assert.equal(fetchImpl.calls.length, 2);
  const bodies = fetchImpl.calls.map((call) => JSON.parse(call.init.body));
  assert.deepEqual(bodies.map((body) => body.resources[0].name).sort(), ['utf16be', 'utf16le']);
  for (const call of fetchImpl.calls) {
    assert.equal(call.init.body.includes('\u0000'), false);
    assert.equal(call.init.body.includes('\uFEFF'), false);
    assert.equal(call.init.body.charCodeAt(0), 0x7b);
  }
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
        severityCounts: {
          complianceScore: 1,
          governanceScore: 2,
          status: 'fail',
          findingCount: 7,
          bySeverity: { critical: 1, high: 2, medium: 0, low: 0, info: 4 },
        },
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
  assert.deepEqual(derived.bySeverity, { critical: 2, high: 0, medium: 1, low: 1, info: 1 });

  const named = readSarifScores({
    runs: [{
      properties: { complianceScore: 70, bySeverity: { critical: 0, high: 3, medium: 0, low: 0, info: 0 } },
      results: [{ level: 'error' }],
    }],
  });
  assert.equal(named.bySeverity.high, 3);
  assert.equal(named.bySeverity.critical, 0);

  const flat = readSarifScores({
    runs: [{
      properties: {
        complianceScore: 80,
        governanceScore: null,
        severityCounts: { critical: 0, high: 1, medium: 0, low: 0, info: 0 },
      },
      results: [],
    }],
  });
  assert.equal(flat.bySeverity.high, 1);
  assert.equal(flat.governanceScore, null);

  const exact = readSarifScores({
    runs: [{
      properties: { complianceScore: 50 },
      results: [
        { level: 'error', properties: { severity: 'High' } },
        { level: 'note', properties: { severity: 'Info' } },
        { level: 'warning', properties: { severity: 'HIGH' } },
      ],
    }],
  });
  assert.deepEqual(exact.bySeverity, { critical: 0, high: 2, medium: 0, low: 0, info: 1 });
  assert.deepEqual(gateFailures({
    failOn: 'critical',
    minScore: null,
    scanned: [{ summary: { bySeverity: exact.bySeverity }, complianceScore: 50 }],
  }), []);

  assert.throws(() => readSarifScores({ runs: [{ properties: {}, results: [] }] }), /complianceScore/);
});

test('critical fail-on, info versus low, status, and notices', () => {
  const critical = readSarifScores({
    runs: [{
      properties: {
        complianceScore: 40,
        severityCounts: {
          status: 'fail',
          complianceScore: 0,
          bySeverity: { critical: 1, high: 0, medium: 0, low: 0, info: 0 },
        },
      },
      results: [{ level: 'error', properties: { severity: 'Critical', outcome: 'fail' } }],
    }],
  });
  assert.equal(critical.bySeverity.critical, 1);
  assert.equal(critical.bySeverity.high, 0);
  assert.equal(critical.status, 'fail');
  assert.equal(critical.approximate, false);
  assert.equal(gateFailures({
    failOn: 'critical',
    minScore: null,
    scanned: [{ summary: { bySeverity: critical.bySeverity } }],
  }).length, 1);

  const high = readSarifScores({
    runs: [{
      properties: {
        complianceScore: 80,
        severityCounts: {
          status: 'fail',
          bySeverity: { critical: 0, high: 1, medium: 0, low: 0, info: 0 },
        },
      },
      results: [{ level: 'error', properties: { severity: 'High', outcome: 'fail' } }],
    }],
  });
  assert.deepEqual(gateFailures({
    failOn: 'critical',
    minScore: null,
    scanned: [{ summary: { bySeverity: high.bySeverity } }],
  }), []);
  assert.equal(gateFailures({
    failOn: 'high',
    minScore: null,
    scanned: [{ summary: { bySeverity: high.bySeverity } }],
  }).length, 1);

  const info = readSarifScores({
    runs: [{
      properties: { complianceScore: 100 },
      results: [{ level: 'note', properties: { severity: 'Info', outcome: 'Unknown' } }],
    }],
  });
  assert.equal(info.unknown, 1);
  assert.equal(info.error, 0);
  assert.equal(info.bySeverity.info, 0);
  assert.equal(info.bySeverity.low, 0);
  assert.deepEqual(info.failBySeverity, { critical: 0, high: 0, medium: 0, low: 0, info: 0 });
  assert.equal(info.status, 'incomplete');
  assert.equal(info.approximate, false);
  assert.deepEqual(gateFailures({
    failOn: 'low',
    minScore: null,
    scanned: [{ summary: { bySeverity: info.bySeverity, failBySeverity: info.failBySeverity } }],
  }), []);

  const low = readSarifScores({
    runs: [{
      properties: { complianceScore: 90 },
      results: [{ level: 'note', properties: { severity: 'Low', outcome: 'fail' } }],
    }],
  });
  assert.equal(low.bySeverity.low, 1);
  assert.equal(low.bySeverity.info, 0);
  assert.equal(low.status, 'fail');
  assert.equal(gateFailures({
    failOn: 'low',
    minScore: null,
    scanned: [{ summary: { bySeverity: low.bySeverity } }],
  }).length, 1);

  const rounded = readSarifScores({
    runs: [{ properties: { complianceScore: 100 }, results: [] }],
  });
  assert.equal(rounded.status, null);

  const levelOnly = readSarifScores({
    runs: [{
      properties: { complianceScore: 70 },
      results: [{ level: 'error' }, { level: 'note' }],
    }],
  });
  assert.equal(levelOnly.approximate, true);
  assert.equal(levelOnly.bySeverity.critical, 1);
  assert.equal(levelOnly.bySeverity.low, 1);
  assert.equal(levelOnly.bySeverity.info, 0);

  const merged = mergeSarif([{
    rel: 'infra/main.bicep',
    sarif: {
      version: '2.1.0',
      runs: [{
        tool: { driver: { name: 'azcheck-api', rules: [] } },
        properties: { notices: ['Copied 2 of 4 resources.'] },
        results: [],
      }],
    },
  }]);
  assert.deepEqual(merged.runs[0].properties.notices, [
    { uri: 'infra/main.bicep', message: 'Copied 2 of 4 resources.' },
  ]);
  const summary = renderSummary({
    scanned: [{
      rel: 'infra/main.bicep',
      complianceScore: 100,
      governanceScore: null,
      status: 'incomplete',
      approximate: true,
      notices: ['Copied 2 of 4 resources.'],
      unknown: 1,
      error: 2,
      summary: { bySeverity: { critical: 0, high: 0, medium: 0, low: 0, info: 1 } },
    }],
    skipped: [],
    errors: [],
  });
  assert.match(summary, /\| Unknown \| Error \|/);
  assert.match(summary, /\| 1 \| 2 \|/);
  assert.match(summary, /incomplete/);
  assert.match(summary, /Copied 2 of 4 resources/);
  assert.match(summary, /Severity counts are approximate/);
  assert.doesNotMatch(summary, /\|\s*pass\s*\|/);
});

test('only outcome Fail counts toward fail-on', () => {
  const scores = readSarifScores({
    runs: [{
      properties: {
        complianceScore: 100,
        severityCounts: {
          status: 'incomplete',
          bySeverity: { critical: 1, high: 1, medium: 0, low: 1, info: 1 },
        },
      },
      results: [
        { level: 'error', properties: { severity: 'Critical', outcome: 'Error' } },
        { level: 'error', properties: { severity: 'High', outcome: 'Unknown' } },
        { level: 'note', properties: { severity: 'Low', outcome: 'Note' } },
        { level: 'warning', properties: { severity: 'Medium', outcome: 'Fail' } },
      ],
    }],
  });
  assert.equal(scores.status, 'incomplete');
  assert.equal(scores.unknown, 1);
  assert.equal(scores.error, 1);
  assert.equal(scores.bySeverity.low, 1);
  assert.equal(scores.bySeverity.medium, 1);
  assert.equal(scores.bySeverity.critical, 0);
  assert.equal(scores.bySeverity.high, 0);
  assert.deepEqual(scores.failBySeverity, { critical: 0, high: 0, medium: 1, low: 0, info: 0 });
  assert.equal(scores.findings, 4);
  const scanned = [{ summary: { bySeverity: scores.bySeverity, failBySeverity: scores.failBySeverity } }];
  assert.deepEqual(gateFailures({ failOn: 'high', minScore: null, scanned }), []);
  assert.deepEqual(gateFailures({ failOn: 'critical', minScore: null, scanned }), []);
  assert.equal(gateFailures({ failOn: 'medium', minScore: null, scanned }).length, 1);
  assert.deepEqual(gateFailures({ failOn: 'low', minScore: null, scanned }).length, 1);

  const errorsOnly = readSarifScores({
    runs: [{
      properties: { complianceScore: 100 },
      results: [{ level: 'error', properties: { severity: 'Critical', outcome: 'Error' } }],
    }],
  });
  assert.equal(errorsOnly.status, null);
  assert.equal(errorsOnly.error, 1);
  assert.equal(errorsOnly.bySeverity.critical, 0);
});

test('OpenAPI SARIF example from azcheck-api f42b0bb', () => {
  const sarif = JSON.parse(fs.readFileSync(path.join(__dirname, 'fixtures', 'api', 'check-sarif.json'), 'utf8'));
  const scores = readSarifScores(sarif);
  assert.equal(scores.complianceScore, 80);
  assert.equal(scores.governanceScore, 67);
  assert.equal(scores.status, 'fail');
  assert.deepEqual(scores.failBySeverity, { critical: 0, high: 2, medium: 1, low: 0, info: 0 });
  assert.equal(scores.unknown, 0);
  assert.equal(scores.error, 0);
  assert.equal(scores.findings, 3);
  assert.equal(scores.approximate, false);
  const scanned = [{ summary: { bySeverity: scores.bySeverity, failBySeverity: scores.failBySeverity } }];
  assert.deepEqual(gateFailures({ failOn: 'critical', minScore: null, scanned }), []);
  assert.equal(gateFailures({ failOn: 'high', minScore: null, scanned }).length, 1);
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

test('action inputs keep hyphens, matching GitHub INPUT_ names', () => {
  const text = fs.readFileSync(path.join(root, 'action.yml'), 'utf8');
  const section = text.split(/^inputs:\n/m)[1].split(/^outputs:\n/m)[0];
  const names = [...section.matchAll(/^  ([A-Za-z0-9-]+):/gm)].map((match) => match[1]);
  assert.deepEqual(names, ['rapidapi-key', 'path', 'parameters-file', 'fail-on', 'min-score', 'oversize', 'sarif-file', 'api-host']);
  const env = {};
  for (const name of names) env[inputEnvName(name)] = `value-for-${name}`;
  for (const name of names) {
    assert.equal(inputEnvName(name), `INPUT_${name.toUpperCase()}`);
    assert.equal(input(env, name), `value-for-${name}`);
  }
  assert.equal(input({ INPUT_RAPIDAPI_KEY: 'underscore', 'INPUT_RAPIDAPI-KEY': 'hyphen' }, 'rapidapi-key'), 'hyphen');
  assert.equal(input({ INPUT_FAIL_ON: 'low' }, 'fail-on'), '');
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

  const gateway = mockFetch([
    { status: 502, body: 'bad gateway' },
    { status: 504, headers: { 'retry-after': '0' }, body: 'timeout' },
    { status: 200, body: '{"ok":true}' },
  ]);
  const gatewayWaits = [];
  await postCheck({
    origin: 'https://azcheck.p.rapidapi.com',
    host: 'azcheck.p.rapidapi.com',
    key: 'k',
    body: '{}',
    format: 'sarif',
    artifactUri: 'infra/main.bicep',
    fetchImpl: gateway,
    sleepImpl: async (ms) => { gatewayWaits.push(ms); },
  });
  assert.equal(gateway.calls.length, 3);
  assert.deepEqual(gatewayWaits, [1000, 0]);

  let networkCalls = 0;
  const networkWaits = [];
  await postCheck({
    origin: 'https://azcheck.p.rapidapi.com',
    host: 'azcheck.p.rapidapi.com',
    key: 'k',
    body: '{}',
    format: 'sarif',
    artifactUri: 'infra/main.bicep',
    fetchImpl: async () => {
      networkCalls += 1;
      if (networkCalls === 1) throw new Error('ECONNRESET');
      return { status: 200, headers: headers({}), text: async () => '{"ok":true}' };
    },
    sleepImpl: async (ms) => { networkWaits.push(ms); },
  });
  assert.equal(networkCalls, 2);
  assert.deepEqual(networkWaits, [1000]);

  const quotaHeader = mockFetch([
    { status: 429, headers: { 'x-ratelimit-requests-remaining': '0', 'retry-after': '30' }, body: '{"detail":"slow down"}' },
    { status: 200, body: '{"ok":true}' },
  ]);
  await assert.rejects(
    () => postCheck({
      origin: 'https://azcheck.p.rapidapi.com',
      host: 'azcheck.p.rapidapi.com',
      key: 'k',
      body: '{}',
      format: 'sarif',
      artifactUri: 'infra/main.bicep',
      fetchImpl: quotaHeader,
      sleepImpl: async () => { throw new Error('should not sleep'); },
    }),
    /monthly quota exceeded, upgrade the plan/,
  );
  assert.equal(quotaHeader.calls.length, 1);

  const quotaBody = mockFetch([
    { status: 429, body: JSON.stringify({ detail: 'You have exceeded the MONTHLY quota for Requests on your current plan' }) },
  ]);
  await assert.rejects(
    () => postCheck({
      origin: 'https://azcheck.p.rapidapi.com',
      host: 'azcheck.p.rapidapi.com',
      key: 'k',
      body: '{}',
      format: 'sarif',
      fetchImpl: quotaBody,
      sleepImpl: async () => { throw new Error('should not sleep'); },
    }),
    /monthly quota exceeded/,
  );
  assert.equal(quotaBody.calls.length, 1);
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
  assert.match(script, new RegExp(BICEP_SHA256['bicep-linux-x64']));
});

test('downloads a Bicep CLI when bicep and Azure CLI are missing', async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'azcheck-bicep-'));
  const script = '#!/bin/sh\nif [ "$1" = "--version" ]; then echo "Bicep CLI version test"; exit 0; fi\nexit 1\n';
  const digest = crypto.createHash('sha256').update(Buffer.from(script)).digest('hex');
  let requested = '';
  const tool = await ensureBicep({ RUNNER_TEMP: dir }, {
    probe: async () => false,
    platform: 'linux',
    arch: 'x64',
    musl: false,
    sha256: { 'bicep-linux-x64': digest },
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
  const lines = [];
  const original = console.log;
  console.log = (...args) => {
    lines.push(args.map(String).join(' '));
    original(...args);
  };
  let code;
  try {
    code = await run({
      'INPUT_RAPIDAPI-KEY': 'super-secret',
      'INPUT_FAIL-ON': 'none',
      INPUT_PATH: DEFAULT_PATH,
      GITHUB_WORKSPACE: workspace,
      GITHUB_OUTPUT: output,
      GITHUB_STEP_SUMMARY: summary,
    });
  } finally {
    console.log = original;
  }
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
  assert.ok(lines.some((line) => line.startsWith('::warning::') && line.includes('No templates were found.')));

  const escaped = await run({
    'INPUT_RAPIDAPI-KEY': 'super-secret',
    'INPUT_SARIF-FILE': '../out.sarif',
    GITHUB_WORKSPACE: workspace,
  });
  assert.equal(escaped, 1);
});
