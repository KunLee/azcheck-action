'use strict';

const { spawn, spawnSync } = require('child_process');
const fs = require('fs');
const http = require('http');
const os = require('os');
const path = require('path');

const root = path.join(__dirname, '..');
const SECRET = 'test-rapidapi-key-should-not-leak';

function copyFixtures(destination) {
  fs.cpSync(path.join(root, 'test', 'fixtures'), destination, { recursive: true });
  const header = '{"$schema":"https://schema.management.azure.com/schemas/2019-04-01/deploymentTemplate.json#","contentVersion":"1.0.0.0","resources":[],"pad":"';
  fs.writeFileSync(path.join(destination, 'big.json'), `${header}${'a'.repeat(2 * 1024 * 1024)}"}`);
  fs.mkdirSync(path.join(destination, 'node_modules', 'pkg'), { recursive: true });
  fs.writeFileSync(path.join(destination, 'node_modules', 'pkg', 'hidden.bicep'), "param name string = 'hidden'\n");
}

function sarifFor(artifactUri) {
  const driver = {
    name: 'azcheck-api',
    version: '0.2.0',
    informationUri: 'https://rapidapi.com/KK-FrF6vHHgD/api/azcheck',
    rules: [],
  };
  if (artifactUri.endsWith('.bicep')) {
    driver.rules = [{ id: 'AZR-ST-005', shortDescription: { text: 'Public network access' } }];
    return {
      $schema: 'https://raw.githubusercontent.com/oasis-tcs/sarif-spec/main/sarif-2.1/schema/sarif-schema-2.1.0.json',
      version: '2.1.0',
      runs: [{
        tool: { driver },
        properties: {
          complianceScore: 80,
          governanceScore: 70,
          reportId: 'bicep',
          privacy: 'Templates are not stored.',
          notices: ['Storage account name was copied through.'],
          severityCounts: {
            complianceScore: 80,
            status: 'fail',
            governanceScore: 70,
            findingCount: 1,
            bySeverity: { critical: 0, high: 1, medium: 0, low: 0, info: 0 },
          },
        },
        results: [{
          ruleId: 'AZR-ST-005',
          level: 'error',
          properties: { severity: 'High', outcome: 'fail' },
          message: { text: 'Storage allows public network access.' },
          locations: [{
            physicalLocation: {
              artifactLocation: { uri: 'azure-template.json' },
              region: { startLine: 1 },
            },
          }],
        }],
      }],
    };
  }
  if (artifactUri.endsWith('app.json')) {
    driver.rules = [{ id: 'AZR-KV-004', shortDescription: { text: 'Key Vault public network' } }];
    return {
      version: '2.1.0',
      runs: [{
        tool: { driver },
        properties: {
          complianceScore: 100,
          governanceScore: 60,
          reportId: 'app',
          privacy: 'Templates are not stored.',
          severityCounts: {
            complianceScore: 100,
            status: 'fail',
            governanceScore: 60,
            findingCount: 1,
            bySeverity: { critical: 1, high: 0, medium: 0, low: 0, info: 0 },
          },
        },
        results: [{
          ruleId: 'AZR-KV-004',
          level: 'error',
          properties: { severity: 'Critical', outcome: 'fail' },
          message: { text: 'Key Vault allows public network access.' },
          locations: [{
            physicalLocation: {
              artifactLocation: { uri: 'azure-template.json' },
              region: { startLine: 1 },
            },
          }],
        }],
      }],
    };
  }
  return {
    version: '2.1.0',
    runs: [{
      tool: { driver },
      properties: {
        complianceScore: 100,
        governanceScore: 100,
        reportId: 'arm',
        privacy: 'Templates are not stored.',
        notices: ['One copy loop was truncated.'],
        severityCounts: {
          complianceScore: 100,
          status: 'incomplete',
          governanceScore: 100,
          findingCount: 1,
          unknownChecks: 1,
          bySeverity: { critical: 0, high: 0, medium: 0, low: 0, info: 1 },
        },
      },
      results: [{
        ruleId: 'AZR-EXPR-001',
        level: 'note',
        properties: { severity: 'Info', outcome: 'unknown' },
        message: { text: 'An expression could not be evaluated.' },
        locations: [{
          physicalLocation: {
            artifactLocation: { uri: 'azure-template.json' },
            region: { startLine: 1 },
          },
        }],
      }],
    }],
  };
}

function startStub(port) {
  const requests = [];
  let hits = 0;
  const server = http.createServer((req, res) => {
    const chunks = [];
    req.on('data', (chunk) => chunks.push(chunk));
    req.on('end', () => {
      const url = new URL(req.url, 'http://127.0.0.1');
      const record = {
        method: req.method,
        path: url.pathname,
        format: url.searchParams.get('format'),
        artifactUri: url.searchParams.get('artifactUri'),
        host: req.headers['x-rapidapi-host'],
        key: req.headers['x-rapidapi-key'],
        contentType: req.headers['content-type'],
        body: Buffer.concat(chunks).toString('utf8'),
      };
      requests.push(record);
      if (req.method === 'GET' && url.pathname === '/health') {
        res.writeHead(200, { 'Content-Type': 'text/plain' });
        res.end('ok');
        return;
      }
      hits += 1;
      if (hits === 1) {
        res.writeHead(429, { 'Content-Type': 'application/problem+json', 'Retry-After': '0' });
        res.end(JSON.stringify({
          type: 'https://azcheck.dev/problems/rate-limited',
          title: 'Too Many Requests',
          status: 429,
          detail: 'slow down',
          error: 'rate_limited',
        }));
        return;
      }
      if (url.pathname !== '/v1/check' || record.format !== 'sarif') {
        res.writeHead(record.format === 'sarif' ? 404 : 400, { 'Content-Type': 'application/problem+json' });
        res.end(JSON.stringify({ detail: 'only format=sarif is accepted by this stub', error: 'invalid_format' }));
        return;
      }
      res.writeHead(200, { 'Content-Type': 'application/sarif+json' });
      res.end(JSON.stringify(sarifFor(record.artifactUri)));
    });
  });
  return new Promise((resolve) => {
    server.listen(port || 0, '127.0.0.1', () => {
      resolve({ server, requests, port: server.address().port });
    });
  });
}

function bicepPath() {
  const found = spawnSync('bicep', ['--version'], { encoding: 'utf8' });
  if (found.status === 0) return null;
  const candidates = ['/tmp/bicep-linux-x64', path.join(os.homedir(), '.azcheck', 'bicep')];
  for (const candidate of candidates) {
    if (fs.existsSync(candidate)) {
      const bin = fs.mkdtempSync(path.join(os.tmpdir(), 'azcheck-path-'));
      fs.symlinkSync(candidate, path.join(bin, 'bicep'));
      return bin;
    }
  }
  return null;
}

function runAction(env) {
  return new Promise((resolve, reject) => {
    const child = spawn(process.execPath, [path.join(root, 'src', 'index.js')], {
      cwd: root,
      env,
      stdio: ['ignore', 'pipe', 'pipe'],
    });
    let stdout = '';
    let stderr = '';
    child.stdout.setEncoding('utf8');
    child.stderr.setEncoding('utf8');
    child.stdout.on('data', (chunk) => { stdout += chunk; });
    child.stderr.on('data', (chunk) => { stderr += chunk; });
    child.on('error', reject);
    child.on('close', (code) => resolve({ code, stdout, stderr }));
  });
}

function assert(condition, message) {
  if (!condition) throw new Error(message);
}

async function main() {
  const workspace = fs.mkdtempSync(path.join(os.tmpdir(), 'azcheck-self-'));
  copyFixtures(workspace);
  const stub = await startStub();
  const output = path.join(workspace, 'github-output.txt');
  const summary = path.join(workspace, 'summary.md');
  const extraPath = bicepPath();
  const env = {
    ...process.env,
    'INPUT_RAPIDAPI-KEY': SECRET,
    INPUT_PATH: '**/*.bicep,**/azuredeploy.json',
    'INPUT_PARAMETERS-FILE': '',
    'INPUT_FAIL-ON': 'high',
    'INPUT_MIN-SCORE': '',
    'INPUT_SARIF-FILE': 'azcheck.sarif',
    'INPUT_API-HOST': 'azcheck.p.rapidapi.com',
    AZCHECK_API_BASE: `http://127.0.0.1:${stub.port}`,
    GITHUB_WORKSPACE: workspace,
    GITHUB_OUTPUT: output,
    GITHUB_STEP_SUMMARY: summary,
    PATH: extraPath ? `${extraPath}${path.delimiter}${process.env.PATH}` : process.env.PATH,
  };

  try {
    const first = await runAction(env);
    const leaked = `${first.stdout}\n${first.stderr}`.split('\n')
      .filter((line) => line.includes(SECRET) && !line.startsWith('::add-mask::'));
    assert(leaked.length === 0, `API key was written outside the mask command:\n${leaked.join('\n')}`);
    assert(first.stdout.includes('::add-mask::'), 'expected ::add-mask:: for the RapidAPI key');
    assert(first.code === 1, `expected fail-on high to exit 1, got ${first.code}\n${first.stdout}\n${first.stderr}`);
    assert(first.stdout.includes('over the 2 MB limit'), 'expected the oversized template to be skipped');
    assert(!first.stdout.includes('stfromparam001'), 'parameter values must not be written to the log');
    assert(!first.stdout.includes('supportsHttpsTrafficOnly'), 'template bodies must not be written to the log');

    const sarif = JSON.parse(fs.readFileSync(path.join(workspace, 'azcheck.sarif'), 'utf8'));
    const uris = [];
    for (const result of sarif.runs[0].results) {
      for (const location of result.locations || []) {
        uris.push(location.physicalLocation.artifactLocation.uri);
      }
    }
    assert(uris.includes('infra/main.bicep'), `SARIF did not point at the Bicep source: ${uris.join(', ')}`);
    assert(!uris.includes('azure-template.json'), 'SARIF still uses the API default artifact uri');
    assert(sarif.runs[0].results.some((result) => result.ruleId === 'AZR-ST-005'), 'expected the Bicep finding to be merged');

    const summaryText = fs.readFileSync(summary, 'utf8');
    assert(summaryText.includes('infra/main.bicep'), 'summary is missing the Bicep file');
    assert(summaryText.includes('| 80 |'), 'summary is missing the compliance score');
    assert(summaryText.includes('| 70 |'), 'summary is missing the governance score');
    assert(summaryText.includes('| 60 |'), 'summary is missing the Key Vault governance score');
    assert(!summaryText.includes(SECRET), 'summary contains the API key');
    const outputText = fs.readFileSync(output, 'utf8');
    assert(outputText.includes('findings=3'), outputText);
    assert(summaryText.includes('incomplete'), 'a score of 100 must not be shown as pass when status is incomplete');
    assert(summaryText.includes('Storage account name was copied through.'), 'summary dropped SARIF notices');
    assert(sarif.runs[0].properties.notices.some((notice) => notice.uri === 'infra/main.bicep' && notice.message.includes('Storage account name')), 'merged SARIF dropped notices');
    assert(outputText.includes('min-compliance-score=80'), outputText);
    assert(!outputText.includes(SECRET), 'GITHUB_OUTPUT contains the API key');

    assert(stub.requests.length === 4, `expected 1 retry plus 3 SARIF checks, got ${stub.requests.length}`);
    const scanned = stub.requests.filter((request) => request.path === '/v1/check' && request.key === SECRET);
    assert(scanned.length === 4, `expected every call to carry the key, got ${scanned.length}`);
    assert(scanned.every((request) => request.format === 'sarif'), 'expected only format=sarif');
    for (const request of scanned) {
      assert(request.method === 'POST', 'expected POST');
      assert(request.host === 'azcheck.p.rapidapi.com', `unexpected host ${request.host}`);
      assert(String(request.contentType).includes('application/json'), 'expected JSON content type');
      assert(request.artifactUri, 'expected artifactUri on the check URL');
    }
    const bodies = new Map();
    for (const request of scanned) bodies.set(request.artifactUri, JSON.parse(request.body));
    const bicepBody = bodies.get('infra/main.bicep');
    assert(bicepBody.template.resources[0].type === 'Microsoft.Storage/storageAccounts', 'Bicep was not compiled to ARM JSON');
    assert(bicepBody.parameters.parameters.storageName.value === 'stfromparam001', 'bicepparam values were not sent');
    const armBody = bodies.get('infra/azuredeploy.json');
    assert(armBody.parameters.parameters.storageName.value === 'starmparam001', 'ARM parameters file was not sent');
    assert(armBody.template.resources[0].type === 'Microsoft.Storage/storageAccounts', 'ARM template was not sent');
    const appBody = bodies.get('nested/app.json');
    assert(appBody.template === undefined, 'a template without parameters should be posted as the template itself');
    assert(appBody.resources[0].type === 'Microsoft.KeyVault/vaults', 'schema-detected template was not sent');
    assert(![...bodies.keys()].some((name) => name.includes('hidden.bicep') || name.endsWith('notes.json') || name.endsWith('big.json')), 'skipped files were sent');

    fs.writeFileSync(output, '');
    fs.writeFileSync(summary, '');
    const scoreGate = await runAction({ ...env, 'INPUT_FAIL-ON': 'none', 'INPUT_MIN-SCORE': '90' });
    assert(scoreGate.code === 1, `expected min-score to fail, got ${scoreGate.code}\n${scoreGate.stdout}`);

    fs.writeFileSync(output, '');
    const passing = await runAction({ ...env, 'INPUT_FAIL-ON': 'none', 'INPUT_MIN-SCORE': '', INPUT_OVERSIZE: 'warn' });
    assert(passing.code === 0, `expected fail-on none to pass, got ${passing.code}\n${passing.stdout}\n${passing.stderr}`);
    console.log('self-test passed');
  } finally {
    await new Promise((resolve) => stub.server.close(resolve));
  }
}

async function serve(port) {
  const stub = await startStub(port);
  console.log(`mocked azcheck listening on ${stub.port}`);
  await new Promise(() => {});
}

const serveFlag = process.argv.indexOf('--serve');
const entry = serveFlag === -1
  ? main()
  : serve(Number(process.argv[serveFlag + 1]) || 8765);

entry.catch((err) => {
  console.error(err.stack || err.message);
  process.exitCode = 1;
});
