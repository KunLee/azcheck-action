'use strict';

const assert = require('node:assert/strict');
const fs = require('fs');
const os = require('os');
const path = require('path');
const test = require('node:test');
const { run } = require('../src/azcheck');
const { applyLineLocations, indexJsonLines, parseBicepDeclarations } = require('../src/lines');

const fixtures = path.join(__dirname, 'lines-fixtures');
const bicepText = fs.readFileSync(path.join(fixtures, 'several.bicep'), 'utf8');
const compiledText = fs.readFileSync(path.join(fixtures, 'several.json'), 'utf8');
// Real response from the API (format=sarif) for the compiled template above.
const sarifText = fs.readFileSync(path.join(fixtures, 'several.sarif.json'), 'utf8');

const bicepLines = bicepText.split('\n');
const jsonLines = compiledText.split('\n');
const lineOfSymbol = (symbol) => bicepLines.findIndex((line) => new RegExp('^resource ' + symbol + ' ').test(line)) + 1;

// logicalLocations name -> Bicep symbol
const SYMBOL_BY_NAME = {
  stfirstlines: 'first',
  stseconddev: 'second',
  stloopa: 'looped',
  stloopb: 'looped',
  kvlines001: 'vault',
  stthirdlines: 'third',
};

function regionLines(sarif) {
  const byName = new Map();
  for (const result of sarif.runs[0].results) {
    const name = result.locations[0].logicalLocations[0].name;
    if (!byName.has(name)) byName.set(name, new Set());
    byName.get(name).add(result.locations[0].physicalLocation.region.startLine);
  }
  return byName;
}

test('indexJsonLines finds the line where each wanted value starts', () => {
  const text = '{\n  "a": 1,\n  "resources": [\n    {\n      "name": "x"\n    },\n    { "name": "y" },\n    [\n      1\n    ]\n  ],\n  "k/ey": {\n    "z": true\n  }\n}\n';
  const wanted = new Set(['', '/resources', '/resources/0', '/resources/1', '/resources/2', '/k~1ey', '/k~1ey/z', '/missing']);
  const found = indexJsonLines(text, wanted);
  assert.equal(found.get(''), 1);
  assert.equal(found.get('/resources'), 3);
  assert.equal(found.get('/resources/0'), 4);
  assert.equal(found.get('/resources/1'), 7);
  assert.equal(found.get('/resources/2'), 8);
  assert.equal(found.get('/k~1ey'), 12);
  assert.equal(found.get('/k~1ey/z'), 13);
  assert.equal(found.has('/missing'), false);
});

test('indexJsonLines is not fooled by braces, quotes and newlines escaped inside strings, or by CRLF', () => {
  const text = '{\r\n  "resources": [\r\n    { "name": "a}\\"{[", "note": "line\\nbreak" },\r\n    {\r\n      "name": "b"\r\n    }\r\n  ]\r\n}\r\n';
  const found = indexJsonLines(text, new Set(['/resources/0', '/resources/1']));
  assert.equal(found.get('/resources/0'), 3);
  assert.equal(found.get('/resources/1'), 4);
});

test('Bicep declarations: type, line and name pieces, with comments, existing and nested resources handled', () => {
  const declarations = parseBicepDeclarations(bicepText);
  assert.deepEqual(declarations.map((d) => d.symbol), ['first', 'second', 'looped', 'vault', 'third', 'blobs']);
  for (const declaration of declarations) {
    assert.match(bicepLines[declaration.line - 1], new RegExp('resource ' + declaration.symbol + ' '));
  }
  const bySymbol = Object.fromEntries(declarations.map((d) => [d.symbol, d]));
  assert.equal(bySymbol.first.type, 'Microsoft.Storage/storageAccounts');
  assert.equal(bySymbol.first.literalName, 'stfirstlines');
  assert.equal(bySymbol.second.literalName, null);
  assert.deepEqual(bySymbol.second.pieces, ['stsecond']);
  assert.deepEqual(bySymbol.looped.pieces, ['stloop']);
  assert.equal(bySymbol.vault.type, 'Microsoft.KeyVault/vaults');
  assert.equal(bySymbol.blobs.type, 'Microsoft.Storage/storageAccounts/blobServices');
  assert.equal(bySymbol.blobs.literalName, 'default');
  assert.equal(declarations.some((d) => d.symbol === 'decoy' || d.symbol === 'existingAccount'), false);
});

test('Bicep modules and multi-line strings are read, and a resource word inside a string is ignored', () => {
  const text = [
    "var note = '''",
    "resource fake 'Microsoft.Storage/storageAccounts@2023-01-01' = {}",
    "'''",
    "var line = 'resource alsofake \\'x\\' = {'",
    "module app 'app.bicep' = {",
    "  name: 'appdeploy'",
    '}',
    "resource real 'Microsoft.Storage/storageAccounts@2023-01-01' = {",
    "  name: '\${prefix}real'",
    '}',
  ].join('\n');
  const declarations = parseBicepDeclarations(text);
  assert.deepEqual(declarations.map((d) => [d.kind, d.symbol, d.line]), [['module', 'app', 5], ['resource', 'real', 8]]);
  assert.equal(declarations[0].type, 'Microsoft.Resources/deployments');
  assert.equal(declarations[0].literalName, 'appdeploy');
  assert.deepEqual(declarations[1].pieces, ['real']);
});

test('Bicep: every finding lands on the declaration of its own resource, even though Bicep reordered them', () => {
  const sarif = JSON.parse(sarifText);
  const before = sarif.runs[0].results.length;
  assert.ok(before > 10);
  const moved = applyLineLocations(sarif, { kind: 'bicep', sourceText: bicepText, compiledText, wrapped: false });
  assert.equal(moved, before);
  const byName = regionLines(sarif);
  assert.equal(byName.size, Object.keys(SYMBOL_BY_NAME).length);
  for (const [name, lines] of byName) {
    assert.deepEqual([...lines], [lineOfSymbol(SYMBOL_BY_NAME[name])], name);
  }
  // Three storage accounts and a loop share a type. Their lines are all different.
  const distinct = new Set([...byName.values()].map((lines) => [...lines][0]));
  assert.equal(distinct.size, 5);
});

test('ARM JSON: every finding lands on the line where its resource object starts', () => {
  const sarif = JSON.parse(sarifText);
  const moved = applyLineLocations(sarif, { kind: 'json', sourceText: compiledText, compiledText, wrapped: false });
  assert.equal(moved, sarif.runs[0].results.length);
  const expectedName = { stfirstlines: 'stfirstlines', stseconddev: "stsecond{0}", stloopa: 'stloop{0}', stloopb: 'stloop{0}', kvlines001: 'kvlines001', stthirdlines: 'stthirdlines' };
  for (const [name, lines] of regionLines(sarif)) {
    assert.equal(lines.size, 1, name);
    const line = [...lines][0];
    assert.equal(jsonLines[line - 1].trim(), '{', name);
    // the resource object's own "name" is within its first few lines
    const head = jsonLines.slice(line, line + 12).join('\n');
    assert.ok(head.includes(expectedName[name]), name + ' near line ' + line);
  }
});

test('a pointer in a { template, parameters } body is read relative to the template', () => {
  const sarif = JSON.parse(sarifText);
  for (const result of sarif.runs[0].results) result.properties.templatePointer = '/template' + result.properties.templatePointer;
  const moved = applyLineLocations(sarif, { kind: 'bicep', sourceText: bicepText, compiledText, wrapped: true });
  assert.equal(moved, sarif.runs[0].results.length);
  assert.deepEqual([...regionLines(sarif).get('stfirstlines')], [lineOfSymbol('first')]);
  // Without the wrapper flag the same pointers do not resolve, so nothing moves.
  const again = JSON.parse(sarifText);
  for (const result of again.runs[0].results) result.properties.templatePointer = '/template' + result.properties.templatePointer;
  assert.equal(applyLineLocations(again, { kind: 'bicep', sourceText: bicepText, compiledText, wrapped: false }), 0);
});

test('Bicep: two declarations that cannot be told apart stay on line 1 instead of guessing', () => {
  const source = [
    "param a string",
    "param b string",
    "resource one 'Microsoft.Storage/storageAccounts@2023-01-01' = {",
    "  name: 'st\${a}'",
    '}',
    "resource two 'Microsoft.Storage/storageAccounts@2023-01-01' = {",
    "  name: 'st\${b}'",
    '}',
    "resource three 'Microsoft.Storage/storageAccounts@2023-01-01' = {",
    "  name: 'unique'",
    '}',
  ].join('\n');
  const compiled = JSON.stringify({
    resources: [
      { type: 'Microsoft.Storage/storageAccounts', name: "[format('st{0}', parameters('b'))]" },
      { type: 'Microsoft.Storage/storageAccounts', name: "[format('st{0}', parameters('a'))]" },
      { type: 'Microsoft.Storage/storageAccounts', name: 'unique' },
    ],
  });
  const result = (pointer) => ({
    ruleId: 'X',
    locations: [{ physicalLocation: { artifactLocation: { uri: 'main.bicep' }, region: { startLine: 1 } } }],
    properties: { templatePointer: pointer },
  });
  const sarif = { runs: [{ results: [result('/resources/0'), result('/resources/1'), result('/resources/2')] }] };
  const moved = applyLineLocations(sarif, { kind: 'bicep', sourceText: source, compiledText: compiled, wrapped: false });
  assert.equal(moved, 1);
  assert.deepEqual(sarif.runs[0].results.map((r) => r.locations[0].physicalLocation.region.startLine), [1, 1, 9]);
});

test('Bicep: a module and the resources compiled into it point at the module declaration', () => {
  const source = "module app 'app.bicep' = {\n  name: 'appdeploy'\n}\nresource s 'Microsoft.Storage/storageAccounts@2023-01-01' = {\n  name: 'stx'\n}\n";
  const compiled = JSON.stringify({
    resources: [
      { type: 'Microsoft.Storage/storageAccounts', name: 'stx' },
      { type: 'Microsoft.Resources/deployments', name: 'appdeploy', properties: { template: { resources: [{ type: 'Microsoft.Storage/storageAccounts', name: 'inner' }] } } },
    ],
  });
  const make = (pointer) => ({ locations: [{ physicalLocation: { region: { startLine: 1 } } }], properties: { templatePointer: pointer } });
  const sarif = { runs: [{ results: [make('/resources/0'), make('/resources/1'), make('/resources/1/properties/template/resources/0')] }] };
  applyLineLocations(sarif, { kind: 'bicep', sourceText: source, compiledText: compiled, wrapped: false });
  assert.deepEqual(sarif.runs[0].results.map((r) => r.locations[0].physicalLocation.region.startLine), [4, 1, 1]);
});

test('ARM JSON: a symbolic-name template and nested deployments resolve by pointer', () => {
  const text = '{\n  "languageVersion": "2.0",\n  "resources": {\n    "alpha": {\n      "type": "x"\n    },\n    "beta": {\n      "type": "Microsoft.Resources/deployments",\n      "properties": {\n        "template": {\n          "resources": [\n            { "type": "y" }\n          ]\n        }\n      }\n    }\n  }\n}\n';
  const make = (pointer) => ({ locations: [{ physicalLocation: { region: { startLine: 1 } } }], properties: { templatePointer: pointer } });
  const sarif = { runs: [{ results: [make('/resources/alpha'), make('/resources/beta'), make('/resources/beta/properties/template/resources/0')] }] };
  applyLineLocations(sarif, { kind: 'json', sourceText: text, compiledText: text, wrapped: false });
  assert.deepEqual(sarif.runs[0].results.map((r) => r.locations[0].physicalLocation.region.startLine), [4, 7, 7]);
});

test('results without a usable pointer are left alone', () => {
  const make = (properties) => ({ locations: [{ physicalLocation: { region: { startLine: 1 } } }], properties });
  const sarif = { runs: [{ results: [make({}), make({ templatePointer: '' }), make({ templatePointer: '/nope/0' }), make({ templatePointer: 'resources/0' })] }] };
  assert.equal(applyLineLocations(sarif, { kind: 'json', sourceText: '{"resources":[]}', compiledText: '{}', wrapped: false }), 0);
  assert.deepEqual(sarif.runs[0].results.map((r) => r.locations[0].physicalLocation.region.startLine), [1, 1, 1, 1]);
});

test('run(): the merged SARIF has line-level locations for Bicep and for ARM JSON', async () => {
  const workspace = fs.mkdtempSync(path.join(os.tmpdir(), 'azcheck-lines-'));
  fs.mkdirSync(path.join(workspace, 'infra'));
  fs.writeFileSync(path.join(workspace, 'infra', 'several.bicep'), bicepText);
  fs.writeFileSync(path.join(workspace, 'infra', 'arm.json'), compiledText);
  const spawnStub = async (command, args) => {
    if (args.includes('--version') || args.includes('version')) return { code: 0, stdout: 'Bicep CLI version 0.49.2\n', stderr: '' };
    if (args[0] === 'build' && args.includes('--stdout')) return { code: 0, stdout: compiledText, stderr: '' };
    return { code: 1, stdout: '', stderr: 'unexpected ' + args.join(' ') };
  };
  const calls = [];
  const fetchStub = async (url) => {
    calls.push(String(url));
    return {
      status: 200,
      ok: true,
      headers: { get: () => null },
      text: async () => sarifText,
      arrayBuffer: async () => Buffer.from(sarifText),
    };
  };
  const env = {
    'INPUT_RAPIDAPI-KEY': 'super-secret',
    'INPUT_FAIL-ON': 'none',
    INPUT_PATH: 'infra/several.bicep,infra/arm.json',
    'INPUT_SARIF-FILE': 'out.sarif',
    GITHUB_WORKSPACE: workspace,
    GITHUB_STEP_SUMMARY: path.join(workspace, 'summary.md'),
  };
  assert.equal(await run(env, { spawn: spawnStub, fetch: fetchStub }), 0);
  assert.equal(calls.length, 2);
  const merged = JSON.parse(fs.readFileSync(path.join(workspace, 'out.sarif'), 'utf8'));
  const results = merged.runs[0].results;
  const bicepResults = results.filter((r) => r.locations[0].physicalLocation.artifactLocation.uri === 'infra/several.bicep');
  const armResults = results.filter((r) => r.locations[0].physicalLocation.artifactLocation.uri === 'infra/arm.json');
  assert.ok(bicepResults.length > 0 && armResults.length > 0);
  const first = bicepResults.find((r) => r.locations[0].logicalLocations[0].name === 'stfirstlines');
  assert.equal(first.locations[0].physicalLocation.region.startLine, lineOfSymbol('first'));
  const third = bicepResults.find((r) => r.locations[0].logicalLocations[0].name === 'stthirdlines');
  assert.equal(third.locations[0].physicalLocation.region.startLine, lineOfSymbol('third'));
  const armFirst = armResults.find((r) => r.locations[0].logicalLocations[0].name === 'stfirstlines');
  assert.equal(jsonLines[armFirst.locations[0].physicalLocation.region.startLine - 1].trim(), '{');
  assert.ok(armFirst.locations[0].physicalLocation.region.startLine > 1);
});
