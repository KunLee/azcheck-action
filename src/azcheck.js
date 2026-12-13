'use strict';

const crypto = require('crypto');
const fs = require('fs/promises');
const fsSync = require('fs');
const os = require('os');
const path = require('path');
const { spawn } = require('child_process');
const { applyLineLocations } = require('./lines');

const BICEP_VERSION = '0.49.2';
// SHA256 of the official v0.49.2 release assets from Azure/bicep.
const BICEP_SHA256 = {
  'bicep-linux-x64': '0ab9de90c2493f206f8281bae74f9ee2d5ed3605548dab1adf41fef185e1f7c5',
  'bicep-linux-arm64': '48d8f152bd78c8848a41a07ac2d12b573306d9329fc961a85354a98a95cc275e',
  'bicep-linux-musl-x64': '83f603c5760375ccd33a6a039db8b7947650171b937977f72e815a382e552c59',
  'bicep-osx-arm64': '8ae74a6cf9cbba0cb220c40cf0e955f98d59df950afab07c21b7bcb78c9c5d68',
  'bicep-osx-x64': '1403cd4b17178c40ee87a40222ce318a31a2b95db7bbcd964c03780cad89dc5e',
  'bicep-win-arm64.exe': '0576e45158736546ef16bf0f5f6403cb3ec88cc560b23f802bb9d48e0edf65ea',
  'bicep-win-x64.exe': 'acfff0453c9bcf442aa97103acbcd845ef366634e6ea2a2ba5734514409ce9c3',
};
const DEFAULT_PATH = '**/*.bicep,**/azuredeploy.json';
const DEFAULT_HOST = 'azcheck.p.rapidapi.com';
const DEFAULT_SARIF = 'azcheck.sarif';
const MAX_BODY_BYTES = 2 * 1024 * 1024;
const SARIF_SCHEMA = 'https://raw.githubusercontent.com/oasis-tcs/sarif-spec/main/sarif-2.1/schema/sarif-schema-2.1.0.json';
const FAIL_LEVELS = ['none', 'low', 'medium', 'high', 'critical'];
const SEVERITY_RANK = { low: 1, medium: 2, high: 3, critical: 4 };

class CheckError extends Error {
  constructor(message, status, options = {}) {
    super(message);
    this.name = 'CheckError';
    this.status = status;
    this.quota = Boolean(options.quota);
  }
}

function workflowEscape(value) {
  return String(value).replace(/%/g, '%25').replace(/\r/g, '%0D').replace(/\n/g, '%0A');
}

function redact(text, secret) {
  if (!secret) return String(text);
  return String(text).split(secret).join('***');
}

function maskSecret(secret) {
  console.log(`::add-mask::${workflowEscape(secret)}`);
}

function createLogger(secret) {
  const command = (text) => workflowEscape(redact(text, secret).replace(/\s+/g, ' ').trim());
  return {
    info(text) {
      console.log(redact(String(text), secret));
    },
    warn(text) {
      console.log(`::warning::${command(text)}`);
    },
    error(text) {
      console.log(`::error::${command(text)}`);
    },
  };
}

function inputEnvName(name) {
  // Match @actions/core: uppercase the input name and replace spaces only.
  // GitHub keeps hyphens, so rapidapi-key arrives as INPUT_RAPIDAPI-KEY.
  return `INPUT_${name.replace(/ /g, '_').toUpperCase()}`;
}

function input(env, name) {
  const key = inputEnvName(name);
  if (env[key] === undefined || env[key] === null) return '';
  return String(env[key]);
}

function normalizeRel(value) {
  return String(value).trim().replace(/\\/g, '/').replace(/^\.\//, '').replace(/\/+/g, '/');
}

function splitList(value) {
  return String(value)
    .split(/[\n,]/)
    .map((part) => part.trim())
    .filter(Boolean);
}

function stripBom(text) {
  const value = String(text);
  return value.charCodeAt(0) === 0xfeff ? value.slice(1) : value;
}

// The API accepts UTF-8 and UTF-16 input that starts with a BOM. Files are
// decoded here and sent as UTF-8 with the BOM removed.
function decodeBuffer(buffer) {
  const bytes = Buffer.isBuffer(buffer) ? buffer : Buffer.from(buffer || []);
  if (bytes.length >= 3 && bytes[0] === 0xef && bytes[1] === 0xbb && bytes[2] === 0xbf) {
    return bytes.subarray(3).toString('utf8');
  }
  if (bytes.length >= 2 && bytes[0] === 0xff && bytes[1] === 0xfe) {
    const end = bytes.length - ((bytes.length - 2) % 2);
    return bytes.subarray(2, end).toString('utf16le');
  }
  if (bytes.length >= 2 && bytes[0] === 0xfe && bytes[1] === 0xff) {
    const end = bytes.length - ((bytes.length - 2) % 2);
    return new TextDecoder('utf-16be').decode(bytes.subarray(2, end));
  }
  return bytes.toString('utf8');
}

async function readText(full) {
  return decodeBuffer(await fs.readFile(full));
}

function hasWildcard(pattern) {
  return pattern.includes('*') || pattern.includes('?');
}

function matchPart(text, pattern) {
  function walk(textIndex, patternIndex) {
    if (patternIndex === pattern.length) return textIndex === text.length;
    if (pattern[patternIndex] === '*') {
      for (let index = textIndex; index <= text.length; index += 1) {
        if (walk(index, patternIndex + 1)) return true;
      }
      return false;
    }
    if (textIndex === text.length) return false;
    if (pattern[patternIndex] === '?' || pattern[patternIndex] === text[textIndex]) {
      return walk(textIndex + 1, patternIndex + 1);
    }
    return false;
  }
  return walk(0, 0);
}

function matchSegs(segments, patterns) {
  if (patterns.length === 0) return segments.length === 0;
  if (patterns[0] === '**') {
    if (matchSegs(segments, patterns.slice(1))) return true;
    if (segments.length === 0) return false;
    return matchSegs(segments.slice(1), patterns);
  }
  if (segments.length === 0) return false;
  if (!matchPart(segments[0], patterns[0])) return false;
  return matchSegs(segments.slice(1), patterns.slice(1));
}

function matchGlob(rel, pattern) {
  const normalized = normalizeRel(rel);
  const glob = normalizeRel(pattern);
  if (!glob) return false;
  return matchSegs(
    normalized.split('/').filter(Boolean),
    glob.split('/').filter(Boolean),
  );
}

function stemOf(rel) {
  const base = path.posix.basename(normalizeRel(rel));
  const lower = base.toLowerCase();
  if (lower.endsWith('.bicepparam')) return base.slice(0, -'.bicepparam'.length);
  if (lower.endsWith('.parameters.json')) return base.slice(0, -'.parameters.json'.length);
  if (lower.endsWith('.bicep')) return base.slice(0, -'.bicep'.length);
  if (lower.endsWith('.json')) return base.slice(0, -'.json'.length);
  return base;
}

function schemaFromHead(head) {
  const match = String(head).match(/"\$schema"\s*:\s*"([^"]+)"/);
  return match ? match[1] : '';
}

function classify(rel, head) {
  const base = path.posix.basename(rel).toLowerCase();
  if (base.endsWith('.bicepparam')) return 'parameters';
  if (base.endsWith('.bicep')) return 'bicep';
  if (!base.endsWith('.json')) return 'other';
  const schema = schemaFromHead(head);
  if (/deploymentparameters/i.test(schema) || base.endsWith('.parameters.json')) return 'parameters';
  if (/deploymenttemplate/i.test(schema) || base === 'azuredeploy.json') return 'arm';
  return 'json';
}

function looksLikeSubmission(text) {
  let doc;
  try {
    doc = JSON.parse(stripBom(text));
  } catch {
    return false;
  }
  if (Array.isArray(doc)) return doc.every((item) => item && typeof item === 'object');
  if (!doc || typeof doc !== 'object') return false;
  if (Array.isArray(doc.resources) || doc.template || (doc.type && doc.apiVersion)) return true;
  return typeof doc.$schema === 'string' && /deploymenttemplate/i.test(doc.$schema);
}

function toRel(root, full) {
  const rel = path.relative(root, full);
  if (!rel || rel.startsWith('..') || path.isAbsolute(rel)) return null;
  return rel.split(path.sep).join('/');
}

async function readHead(full, bytes = 65536) {
  const handle = await fs.open(full, 'r');
  try {
    const buffer = Buffer.alloc(bytes);
    const { bytesRead } = await handle.read(buffer, 0, bytes, 0);
    return decodeBuffer(buffer.subarray(0, bytesRead));
  } finally {
    await handle.close();
  }
}

function isCandidateFile(name, rel, patterns) {
  if (/\.(?:bicepparam|bicep|json)$/i.test(name)) return true;
  return patterns.some((pattern) => !hasWildcard(pattern) && normalizeRel(pattern) === rel);
}

async function listFiles(root, patterns) {
  const found = [];
  async function walk(dir) {
    let entries;
    try {
      entries = await fs.readdir(dir, { withFileTypes: true });
    } catch {
      return;
    }
    for (const entry of entries) {
      if (entry.name === '.git' || entry.name === 'node_modules') continue;
      const full = path.join(dir, entry.name);
      if (entry.isSymbolicLink()) continue;
      if (entry.isDirectory()) await walk(full);
      else if (entry.isFile()) {
        const rel = toRel(root, full);
        if (rel && isCandidateFile(entry.name, rel, patterns)) found.push(full);
      }
    }
  }
  await walk(root);
  return found;
}

function siblingBicep(rel) {
  const dir = path.posix.dirname(rel);
  const prefix = dir === '.' ? '' : `${dir}/`;
  return `${prefix}${stemOf(rel)}.bicep`;
}

function isBicepGenerated(text) {
  return /"_generator"\s*:\s*\{[^}]*"name"\s*:\s*"bicep"/i.test(String(text));
}

async function generatedBesideBicep(workspace, rel, full, head, size) {
  const sibling = siblingBicep(rel);
  if (!(await fileExists(path.resolve(workspace, sibling)))) return null;
  if (isBicepGenerated(head)) return sibling;
  if (size > MAX_BODY_BYTES) return null;
  let text;
  try {
    text = await readText(full);
  } catch {
    return null;
  }
  if (isBicepGenerated(text)) return sibling;
  try {
    const doc = JSON.parse(stripBom(text));
    const name = doc && doc.metadata && doc.metadata._generator && doc.metadata._generator.name;
    if (String(name || '').toLowerCase() === 'bicep') return sibling;
  } catch {
    return null;
  }
  return null;
}

async function discoverTemplates(workspace, pathInput) {
  const input = String(pathInput || '').trim() || DEFAULT_PATH;
  const patterns = splitList(input);
  if (patterns.length === 0) throw new Error('path did not include any glob.');
  const schemaScan = input === DEFAULT_PATH;
  const templates = [];
  const parameterFiles = [];
  const notices = [];
  for (const full of await listFiles(workspace, patterns)) {
    const rel = toRel(workspace, full);
    if (!rel) continue;
    const [stat, head] = await Promise.all([fs.stat(full), readHead(full)]);
    const kind = classify(rel, head);
    if (kind === 'parameters') {
      parameterFiles.push(rel);
      continue;
    }
    const matched = patterns.some((pattern) => matchGlob(rel, pattern));
    const exact = patterns.find((pattern) => matchGlob(rel, pattern) && !hasWildcard(pattern));
    if (kind === 'other' && !exact) continue;
    let include = false;
    if (kind === 'bicep' && matched) include = true;
    else if (kind === 'arm' && (matched || schemaScan)) include = true;
    else if (exact) {
      if (stat.size > MAX_BODY_BYTES) include = true;
      else include = looksLikeSubmission(await readText(full));
      if (!include) notices.push(`${rel} is not an ARM template, compiled Bicep JSON, or resource array.`);
    }
    if (!include) continue;
    if (!exact && kind === 'arm') {
      const sibling = await generatedBesideBicep(workspace, rel, full, head, stat.size);
      if (sibling) {
        notices.push(`${rel} is Bicep-generated JSON beside ${sibling}, so only the .bicep file is scanned.`);
        continue;
      }
    }
    const skip = stat.size > MAX_BODY_BYTES
      ? `file is ${stat.size} bytes, over the 2 MB limit`
      : null;
    templates.push({ rel, full, kind, skip });
  }
  templates.sort((left, right) => left.rel.localeCompare(right.rel));
  parameterFiles.sort((left, right) => left.localeCompare(right));
  return { templates, parameterFiles, notices };
}

function parseParametersSpec(raw) {
  const text = String(raw ?? '').trim();
  if (!text) return { mode: 'sidecar' };
  const lines = text.split(/\r?\n/).map((line) => line.trim()).filter((line) => line && !line.startsWith('#'));
  if (lines.length === 0) return { mode: 'sidecar' };
  if (lines.some((line) => line.includes('='))) {
    const map = new Map();
    for (const line of lines) {
      const index = line.indexOf('=');
      if (index === -1) throw new Error(`parameters-file line is missing '=': ${line}`);
      const template = normalizeRel(line.slice(0, index));
      const parameters = normalizeRel(line.slice(index + 1));
      if (!template || !parameters) throw new Error(`parameters-file mapping is incomplete: ${line}`);
      map.set(template, parameters);
    }
    return { mode: 'map', map };
  }
  if (lines.length === 1 && !hasWildcard(lines[0])) return { mode: 'one', file: normalizeRel(lines[0]) };
  return { mode: 'globs', patterns: lines.map(normalizeRel) };
}

async function fileExists(full) {
  try {
    await fs.access(full);
    return true;
  } catch {
    return false;
  }
}

async function sidecarFor(workspace, templateRel) {
  const dir = path.posix.dirname(templateRel);
  const prefix = dir === '.' ? '' : `${dir}/`;
  const stem = stemOf(templateRel);
  const names = templateRel.toLowerCase().endsWith('.bicep')
    ? [`${stem}.bicepparam`, `${stem}.parameters.json`]
    : [`${stem}.parameters.json`, `${stem}.bicepparam`];
  for (const name of names) {
    const rel = `${prefix}${name}`;
    if (await fileExists(path.resolve(workspace, rel))) return rel;
  }
  return null;
}

function sameStem(templateRel, parameterRel) {
  return path.posix.dirname(templateRel) === path.posix.dirname(parameterRel)
    && stemOf(templateRel) === stemOf(parameterRel);
}

function preferParameter(templateRel, candidates) {
  if (candidates.length <= 1) return candidates[0] || null;
  const suffix = templateRel.toLowerCase().endsWith('.bicep') ? '.bicepparam' : '.parameters.json';
  const preferred = candidates.filter((rel) => rel.toLowerCase().endsWith(suffix));
  if (preferred.length === 1) return preferred[0];
  throw new Error(`Multiple parameter files match ${templateRel}: ${candidates.join(', ')}`);
}

async function resolveParameterPaths({ workspace, templates, parameterFiles, spec }) {
  if (spec.mode === 'one') {
    if (!(await fileExists(path.resolve(workspace, spec.file)))) {
      throw new Error(`parameters-file was not found: ${spec.file}`);
    }
    return templates.map((template) => ({ template, parameters: spec.file }));
  }
  if (spec.mode === 'map') {
    const pairs = [];
    for (const template of templates) {
      if (spec.map.has(template.rel)) {
        const parameters = spec.map.get(template.rel);
        if (!(await fileExists(path.resolve(workspace, parameters)))) {
          throw new Error(`parameters file for ${template.rel} was not found: ${parameters}`);
        }
        pairs.push({ template, parameters });
      } else {
        pairs.push({ template, parameters: await sidecarFor(workspace, template.rel) });
      }
    }
    return pairs;
  }
  if (spec.mode === 'globs') {
    const matched = parameterFiles.filter((rel) => spec.patterns.some((pattern) => matchGlob(rel, pattern)));
    return templates.map((template) => ({
      template,
      parameters: preferParameter(template.rel, matched.filter((rel) => sameStem(template.rel, rel))),
    }));
  }
  const pairs = [];
  for (const template of templates) {
    pairs.push({ template, parameters: await sidecarFor(workspace, template.rel) });
  }
  return pairs;
}

function buildRequestBody(templateText, parametersText) {
  const template = JSON.parse(stripBom(templateText));
  if (!parametersText) return JSON.stringify(template);
  const parameters = JSON.parse(stripBom(parametersText));
  if (!parameters || typeof parameters !== 'object' || Array.isArray(parameters)) {
    throw new Error('parameters file must be a JSON object in ARM parameters-file shape.');
  }
  return JSON.stringify({ template, parameters });
}

function isValidArtifactUri(uri) {
  if (!uri || uri.length > 260) return false;
  if (uri.startsWith('/') || uri.includes('..') || uri.includes(':') || uri.includes('\\')) return false;
  return ![...uri].some((character) => character.charCodeAt(0) < 32);
}

function parseRetryAfter(header, now = Date.now()) {
  if (header === undefined || header === null) return null;
  const text = String(header).trim();
  if (!text) return null;
  if (/^\d+(\.\d+)?$/.test(text)) return Math.round(Number(text) * 1000);
  const when = Date.parse(text);
  if (Number.isNaN(when)) return null;
  return Math.max(0, when - now);
}

function isSizeLimit(status, message) {
  if (status === 413) return true;
  return /2 MB limit|payload[_ ]too[_ ]large|exceeds \d+ bytes|larger than the configured limit|at most \d+ resources|more than \d+ (?:items|symbolic names)/i.test(String(message || ''));
}

function problemMessage(status, text) {
  const trimmed = stripBom(text || '').trim();
  try {
    const doc = JSON.parse(trimmed);
    const detail = doc.detail || doc.message || doc.title || '';
    const code = doc.error ? ` ${doc.error}` : '';
    const requestId = doc.requestId ? ` requestId=${doc.requestId}` : '';
    return `HTTP ${status}${code}: ${detail}${requestId}`.trim();
  } catch {
    return `HTTP ${status}: ${trimmed.slice(0, 400)}`;
  }
}

function checkUrl(origin, format, artifactUri) {
  const url = new URL('/v1/check', `${origin.replace(/\/+$/, '')}/`);
  url.searchParams.set('format', format);
  if (artifactUri) url.searchParams.set('artifactUri', artifactUri);
  return url.toString();
}

function sleep(ms) {
  return new Promise((resolve) => {
    setTimeout(resolve, ms);
  });
}

const RETRYABLE_STATUS = new Set([429, 502, 503, 504]);

function isMonthlyQuota(status, text, headers) {
  if (status !== 429) return false;
  const remaining = headers && typeof headers.get === 'function'
    ? headers.get('x-ratelimit-requests-remaining')
    : null;
  if (remaining !== null && remaining !== undefined && String(remaining).trim() === '0') return true;
  return /monthly quota|quota exceeded|exceeded the [^\n]{0,80}quota/i.test(String(text || ''));
}

async function postCheck({
  origin,
  host,
  key,
  body,
  format,
  artifactUri,
  fetchImpl = globalThis.fetch,
  sleepImpl = sleep,
  maxAttempts = 5,
}) {
  if (artifactUri && !isValidArtifactUri(artifactUri)) {
    throw new CheckError(`artifactUri must be a relative file path such as infra/main.bicep. Received ${artifactUri}.`, 400);
  }
  const url = checkUrl(origin, format, artifactUri);
  let backoff = 1000;
  let lastStatus = 429;
  let lastError = 'HTTP 429: azcheck did not accept the template.';
  for (let attempt = 1; attempt <= maxAttempts; attempt += 1) {
    let response;
    try {
      response = await fetchImpl(url, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'X-RapidAPI-Key': key,
          'X-RapidAPI-Host': host,
        },
        body,
        // Do not follow redirects. A redirect would resend X-RapidAPI-Key to another host.
        redirect: 'error',
        signal: AbortSignal.timeout(120000),
      });
    } catch (err) {
      lastStatus = 0;
      lastError = `azcheck request failed: ${err.name || 'Error'} ${err.message || ''}`.trim();
      if (attempt === maxAttempts) break;
      await sleepImpl(Math.min(backoff, 60000));
      backoff = Math.min(backoff * 2, 60000);
      continue;
    }
    const text = await response.text();
    if (isMonthlyQuota(response.status, text, response.headers)) {
      throw new CheckError(
        `monthly quota exceeded, upgrade the plan. ${problemMessage(response.status, text)}`,
        429,
        { quota: true },
      );
    }
    if (RETRYABLE_STATUS.has(response.status)) {
      lastStatus = response.status;
      lastError = problemMessage(response.status, text);
      if (attempt === maxAttempts) break;
      const parsed = parseRetryAfter(response.headers.get('retry-after'));
      const wait = Math.min(parsed === null ? backoff : parsed, 60000);
      await sleepImpl(wait);
      backoff = Math.min(backoff * 2, 60000);
      continue;
    }
    if (response.status < 200 || response.status >= 300) {
      throw new CheckError(problemMessage(response.status, text), response.status);
    }
    try {
      return JSON.parse(stripBom(text));
    } catch {
      throw new CheckError(`azcheck returned HTTP ${response.status} but the body was not JSON.`, response.status);
    }
  }
  throw new CheckError(`${lastError} Gave up after ${maxAttempts} attempts.`, lastStatus);
}

function rewriteSarifUris(sarif, uri) {
  const copy = JSON.parse(JSON.stringify(sarif));
  const point = (location) => {
    if (!location || typeof location !== 'object') return;
    if (!location.physicalLocation) location.physicalLocation = {};
    if (!location.physicalLocation.artifactLocation) location.physicalLocation.artifactLocation = {};
    location.physicalLocation.artifactLocation.uri = uri;
    if (!location.physicalLocation.region) location.physicalLocation.region = { startLine: 1 };
  };
  for (const run of copy.runs || []) {
    for (const result of run.results || []) {
      if (!Array.isArray(result.locations) || result.locations.length === 0) {
        result.locations = [{ physicalLocation: { artifactLocation: { uri }, region: { startLine: 1 } } }];
      } else {
        for (const location of result.locations) point(location);
      }
      for (const location of result.relatedLocations || []) point(location);
    }
    for (const artifact of run.artifacts || []) {
      if (artifact.location) artifact.location.uri = uri;
    }
  }
  return copy;
}

function mergeSarif(parts) {
  if (!parts.length) {
    return {
      $schema: SARIF_SCHEMA,
      version: '2.1.0',
      runs: [{ tool: { driver: { name: 'azcheck-api', rules: [] } }, results: [] }],
    };
  }
  const rules = [];
  const seen = new Set();
  const results = [];
  const notices = [];
  let driver = { name: 'azcheck-api' };
  let capturedDriver = false;
  let schema = SARIF_SCHEMA;
  for (const part of parts) {
    if (part.sarif && part.sarif.$schema) schema = part.sarif.$schema;
    for (const run of (part.sarif && part.sarif.runs) || []) {
      const runDriver = run.tool && run.tool.driver;
      if (runDriver && !capturedDriver) {
        driver = { ...runDriver };
        capturedDriver = true;
      }
      for (const rule of (runDriver && runDriver.rules) || []) {
        if (!rule || !rule.id || seen.has(rule.id)) continue;
        seen.add(rule.id);
        rules.push(rule);
      }
      for (const result of run.results || []) results.push(result);
      for (const message of noticeMessages(run.properties)) {
        notices.push({ uri: part.rel, message });
      }
    }
  }
  const run = { tool: { driver: { ...driver, rules } }, results };
  if (notices.length > 0) run.properties = { notices };
  return {
    $schema: schema,
    version: '2.1.0',
    runs: [run],
  };
}

function severityCount(bySeverity, name) {
  if (!bySeverity || typeof bySeverity !== 'object') return 0;
  if (typeof bySeverity[name] === 'number') return bySeverity[name];
  const key = Object.keys(bySeverity).find((candidate) => candidate.toLowerCase() === name);
  return key ? Number(bySeverity[key]) || 0 : 0;
}

// SARIF level collapses Critical with High (error) and Low with Info (note).
// When a result has no properties.severity, fail closed: an error may be
// critical, and a note may be low.
const LEVEL_TO_SEVERITY = {
  error: 'critical',
  warning: 'medium',
  note: 'low',
  none: 'info',
};

function emptySeverityCounts() {
  return { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
}

function normalizeSeverity(value) {
  const text = String(value || '').trim().toLowerCase();
  return Object.hasOwn(emptySeverityCounts(), text) ? text : null;
}

function countsFromResults(sarif) {
  const counts = emptySeverityCounts();
  let approximate = false;
  for (const run of (sarif && sarif.runs) || []) {
    for (const result of run.results || []) {
      const fromProperty = result.properties && normalizeSeverity(result.properties.severity);
      if (fromProperty) {
        counts[fromProperty] += 1;
        continue;
      }
      // Level is only a last resort. error covers critical and high; note covers low and info.
      approximate = true;
      const level = String(result.level || 'none').trim().toLowerCase();
      counts[LEVEL_TO_SEVERITY[level] || 'info'] += 1;
    }
  }
  return { counts, approximate };
}

function normalizeStatus(value) {
  const text = String(value || '').trim().toLowerCase();
  if (text === 'pass' || text === 'incomplete' || text === 'fail') return text;
  return null;
}

function normalizeOutcome(value) {
  const text = String(value || '').trim().toLowerCase();
  if (text === 'fail' || text === 'unknown' || text === 'error' || text === 'note') return text;
  return null;
}

function resultList(sarif) {
  const results = [];
  for (const run of (sarif && sarif.runs) || []) {
    for (const result of run.results || []) results.push(result);
  }
  return results;
}

function statusFromOutcomes(sarif) {
  const results = resultList(sarif);
  if (results.length === 0) return null;
  let recognized = 0;
  let fail = false;
  let unknown = false;
  let error = false;
  for (const result of results) {
    const outcome = normalizeOutcome(result.properties && result.properties.outcome);
    if (!outcome) continue;
    recognized += 1;
    if (outcome === 'fail') fail = true;
    else if (outcome === 'unknown') unknown = true;
    else if (outcome === 'error') error = true;
  }
  if (recognized === 0) return null;
  // Same order as the API: failed checks, then unknown checks. An Error
  // finding does not lower the score and is not a pass.
  if (fail) return 'fail';
  if (unknown) return 'incomplete';
  if (error) return null;
  if (recognized === results.length) return 'pass';
  return null;
}

function severityOfResult(result) {
  const fromProperty = result.properties && normalizeSeverity(result.properties.severity);
  if (fromProperty) return { severity: fromProperty, approximate: false };
  const level = String(result.level || 'none').trim().toLowerCase();
  return { severity: LEVEL_TO_SEVERITY[level] || 'info', approximate: true };
}

// Outcome is Title case on the API (Fail, Unknown, Error, Note) and compared
// case-insensitively. Only Fail feeds fail-on. Unknown and Error are counted
// on their own. Note is shown in its severity column and does not fail the step.
function countsFromOutcomes(sarif) {
  const results = resultList(sarif);
  if (!results.some((result) => normalizeOutcome(result.properties && result.properties.outcome))) {
    return null;
  }
  const display = emptySeverityCounts();
  const failOnly = emptySeverityCounts();
  let unknown = 0;
  let error = 0;
  let approximate = false;
  for (const result of results) {
    const outcome = normalizeOutcome(result.properties && result.properties.outcome);
    if (outcome === 'unknown') {
      unknown += 1;
      continue;
    }
    if (outcome === 'error') {
      error += 1;
      continue;
    }
    const classified = severityOfResult(result);
    if (classified.approximate) approximate = true;
    if (outcome === 'note') {
      display[classified.severity] += 1;
      continue;
    }
    // Fail, or a result with no outcome in a report that otherwise has them.
    failOnly[classified.severity] += 1;
    display[classified.severity] += 1;
  }
  return { display, failOnly, unknown, error, approximate };
}

function noticeMessages(properties) {
  const raw = properties && properties.notices;
  if (!Array.isArray(raw)) return [];
  const messages = [];
  for (const item of raw) {
    if (typeof item === 'string' && item.trim()) messages.push(item.trim());
    else if (item && typeof item.message === 'string' && item.message.trim()) messages.push(item.message.trim());
  }
  return messages;
}

function hasSeverityKeys(value) {
  if (!value || typeof value !== 'object' || Array.isArray(value)) return false;
  return ['critical', 'high', 'medium', 'low', 'info'].some((name) => {
    const key = Object.keys(value).find((candidate) => candidate.toLowerCase() === name);
    return key !== undefined && typeof value[key] === 'number';
  });
}

function copyCounts(bag) {
  return {
    critical: severityCount(bag, 'critical'),
    high: severityCount(bag, 'high'),
    medium: severityCount(bag, 'medium'),
    low: severityCount(bag, 'low'),
    info: severityCount(bag, 'info'),
  };
}

function countsFromRunProperties(properties) {
  // azcheck-api PR 7 puts the JSON summary on severityCounts. Counts are
  // severityCounts.bySeverity. A flat five-key object is accepted until
  // every host sends the summary shape.
  const summary = properties.severityCounts;
  if (summary && typeof summary === 'object' && !Array.isArray(summary)) {
    if (hasSeverityKeys(summary.bySeverity)) return copyCounts(summary.bySeverity);
    if (hasSeverityKeys(summary)) return copyCounts(summary);
  }
  if (hasSeverityKeys(properties.bySeverity)) return copyCounts(properties.bySeverity);
  return null;
}

function numericScore(value) {
  if (value === null || value === undefined || value === '') return null;
  const number = Number(value);
  return Number.isFinite(number) ? number : null;
}

function readSarifScores(sarif) {
  const properties = (((sarif || {}).runs || [])[0] || {}).properties || {};
  const complianceScore = numericScore(properties.complianceScore);
  if (complianceScore === null) {
    throw new Error('SARIF run properties did not include complianceScore.');
  }
  const governanceScore = numericScore(properties.governanceScore);
  const summary = properties.severityCounts;
  const status = normalizeStatus(summary && typeof summary === 'object' ? summary.status : null)
    || statusFromOutcomes(sarif);
  const fromOutcomes = countsFromOutcomes(sarif);
  let bySeverity;
  let failBySeverity;
  let unknown = 0;
  let error = 0;
  let approximate = false;
  if (fromOutcomes) {
    bySeverity = fromOutcomes.display;
    failBySeverity = fromOutcomes.failOnly;
    unknown = fromOutcomes.unknown;
    error = fromOutcomes.error;
    approximate = fromOutcomes.approximate;
  } else {
    const fromProperties = countsFromRunProperties(properties);
    const derived = fromProperties ? null : countsFromResults(sarif);
    bySeverity = fromProperties || derived.counts;
    failBySeverity = bySeverity;
    approximate = derived ? derived.approximate : false;
  }
  const severityTotal = ['critical', 'high', 'medium', 'low', 'info']
    .reduce((total, name) => total + bySeverity[name], 0);
  return {
    complianceScore,
    governanceScore,
    bySeverity,
    failBySeverity,
    unknown,
    error,
    status,
    notices: noticeMessages(properties),
    approximate,
    findings: severityTotal + unknown + error,
  };
}

function findingCountOf(summary) {
  if (summary && Number.isFinite(Number(summary.findingCount))) return Number(summary.findingCount);
  return ['critical', 'high', 'medium', 'low', 'info']
    .reduce((total, name) => total + severityCount(summary && summary.bySeverity, name), 0);
}

function severityAtOrAbove(summary, failOn) {
  const minimum = SEVERITY_RANK[failOn];
  const counts = (summary && (summary.failBySeverity || summary.bySeverity)) || {};
  return Object.entries(SEVERITY_RANK).some(([name, rank]) => (
    rank >= minimum && severityCount(counts, name) > 0
  ));
}

function parseMinScore(raw) {
  const text = String(raw ?? '').trim();
  if (!text) return null;
  if (!/^\d+$/.test(text) || Number(text) > 100) {
    throw new Error(`min-score must be an integer from 0 to 100. Received ${text}.`);
  }
  return Number(text);
}

function parseOversize(raw) {
  const text = String(raw ?? '').trim().toLowerCase() || 'fail';
  if (text !== 'fail' && text !== 'warn') {
    throw new Error(`oversize must be fail or warn. Received ${raw}.`);
  }
  return text;
}

function parseFailOn(raw) {
  const text = String(raw ?? '').trim().toLowerCase() || 'high';
  if (!FAIL_LEVELS.includes(text)) {
    throw new Error(`fail-on must be none, low, medium, high, or critical. Received ${raw}.`);
  }
  return text;
}

function gateFailures({ failOn, minScore, scanned }) {
  const reasons = [];
  if (failOn !== 'none') {
    const offending = scanned.filter((file) => severityAtOrAbove(file.summary, failOn));
    if (offending.length > 0) {
      reasons.push(`${offending.length} template(s) have findings at or above ${failOn}`);
    }
  }
  if (minScore !== null) {
    if (scanned.length === 0) {
      reasons.push(`min-score is ${minScore} but no template was scanned`);
    } else {
      const lowest = Math.min(...scanned.map((file) => file.complianceScore));
      if (lowest < minScore) reasons.push(`lowest compliance score ${lowest} is below min-score ${minScore}`);
    }
  }
  return reasons;
}

function markdownCell(value) {
  return String(value).replace(/\|/g, '\\|').replace(/\r?\n/g, ' ');
}

function renderSummary({ scanned, skipped, errors }) {
  const lines = ['### azcheck', ''];
  if (scanned.length === 0) {
    lines.push('No templates were scanned.', '');
  } else {
    lines.push('| File | Compliance | Governance | Status | Critical | High | Medium | Low | Info | Unknown | Error |');
    lines.push('| --- | ---: | ---: | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |');
    for (const file of scanned) {
      const by = file.summary.bySeverity || {};
      const governance = file.governanceScore === null || file.governanceScore === undefined ? 'n/a' : file.governanceScore;
      const status = file.status || 'n/a';
      lines.push(`| ${markdownCell(file.rel)} | ${file.complianceScore} | ${governance} | ${markdownCell(status)} | ${severityCount(by, 'critical')} | ${severityCount(by, 'high')} | ${severityCount(by, 'medium')} | ${severityCount(by, 'low')} | ${severityCount(by, 'info')} | ${file.unknown || 0} | ${file.error || 0} |`);
    }
    lines.push('');
  }
  const approximate = scanned.filter((file) => file.approximate);
  if (approximate.length > 0) {
    lines.push(`Severity counts are approximate for ${approximate.map((file) => file.rel).join(', ')}. SARIF level was used because severityCounts.bySeverity and result properties.severity were missing. Level error covers both critical and high, and level note covers both low and info.`);
    lines.push('');
  }
  const notices = scanned.flatMap((file) => (file.notices || []).map((message) => ({ rel: file.rel, message })));
  if (notices.length > 0) {
    lines.push('#### Notices', '', '| File | Notice |', '| --- | --- |');
    for (const notice of notices) lines.push(`| ${markdownCell(notice.rel)} | ${markdownCell(notice.message)} |`);
    lines.push('');
  }
  if (skipped.length > 0) {
    lines.push('#### Skipped', '', '| File | Reason |', '| --- | --- |');
    for (const file of skipped) lines.push(`| ${markdownCell(file.rel)} | ${markdownCell(file.reason)} |`);
    lines.push('');
  }
  if (errors.length > 0) {
    lines.push('#### Errors', '', '| File | Error |', '| --- | --- |');
    for (const file of errors) lines.push(`| ${markdownCell(file.rel)} | ${markdownCell(file.message)} |`);
    lines.push('');
  }
  return `${lines.join('\n')}\n`;
}

function bicepAssetName({ platform, arch, musl }) {
  if (platform === 'linux' && arch === 'arm64') return 'bicep-linux-arm64';
  if (platform === 'linux' && musl) return 'bicep-linux-musl-x64';
  if (platform === 'linux') return 'bicep-linux-x64';
  if (platform === 'darwin' && arch === 'arm64') return 'bicep-osx-arm64';
  if (platform === 'darwin') return 'bicep-osx-x64';
  if (platform === 'win32' && arch === 'arm64') return 'bicep-win-arm64.exe';
  if (platform === 'win32') return 'bicep-win-x64.exe';
  throw new Error(`No Bicep CLI build is published for ${platform}/${arch}. Install bicep or Azure CLI and retry.`);
}

function detectMusl() {
  return fsSync.existsSync('/lib/ld-musl-x86_64.so.1') || fsSync.existsSync('/lib/ld-musl-aarch64.so.1');
}

function runProcess(command, args) {
  return new Promise((resolve) => {
    let settled = false;
    let stdout = '';
    let stderr = '';
    const finish = (result) => {
      if (settled) return;
      settled = true;
      resolve(result);
    };
    let child;
    try {
      child = spawn(command, args, { stdio: ['ignore', 'pipe', 'pipe'] });
    } catch (err) {
      finish({ code: 127, stdout: '', stderr: err.message });
      return;
    }
    child.stdout.setEncoding('utf8');
    child.stderr.setEncoding('utf8');
    child.stdout.on('data', (chunk) => {
      stdout += chunk;
      if (stdout.length > 6 * 1024 * 1024) child.kill();
    });
    child.stderr.on('data', (chunk) => {
      stderr += chunk;
    });
    child.on('error', (err) => finish({ code: 127, stdout, stderr: `${stderr}${err.message}` }));
    child.on('close', (code) => finish({ code: code === null ? 1 : code, stdout, stderr }));
  });
}

function extractJson(text) {
  const cleaned = stripBom(text).trim();
  const start = cleaned.search(/[[{]/);
  if (start < 0) throw new Error('Bicep produced no JSON.');
  const slice = cleaned.slice(start);
  JSON.parse(slice);
  return slice;
}

function compileArgs(tool, file, mode, outfile) {
  if (mode === 'params') {
    return tool.kind === 'az'
      ? ['bicep', 'build-params', '--file', file, '--outfile', outfile]
      : ['build-params', file, '--outfile', outfile];
  }
  return tool.kind === 'az'
    ? ['bicep', 'build', '--file', file, '--stdout']
    : ['build', file, '--stdout'];
}

async function compileWith(tool, file, mode) {
  const temp = mode === 'params' ? await fs.mkdtemp(path.join(os.tmpdir(), 'azcheck-params-')) : null;
  const outfile = temp ? path.join(temp, 'params.json') : null;
  try {
    const result = await tool.spawn(tool.command, compileArgs(tool, file, mode, outfile));
    if (result.code !== 0) {
      const detail = (result.stderr || result.stdout || '').trim().slice(0, 800);
      throw new Error(`bicep ${mode === 'params' ? 'build-params' : 'build'} failed for ${file}${detail ? `: ${detail}` : ''}`);
    }
    return extractJson(mode === 'params' ? await fs.readFile(outfile, 'utf8') : result.stdout);
  } finally {
    if (temp) await fs.rm(temp, { recursive: true, force: true });
  }
}

async function ensureBicep(env, deps = {}) {
  const spawnImpl = deps.spawn || runProcess;
  const fetchImpl = deps.fetch || globalThis.fetch;
  const probe = deps.probe || (async (command, args) => (await spawnImpl(command, args)).code === 0);
  const platform = deps.platform || process.platform;
  const azCommand = platform === 'win32' ? 'az.cmd' : 'az';
  if (await probe('bicep', ['--version'])) return { command: 'bicep', kind: 'bicep', spawn: spawnImpl };
  if (await probe(azCommand, ['bicep', 'version'])) return { command: azCommand, kind: 'az', spawn: spawnImpl };
  if (await probe(azCommand, ['version'])) {
    const installed = await spawnImpl(azCommand, ['bicep', 'install']);
    if (installed.code === 0 && await probe(azCommand, ['bicep', 'version'])) {
      return { command: azCommand, kind: 'az', spawn: spawnImpl };
    }
  }
  const command = await downloadBicep(env, fetchImpl, deps, spawnImpl);
  const version = await spawnImpl(command, ['--version']);
  if (version.code !== 0) {
    throw new Error(`Downloaded Bicep CLI could not be executed: ${(version.stderr || '').trim()}`);
  }
  return { command, kind: 'bicep', spawn: spawnImpl };
}

async function downloadBicep(env, fetchImpl, deps, spawnImpl) {
  const platform = deps.platform || process.platform;
  const arch = deps.arch || process.arch;
  const musl = deps.musl === undefined ? detectMusl() : deps.musl;
  const asset = bicepAssetName({ platform, arch, musl });
  const dir = path.join(env.RUNNER_TEMP || os.tmpdir(), 'azcheck-bicep');
  await fs.mkdir(dir, { recursive: true });
  const bin = path.join(dir, platform === 'win32' ? 'bicep.exe' : 'bicep');
  if (fsSync.existsSync(bin)) {
    const existing = await spawnImpl(bin, ['--version']);
    if (existing.code === 0) return bin;
  }
  const url = `https://github.com/Azure/bicep/releases/download/v${BICEP_VERSION}/${asset}`;
  const response = await fetchImpl(url);
  if (!response.ok) throw new Error(`Could not download Bicep CLI ${BICEP_VERSION} (${response.status}).`);
  const bytes = Buffer.from(await response.arrayBuffer());
  const digest = crypto.createHash('sha256').update(bytes).digest('hex');
  const pins = deps.sha256 || BICEP_SHA256;
  const expected = pins[asset];
  if (!expected) throw new Error(`No SHA256 pin for Bicep asset ${asset}.`);
  if (digest !== expected) {
    throw new Error(`Bicep CLI ${asset} SHA256 ${digest} does not match the pinned ${expected}.`);
  }
  const partial = `${bin}.partial`;
  await fs.writeFile(partial, bytes);
  if (platform !== 'win32') await fs.chmod(partial, 0o755);
  await fs.rename(partial, bin);
  return bin;
}

function apiOrigin(host, env) {
  const override = String(env.AZCHECK_API_BASE || '').trim().replace(/\/+$/, '');
  if (override) {
    if (!/^https?:\/\//i.test(override)) throw new Error('AZCHECK_API_BASE must be an http or https origin.');
    return override;
  }
  return `https://${host}`;
}

function normalizeHost(raw) {
  let host = String(raw || '').trim() || DEFAULT_HOST;
  host = host.replace(/^https?:\/\//i, '').replace(/\/+$/, '');
  if (!host || host.includes('/') || /\s/.test(host)) {
    throw new Error('api-host must be a hostname such as azcheck.p.rapidapi.com.');
  }
  return host;
}

function insideWorkspace(workspace, rel, label) {
  const normalized = normalizeRel(rel);
  if (!normalized || normalized === '.' || normalized.endsWith('/')) {
    throw new Error(`${label} must be a repo-relative file path.`);
  }
  if (normalized.startsWith('/') || normalized.split('/').includes('..') || /^[A-Za-z]:/.test(normalized)) {
    throw new Error(`${label} must stay inside the repository. Received ${rel}.`);
  }
  const full = path.resolve(workspace, normalized);
  const relative = path.relative(path.resolve(workspace), full);
  if (!relative || relative.startsWith('..') || path.isAbsolute(relative)) {
    throw new Error(`${label} must stay inside the repository.`);
  }
  return { rel: normalized, full };
}

async function run(env = process.env, deps = {}) {
  const key = input(env, 'rapidapi-key').trim();
  if (!key) throw new Error('Input rapidapi-key is required.');
  if (/[\r\n]/.test(key) || key.includes('::')) throw new Error('rapidapi-key contains unsupported characters.');
  maskSecret(key);
  const log = createLogger(key);
  try {
    return await scan(env, deps, key, log);
  } catch (err) {
    log.error(err.message || String(err));
    return 1;
  }
}

async function scan(env, deps, key, log) {
  const workspace = path.resolve(env.GITHUB_WORKSPACE || process.cwd());
  const host = normalizeHost(input(env, 'api-host') || DEFAULT_HOST);
  const origin = apiOrigin(host, env);
  const failOn = parseFailOn(input(env, 'fail-on') || 'high');
  const minScore = parseMinScore(input(env, 'min-score'));
  const oversize = parseOversize(input(env, 'oversize'));
  const sarifTarget = insideWorkspace(workspace, input(env, 'sarif-file') || DEFAULT_SARIF, 'sarif-file');
  const pathInput = input(env, 'path') || DEFAULT_PATH;
  const parameterSpec = parseParametersSpec(input(env, 'parameters-file'));
  const discovered = await discoverTemplates(workspace, pathInput);
  for (const notice of discovered.notices) log.warn(notice);
  if (discovered.templates.length === 0) log.warn('No templates were found.');
  const pairs = await resolveParameterPaths({
    workspace,
    templates: discovered.templates,
    parameterFiles: discovered.parameterFiles,
    spec: parameterSpec,
  });
  const needsBicep = pairs.some((pair) => (
    pair.template.kind === 'bicep' || (pair.parameters && pair.parameters.toLowerCase().endsWith('.bicepparam'))
  ) && !pair.template.skip);
  const tool = needsBicep ? await ensureBicep(env, deps) : null;
  if (tool) {
    const version = await tool.spawn(tool.command, tool.kind === 'az' ? ['bicep', 'version'] : ['--version']);
    log.info(`Using ${tool.kind === 'az' ? 'az bicep' : 'bicep'} ${(version.stdout || '').trim().split('\n')[0]}`);
  }

  const scanned = [];
  const skipped = [];
  const errors = [];
  const sarifParts = [];
  const recordLimit = (rel, reason) => {
    if (oversize === 'warn') {
      skipped.push({ rel, reason });
      log.warn(`${rel}: ${reason}`);
      return;
    }
    errors.push({ rel, message: reason });
    log.error(`${rel}: ${reason}`);
  };
  const parameterCache = new Map();
  let stop = false;
  for (const pair of pairs) {
    if (stop) break;
    if (pair.template.skip) {
      recordLimit(pair.template.rel, pair.template.skip);
      continue;
    }
    try {
      const templateText = pair.template.kind === 'bicep'
        ? await compileWith(tool, pair.template.full, 'template')
        : await readText(pair.template.full);
      let parametersText = null;
      if (pair.parameters) {
        if (!parameterCache.has(pair.parameters)) {
          const full = path.resolve(workspace, pair.parameters);
          const compiled = pair.parameters.toLowerCase().endsWith('.bicepparam')
            ? await compileWith(tool, full, 'params')
            : await readText(full);
          parameterCache.set(pair.parameters, compiled);
        }
        parametersText = parameterCache.get(pair.parameters);
      }
      const body = buildRequestBody(templateText, parametersText);
      const size = Buffer.byteLength(body, 'utf8');
      if (size > MAX_BODY_BYTES) {
        recordLimit(pair.template.rel, `request body is ${size} bytes, over the 2 MB limit`);
        continue;
      }
      if (!isValidArtifactUri(pair.template.rel)) {
        throw new Error(`Cannot use ${pair.template.rel} as a SARIF artifactUri. Keep the path relative, without '..' or a drive letter.`);
      }
      log.info(`Checking ${pair.template.rel}${pair.parameters ? ` with ${pair.parameters}` : ''}`);
      const sarif = await postCheck({
        origin, host, key, body, format: 'sarif', artifactUri: pair.template.rel, fetchImpl: deps.fetch, sleepImpl: deps.sleep,
      });
      const scores = readSarifScores(sarif);
      const rewritten = rewriteSarifUris(sarif, pair.template.rel);
      try {
        const moved = applyLineLocations(rewritten, {
          kind: pair.template.kind === 'bicep' ? 'bicep' : 'json',
          sourceText: pair.template.kind === 'bicep' ? await readText(pair.template.full) : templateText,
          compiledText: templateText,
          wrapped: Boolean(parametersText),
        });
        if (moved > 0) log.info(`${pair.template.rel}: placed ${moved} finding${moved === 1 ? '' : 's'} on source lines`);
      } catch (err) {
        log.warn(`${pair.template.rel}: could not map findings to source lines, so alerts stay on line 1 (${redact(err.message || String(err), key)})`);
      }
      sarifParts.push({ rel: pair.template.rel, sarif: rewritten });
      const row = {
        rel: pair.template.rel,
        summary: { bySeverity: scores.bySeverity, failBySeverity: scores.failBySeverity },
        complianceScore: scores.complianceScore,
        governanceScore: scores.governanceScore,
        status: scores.status,
        notices: scores.notices,
        unknown: scores.unknown,
        error: scores.error,
        approximate: scores.approximate,
        findings: scores.findings,
      };
      scanned.push(row);
      const by = scores.bySeverity;
      const governance = scores.governanceScore === null ? 'n/a' : scores.governanceScore;
      const status = scores.status || 'n/a';
      log.info(`${pair.template.rel} compliance=${row.complianceScore} governance=${governance} status=${status} critical=${by.critical} high=${by.high} medium=${by.medium} low=${by.low} info=${by.info} unknown=${scores.unknown} error=${scores.error}`);
      if (scores.approximate) {
        log.warn(`${pair.template.rel}: severity counts are approximate because SARIF level was used.`);
      }
    } catch (err) {
      const message = redact(err.message || String(err), key);
      if (isSizeLimit(err.status, message)) {
        recordLimit(pair.template.rel, message);
        continue;
      }
      errors.push({ rel: pair.template.rel, message });
      log.error(`${pair.template.rel}: ${message}`);
      if (err.quota || err.status === 401 || err.status === 402 || err.status === 403 || err.status === 415) stop = true;
    }
  }

  const merged = mergeSarif(sarifParts);
  merged.runs[0].properties = {
    ...(merged.runs[0].properties || {}),
    azcheck: scanned.map((file) => ({
      uri: file.rel,
      complianceScore: file.complianceScore,
      governanceScore: file.governanceScore,
      status: file.status,
      findings: file.findings,
    })),
  };
  await fs.mkdir(path.dirname(sarifTarget.full), { recursive: true });
  await fs.writeFile(sarifTarget.full, redact(`${JSON.stringify(merged, null, 2)}\n`, key));
  const summary = redact(renderSummary({ scanned, skipped, errors }), key);
  log.info(summary.trimEnd());
  if (env.GITHUB_STEP_SUMMARY) await fs.appendFile(env.GITHUB_STEP_SUMMARY, summary);
  const findings = scanned.reduce((total, file) => total + file.findings, 0);
  const minCompliance = scanned.length
    ? String(Math.min(...scanned.map((file) => file.complianceScore)))
    : '';
  await setOutput(env, 'sarif-file', sarifTarget.rel);
  await setOutput(env, 'findings', String(findings));
  await setOutput(env, 'min-compliance-score', minCompliance);
  const reasons = [
    ...errors.map((file) => `${file.rel}: ${file.message}`),
    ...gateFailures({ failOn, minScore, scanned }),
  ];
  if (reasons.length === 0) return 0;
  log.error(reasons.join('; '));
  return 1;
}

async function setOutput(env, name, value) {
  if (!env.GITHUB_OUTPUT) return;
  await fs.appendFile(env.GITHUB_OUTPUT, `${name}=${String(value).replace(/\r?\n/g, ' ')}\n`);
}

module.exports = {
  BICEP_VERSION,
  BICEP_SHA256,
  DEFAULT_PATH,
  DEFAULT_HOST,
  MAX_BODY_BYTES,
  CheckError,
  decodeBuffer,
  bicepAssetName,
  matchGlob,
  parseParametersSpec,
  discoverTemplates,
  resolveParameterPaths,
  buildRequestBody,
  isValidArtifactUri,
  rewriteSarifUris,
  mergeSarif,
  readSarifScores,
  parseRetryAfter,
  parseMinScore,
  parseFailOn,
  gateFailures,
  postCheck,
  checkUrl,
  compileArgs,
  extractJson,
  ensureBicep,
  input,
  inputEnvName,
  run,
  renderSummary,
  severityCount,
  redact,
};
