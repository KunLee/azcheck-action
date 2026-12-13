'use strict';

// Maps azcheck findings onto source lines.
//
// The API never sees the source file, so it tags each SARIF result with properties.templatePointer: an RFC 6901
// JSON Pointer to the resource in the body this action posted (for example /resources/2, or
// /template/resources/2 when a parameters file was paired). This module turns that pointer into a line:
//   - ARM JSON: the line where that resource object starts in the file.
//   - Bicep: the pointer picks a resource in the compiled JSON, and that resource is matched to its
//     "resource" or "module" declaration in the .bicep file. Bicep reorders resources when it compiles, so a
//     match needs the type plus the literal parts of the name. An ambiguous match is left at line 1 rather
//     than pointed at the wrong resource.

const MAX_DEPTH = 256;

function escapePointer(segment) {
  return String(segment).replace(/~/g, '~0').replace(/\//g, '~1');
}

function unescapePointer(segment) {
  return segment.replace(/~1/g, '/').replace(/~0/g, '~');
}

function splitPointer(pointer) {
  if (pointer === '') return [];
  if (!pointer.startsWith('/')) return null;
  return pointer.slice(1).split('/').map(unescapePointer);
}

function resolvePointer(root, pointer) {
  const parts = splitPointer(pointer);
  if (!parts) return undefined;
  let node = root;
  for (const part of parts) {
    if (node === null || typeof node !== 'object') return undefined;
    if (!Object.prototype.hasOwnProperty.call(node, part)) return undefined;
    node = node[part];
  }
  return node;
}

// Line (1-based) where the value at each wanted pointer starts. Expects text that JSON.parse already accepted.
function indexJsonLines(text, wanted) {
  const found = new Map();
  const n = text.length;
  let i = 0;
  let line = 1;

  function skipSpace() {
    while (i < n) {
      const c = text.charCodeAt(i);
      if (c === 10) { line += 1; i += 1; }
      else if (c === 32 || c === 9 || c === 13 || c === 0xfeff) i += 1;
      else break;
    }
  }

  function readString() {
    const start = i;
    i += 1;
    while (i < n) {
      const ch = text[i];
      if (ch === '\\') i += 2;
      else if (ch === '"') { i += 1; break; }
      else i += 1;
    }
    return text.slice(start, i);
  }

  function readValue(pointer, depth) {
    if (depth > MAX_DEPTH) throw new Error('JSON nesting is too deep to index');
    skipSpace();
    if (i >= n) throw new Error('unexpected end of JSON');
    if (wanted.has(pointer)) found.set(pointer, line);
    const c = text[i];
    if (c === '{') {
      i += 1;
      skipSpace();
      if (text[i] === '}') { i += 1; return; }
      for (;;) {
        skipSpace();
        const key = JSON.parse(readString());
        skipSpace();
        i += 1; // ':'
        readValue(pointer + '/' + escapePointer(key), depth + 1);
        skipSpace();
        if (text[i] === ',') { i += 1; continue; }
        i += 1; // '}'
        return;
      }
    } else if (c === '[') {
      i += 1;
      skipSpace();
      if (text[i] === ']') { i += 1; return; }
      let index = 0;
      for (;;) {
        readValue(pointer + '/' + index, depth + 1);
        index += 1;
        skipSpace();
        if (text[i] === ',') { i += 1; continue; }
        i += 1; // ']'
        return;
      }
    } else if (c === '"') {
      readString();
    } else {
      while (i < n && !',]} \n\r\t'.includes(text[i])) i += 1;
    }
  }

  readValue('', 0);
  return found;
}

// ---- Bicep source -----------------------------------------------------------------------------------------

// Tokens: { t: 'id' | 'str' | 'p', v, line }. A string token has parts (the literal pieces between
// interpolations) and interpolated (true when the string contains ${...}). Comments are dropped.
function tokenizeBicep(text) {
  const tokens = [];
  const n = text.length;
  let i = 0;
  let line = 1;

  function skipExpression() {
    // Inside ${ ... }: skip to the matching brace, honouring nested strings and braces.
    let depth = 1;
    while (i < n && depth > 0) {
      const c = text[i];
      if (c === '\n') { line += 1; i += 1; }
      else if (c === "'") { readString(); }
      else if (c === '{') { depth += 1; i += 1; }
      else if (c === '}') { depth -= 1; i += 1; }
      else i += 1;
    }
  }

  function readString() {
    const startLine = line;
    if (text.startsWith("'''", i)) {
      i += 3;
      const start = i;
      const end = text.indexOf("'''", i);
      const stop = end === -1 ? n : end;
      for (let k = start; k < stop; k += 1) if (text[k] === '\n') line += 1;
      const value = text.slice(start, stop);
      i = end === -1 ? n : end + 3;
      return { t: 'str', v: value, parts: [value], interpolated: false, line: startLine };
    }
    i += 1;
    const parts = [];
    let current = '';
    let interpolated = false;
    while (i < n) {
      const c = text[i];
      if (c === '\\') {
        const next = text[i + 1];
        const map = { n: '\n', r: '\r', t: '\t', '\\': '\\', "'": "'", '$': '$' };
        current += map[next] !== undefined ? map[next] : next;
        i += 2;
      } else if (c === "'") {
        i += 1;
        break;
      } else if (c === '$' && text[i + 1] === '{') {
        interpolated = true;
        parts.push(current);
        current = '';
        i += 2;
        skipExpression();
      } else {
        if (c === '\n') line += 1;
        current += c;
        i += 1;
      }
    }
    parts.push(current);
    return { t: 'str', v: parts.join(''), parts, interpolated, line: startLine };
  }

  while (i < n) {
    const c = text[i];
    if (c === '\n') { line += 1; i += 1; continue; }
    if (c === ' ' || c === '\t' || c === '\r' || c === '\ufeff') { i += 1; continue; }
    if (c === '/' && text[i + 1] === '/') {
      while (i < n && text[i] !== '\n') i += 1;
      continue;
    }
    if (c === '/' && text[i + 1] === '*') {
      i += 2;
      while (i < n && !(text[i] === '*' && text[i + 1] === '/')) {
        if (text[i] === '\n') line += 1;
        i += 1;
      }
      i += 2;
      continue;
    }
    if (c === "'") { tokens.push(readString()); continue; }
    if (/[A-Za-z_]/.test(c)) {
      let j = i + 1;
      while (j < n && /[A-Za-z0-9_]/.test(text[j])) j += 1;
      tokens.push({ t: 'id', v: text.slice(i, j), line });
      i = j;
      continue;
    }
    tokens.push({ t: 'p', v: c, line });
    i += 1;
  }
  return tokens;
}

function normalizeFragment(value) {
  return String(value).trim().toLowerCase();
}

function literalPieces(parts) {
  const pieces = [];
  for (const part of parts) {
    for (const piece of String(part).split('/')) {
      const normal = normalizeFragment(piece);
      if (normal) pieces.push(normal);
    }
  }
  return pieces;
}

// Declarations that Bicep compiles into the ARM resources array: resource (not existing) and module.
function parseBicepDeclarations(text) {
  const tokens = tokenizeBicep(text);
  const declarations = [];
  const open = []; // resources whose body is still open: { depth, type }
  let depth = 0;

  for (let k = 0; k < tokens.length; k += 1) {
    const token = tokens[k];
    if (token.t === 'p') {
      if (token.v === '{' || token.v === '[' || token.v === '(') depth += 1;
      else if (token.v === '}' || token.v === ']' || token.v === ')') depth -= 1;
      continue;
    }
    if (token.t !== 'id' || (token.v !== 'resource' && token.v !== 'module')) continue;
    const previous = tokens[k - 1];
    if (previous && previous.line === token.line && !(previous.t === 'p' && previous.v === ')')) continue;
    const symbol = tokens[k + 1];
    const typeToken = tokens[k + 2];
    if (!symbol || symbol.t !== 'id' || !typeToken || typeToken.t !== 'str') continue;

    while (open.length && open[open.length - 1].depth >= depth) open.pop();
    const parent = open.length ? open[open.length - 1] : null;
    let type;
    if (token.v === 'module') {
      type = 'Microsoft.Resources/deployments';
    } else {
      const short = typeToken.v.split('@')[0];
      type = parent ? parent.type + '/' + short : short;
    }
    const existing = tokens[k + 3] && tokens[k + 3].t === 'id' && tokens[k + 3].v === 'existing';

    // Find the body and its name property.
    let bodyDepth = null;
    let local = depth;
    let nameToken = null;
    let sawEquals = false;
    for (let m = k + 3; m < tokens.length; m += 1) {
      const t = tokens[m];
      if (t.t === 'p') {
        if (t.v === '=') sawEquals = true;
        if (t.v === '{' || t.v === '[' || t.v === '(') {
          local += 1;
          if (t.v === '{' && sawEquals && bodyDepth === null) bodyDepth = local;
        } else if (t.v === '}' || t.v === ']' || t.v === ')') {
          if (bodyDepth !== null && local === bodyDepth) break;
          local -= 1;
        }
        continue;
      }
      if (bodyDepth !== null && local === bodyDepth && t.t === 'id' && t.v === 'name'
        && tokens[m + 1] && tokens[m + 1].t === 'p' && tokens[m + 1].v === ':') {
        nameToken = tokens[m + 2] && tokens[m + 2].t === 'str' ? tokens[m + 2] : null;
        break;
      }
      if (bodyDepth === null && t.t === 'id' && (t.v === 'resource' || t.v === 'module') && tokens[m - 1] && tokens[m - 1].line !== t.line) break;
    }

    open.push({ depth, type });
    if (existing) continue;
    declarations.push({
      kind: token.v,
      symbol: symbol.v,
      type,
      line: token.line,
      literalName: nameToken && !nameToken.interpolated ? normalizeFragment(nameToken.v) : null,
      pieces: nameToken ? literalPieces(nameToken.parts) : null,
    });
  }
  return declarations;
}

// Literal pieces of a compiled name: the name itself, or every string literal in the expression with its
// {0} placeholders cut out. Case-insensitive, split on '/'.
function compiledNamePieces(name) {
  const text = typeof name === 'string' ? name : '';
  if (!text.startsWith('[') || text.startsWith('[[')) {
    return { literal: normalizeFragment(text.startsWith('[[') ? text.slice(1) : text), pieces: new Set(literalPieces([text])) };
  }
  const pieces = new Set();
  const re = /'((?:[^']|'')*)'/g;
  let match;
  while ((match = re.exec(text)) !== null) {
    const literal = match[1].replace(/''/g, "'");
    for (const part of literal.split(/\{\d+\}/)) {
      for (const piece of literalPieces([part])) pieces.add(piece);
    }
  }
  return { literal: null, pieces };
}

function matchDeclaration(node, compiledNodes, declarations) {
  const type = String(node.type || '').toLowerCase();
  if (!type) return null;
  const candidates = declarations.filter((d) => d.type.toLowerCase() === type);
  if (candidates.length === 0) return null;
  const sameType = compiledNodes.filter((c) => String(c.type || '').toLowerCase() === type);
  if (candidates.length === 1 && sameType.length === 1) return candidates[0];

  const own = compiledNamePieces(node.name);
  if (own.literal !== null) {
    const exact = candidates.filter((d) => d.literalName !== null && d.literalName === own.literal);
    if (exact.length === 1) return exact[0];
  }
  const fits = (d, pieces) => d.pieces && d.pieces.length > 0 && d.pieces.every((p) => pieces.has(p));
  const matched = candidates.filter((d) => fits(d, own.pieces));
  if (matched.length !== 1) return null;
  const chosen = matched[0];
  // The declaration must not also fit another compiled resource of this type, or it would be a guess.
  const rivals = sameType.filter((c) => c !== node && fits(chosen, compiledNamePieces(c.name).pieces));
  return rivals.length === 0 ? chosen : null;
}

// ---- Public API ---------------------------------------------------------------------------------------------

// Where a nested deployment's inner resources point, the deployment (or Bicep module) is the place to show.
function outerPointer(pointer) {
  const index = pointer.indexOf('/properties/template/');
  return index === -1 ? pointer : pointer.slice(0, index);
}

function pointerOf(result, wrapped) {
  const pointer = result && result.properties && result.properties.templatePointer;
  if (typeof pointer !== 'string') return null;
  let value = pointer;
  if (wrapped) {
    if (value !== '/template' && !value.startsWith('/template/')) return null;
    value = value.slice('/template'.length);
  }
  return outerPointer(value);
}

// Sets region.startLine on every result whose templatePointer can be resolved. Returns how many moved.
// sarif is changed in place. kind is 'bicep' or 'json'. For Bicep, sourceText is the .bicep file and
// compiledText is the JSON it compiled to. wrapped is true when the body was { template, parameters }.
function applyLineLocations(sarif, { kind, sourceText, compiledText, wrapped }) {
  const results = [];
  for (const run of (sarif && sarif.runs) || []) {
    for (const result of run.results || []) {
      const pointer = pointerOf(result, wrapped);
      if (pointer !== null && pointer !== '') results.push({ result, pointer });
    }
  }
  if (results.length === 0) return 0;
  const pointers = new Set(results.map((entry) => entry.pointer));
  const lineFor = new Map();

  if (kind === 'bicep') {
    const compiled = JSON.parse(compiledText);
    const declarations = parseBicepDeclarations(sourceText);
    const resources = compiled && compiled.resources;
    const compiledNodes = Array.isArray(resources)
      ? resources.filter((r) => r && typeof r === 'object')
      : [];
    for (const pointer of pointers) {
      const parts = splitPointer(pointer);
      if (!parts || parts[0] !== 'resources' || parts.length !== 2) continue; // only top-level compiled resources
      if (!Array.isArray(resources)) {
        // languageVersion 2.0: resources are keyed by their Bicep symbolic name.
        const declared = declarations.find((d) => d.symbol === parts[1]);
        if (declared) lineFor.set(pointer, declared.line);
        continue;
      }
      const node = resolvePointer(compiled, pointer);
      if (!node || typeof node !== 'object') continue;
      const declared = matchDeclaration(node, compiledNodes, declarations);
      if (declared) lineFor.set(pointer, declared.line);
    }
  } else {
    const lines = indexJsonLines(sourceText, pointers);
    for (const [pointer, line] of lines) lineFor.set(pointer, line);
  }

  let moved = 0;
  for (const { result, pointer } of results) {
    const line = lineFor.get(pointer);
    if (!line) continue;
    const locations = Array.isArray(result.locations) ? result.locations : [];
    for (const location of locations) {
      if (!location.physicalLocation) location.physicalLocation = {};
      location.physicalLocation.region = { ...(location.physicalLocation.region || {}), startLine: line };
    }
    if (locations.length) moved += 1;
  }
  return moved;
}

module.exports = {
  applyLineLocations,
  indexJsonLines,
  parseBicepDeclarations,
  resolvePointer,
  tokenizeBicep,
};
