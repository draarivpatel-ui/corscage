import test from 'node:test';
import assert from 'node:assert/strict';
import { performance } from 'node:perf_hooks';
import { createCorsPolicy, matchOrigin, normalizeOrigin, parseOrigin } from '../src/index.mjs';

function seededRandom(seed) {
  let state = seed >>> 0;
  return function random() {
    state = (state * 1664525 + 1013904223) >>> 0;
    return state / 0x100000000;
  };
}

const alphabet = 'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-.:[]@/%\\?# \t\r\n,*';

function fuzzString(random, length) {
  let output = '';
  for (let index = 0; index < length; index += 1) {
    output += alphabet[Math.floor(random() * alphabet.length)];
  }
  return output;
}

test('deterministic parser fuzz corpus never throws', () => {
  const random = seededRandom(1337);
  for (let index = 0; index < 250; index += 1) {
    const input = 'https://' + fuzzString(random, 1 + (index % 90));
    const parsed = parseOrigin(input);
    assert.equal(typeof parsed.valid, 'boolean');
    assert.equal(Object.isFrozen(parsed), true);
  }
});

test('deterministic full-origin fuzz corpus never throws', () => {
  const random = seededRandom(4242);
  for (let index = 0; index < 250; index += 1) {
    const input = fuzzString(random, 1 + (index % 120));
    const parsed = parseOrigin(input);
    assert.equal(typeof parsed.valid, 'boolean');
  }
});

const labelAlphabet = 'abcdefghijklmnopqrstuvwxyz0123456789';

function choose(random, values) {
  return values[Math.floor(random() * values.length)];
}

function randomLabel(random) {
  const length = 1 + Math.floor(random() * 10);
  if (length === 1) return choose(random, labelAlphabet.split(''));
  let label = choose(random, labelAlphabet.split(''));
  for (let index = 1; index < length - 1; index += 1) {
    label += choose(random, (labelAlphabet + '-').split(''));
  }
  return label + choose(random, labelAlphabet.split(''));
}

function originText(scheme, host, port) {
  return scheme + '://' + host + (port === null ? '' : ':' + String(port));
}

function parseOracleOrigin(input) {
  if (typeof input !== 'string') return null;
  const match = /^(https?):\/\/([a-z0-9.-]+)(?::([0-9]+))?$/.exec(input);
  if (match === null) return null;
  const scheme = match[1];
  const host = match[2];
  const portText = match[3];
  if (host.length === 0 || host.length > 253 || host.startsWith('.') || host.endsWith('.') || host.includes('..')) return null;
  const labels = host.split('.');
  for (const label of labels) {
    if (!/^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(label)) return null;
  }
  if (portText !== undefined && (portText.length > 5 || (portText.length > 1 && portText.startsWith('0')))) return null;
  const explicitPort = portText === undefined ? null : Number(portText);
  if (explicitPort !== null && (!Number.isInteger(explicitPort) || explicitPort < 1 || explicitPort > 65535)) return null;
  return {
    scheme,
    host,
    port: explicitPort === null ? (scheme === 'https' ? 443 : 80) : explicitPort
  };
}

function oracleMatchOrigin(candidate, pattern, options) {
  const multiLevel = Boolean(options && options.multiLevelSubdomain === true);
  const parsed = parseOracleOrigin(candidate);
  if (parsed === null || typeof pattern !== 'string' || pattern.length === 0) return false;
  if (!pattern.includes('*')) {
    const exact = parseOracleOrigin(pattern);
    if (exact === null) return false;
    if (parsed.scheme === 'http' && parsed.host !== 'localhost' && !parsed.host.endsWith('.localhost')) return false;
    return parsed.scheme === exact.scheme && parsed.host === exact.host && parsed.port === exact.port;
  }
  const split = /^(https?):\/\/(.*)$/.exec(pattern);
  if (split === null) return false;
  if ((pattern.match(/\*/g) || []).length !== 1) return false;
  if (!split[2].startsWith('*.')) return false;
  if (split[2].indexOf('*', 2) !== -1) return false;
  const base = parseOracleOrigin(split[1] + '://' + split[2].slice(2));
  if (base === null || base.host.split('.').length < 2) return false;
  if (parsed.scheme !== base.scheme || parsed.port !== base.port) return false;
  if (parsed.scheme === 'http') return false;
  const suffix = '.' + base.host;
  if (!parsed.host.endsWith(suffix)) return false;
  const prefix = parsed.host.slice(0, parsed.host.length - suffix.length);
  if (prefix.length === 0) return false;
  const prefixLabels = prefix.split('.');
  if (!multiLevel && prefixLabels.length !== 1) return false;
  return prefixLabels.every((label) => label.length > 0);
}

const matcherControls = [
  ['https://app.example.com', 'https://*.example.com', undefined, true],
  ['https://evil-example.com', 'https://*.example.com', undefined, false],
  ['https://example.com.evil', 'https://*.example.com', undefined, false],
  ['https://app.example.com', 'https://foo.*.example.com', undefined, false],
  ['https://app.example.com', 'https://*example.com', undefined, false],
  ['https://app.example.com.', 'https://*.example.com', undefined, false],
  ['https://app.example.com', 'https://*.example.com.', undefined, false],
  ['http://app.example.com', 'https://*.example.com', undefined, false],
  ['https://app.example.com:8443', 'https://*.example.com', undefined, false],
  ['https://app.example.com', 'https://*.example.com:8443', undefined, false],
  ['https://deep.app.example.com', 'https://*.example.com', undefined, false],
  ['https://deep.app.example.com', 'https://*.example.com', { multiLevelSubdomain: true }, true],
  ['https://app.example.com:8443', 'https://*.example.com:8443', undefined, true],
  ['https://example.com:443', 'https://example.com', undefined, true],
  ['https://example.com', 'https://example.com:443', undefined, true],
  ['https://example.com', 'http://example.com', undefined, false],
  ['https://example.com:444', 'https://example.com', undefined, false]
];

test('matcher positive and negative controls assert exact booleans', () => {
  for (const [candidate, pattern, options, expected] of matcherControls) {
    assert.equal(oracleMatchOrigin(candidate, pattern, options), expected, 'oracle mismatch for ' + candidate);
    assert.equal(matchOrigin(candidate, pattern, options), expected, candidate + ' against ' + pattern);
  }
});

test('randomized matcher fuzz agrees with an independent oracle', () => {
  const random = seededRandom(9001);
  const ports = [null, null, 80, 443, 3000, 8443];
  const bases = ['example.com', 'example.net', 'service.example.com'];
  const malformed = [
    'https://foo.*.example.com',
    'https://*example.com',
    'https://** .example.com',
    'https://example.com/*',
    'https://*'
  ];
  for (let index = 0; index < 240; index += 1) {
    const label = randomLabel(random);
    const secondLabel = randomLabel(random);
    const base = choose(random, bases);
    const deep = index % 6 === 5 || random() < 0.25;
    const host = (deep ? label + '.' + secondLabel : label) + '.' + base;
    const scheme = random() < 0.8 ? 'https' : 'http';
    const candidatePort = choose(random, ports);
    const candidate = originText(scheme, host, candidatePort);
    let pattern;
    const mode = index % 6;
    if (mode === 0) {
      pattern = originText(scheme, '*.' + base, candidatePort);
    } else if (mode === 1) {
      if (random() < 0.5) {
        const changedPort = candidatePort === 8443 ? 443 : 8443;
        pattern = originText(scheme, '*.' + base, changedPort);
      } else {
        pattern = originText(scheme, '*.other-' + base, candidatePort);
      }
    } else if (mode === 2) {
      pattern = originText(scheme === 'https' ? 'http' : 'https', '*.' + base, candidatePort);
    } else if (mode === 3) {
      pattern = choose(random, malformed);
    } else if (mode === 4) {
      pattern = originText(scheme, random() < 0.5 ? host : 'evil-' + host, candidatePort);
    } else {
      pattern = originText(scheme, '*.' + base, candidatePort) + '.';
    }
    const options = index % 4 === 0 ? { multiLevelSubdomain: true } : undefined;
    const expected = oracleMatchOrigin(candidate, pattern, options);
    assert.equal(matchOrigin(candidate, pattern, options), expected, candidate + ' against ' + pattern);
  }
});

const adversarialInputs = [
  'https://' + 'a.'.repeat(100) + 'example.com',
  'https://' + 'a'.repeat(63) + '.example.com',
  'https://' + 'a'.repeat(64) + '.example.com',
  'https://example.com' + ':1'.repeat(20),
  'https://example.com:' + '9'.repeat(100),
  'https://' + '['.repeat(80),
  'https://' + ']'.repeat(80),
  'https://[' + '0:'.repeat(30) + ']',
  'https://[' + ':0'.repeat(30) + ']',
  'https://example.com' + '/'.repeat(80),
  'https://example.com' + '@'.repeat(80),
  'https://example.com' + ','.repeat(80),
  'https://example.com' + '%'.repeat(80),
  'https://' + 'xn--'.repeat(40) + '.example.com'
];

for (const input of adversarialInputs) {
  test('adversarial parser input completes without throwing ' + input.slice(0, 40), () => {
    const parsed = parseOrigin(input);
    assert.equal(typeof parsed.valid, 'boolean');
  });
}

test('long capped origin rejection is immediate', () => {
  const input = 'https://' + 'a'.repeat(10000) + '.example.com';
  const started = performance.now();
  const parsed = parseOrigin(input);
  const elapsed = performance.now() - started;
  assert.equal(parsed.valid, false);
  assert.equal(parsed.code, 'CORS_ORIGIN_TOO_LONG');
  assert.ok(elapsed < 50, 'origin length rejection took ' + String(elapsed) + 'ms');
});

test('large valid host parses within a generous linear-time budget', () => {
  const label = 'a'.repeat(63);
  const host = [label, label, label, 'example', 'com'].join('.');
  const input = 'https://' + host;
  const started = performance.now();
  for (let index = 0; index < 1000; index += 1) parseOrigin(input);
  const elapsed = performance.now() - started;
  assert.ok(elapsed < 500, '1000 parses took ' + String(elapsed) + 'ms');
});

test('wildcard matching does not scan attacker-controlled backtracking space', () => {
  const deep = Array.from({ length: 80 }, (_, index) => 'l' + String(index)).join('.') + '.example.com';
  const candidate = 'https://' + deep;
  const started = performance.now();
  for (let index = 0; index < 1000; index += 1) {
    matchOrigin(candidate, 'https://*.example.com', { multiLevelSubdomain: true });
  }
  const elapsed = performance.now() - started;
  assert.ok(elapsed < 500, '1000 deep matches took ' + String(elapsed) + 'ms');
});

test('origin candidate length is capped before wildcard matching', () => {
  const candidate = 'https://' + 'a'.repeat(1000) + '.example.com';
  assert.equal(matchOrigin(candidate, 'https://*.example.com'), false);
});

test('preflight request-header byte cap prevents large list processing', () => {
  const policy = createCorsPolicy({
    allowedOrigins: ['https://app.example.com'],
    methods: ['POST'],
    allowedHeaders: ['x-a']
  });
  const huge = Array.from({ length: 2000 }, () => 'x-a').join(',');
  const result = policy.evaluate({
    method: 'OPTIONS',
    headers: {
      origin: 'https://app.example.com',
      'access-control-request-method': 'POST',
      'access-control-request-headers': huge
    }
  });
  assert.equal(result.allowed, false);
  assert.equal(result.code, 'CORS_HEADERS_MALFORMED');
});

test('preflight request-header count cap rejects many tiny fields', () => {
  const policy = createCorsPolicy({
    allowedOrigins: ['https://app.example.com'],
    methods: ['POST'],
    allowedHeaders: ['x-a']
  });
  const many = Array.from({ length: 33 }, () => 'x-a').join(',');
  const result = policy.evaluate({
    method: 'OPTIONS',
    headers: {
      origin: 'https://app.example.com',
      'access-control-request-method': 'POST',
      'access-control-request-headers': many
    }
  });
  assert.equal(result.allowed, false);
  assert.equal(result.code, 'CORS_HEADERS_MALFORMED');
});

test('large allowlist evaluation completes within a generous linear-time budget', () => {
  const origins = [];
  for (let index = 0; index < 300; index += 1) origins.push('https://app' + String(index) + '.example.com');
  const policy = createCorsPolicy({ allowedOrigins: origins });
  const started = performance.now();
  for (let index = 0; index < 500; index += 1) {
    policy.isOriginAllowed('https://missing.example.com');
  }
  const elapsed = performance.now() - started;
  assert.ok(elapsed < 1000, '500 deny scans took ' + String(elapsed) + 'ms');
});

test('normalizer does not mutate its input or retain mutable state', () => {
  const input = 'HTTPS://EXAMPLE.COM:443';
  assert.equal(normalizeOrigin(input), 'https://example.com');
  assert.equal(input, 'HTTPS://EXAMPLE.COM:443');
  assert.equal(normalizeOrigin(input), 'https://example.com');
});
