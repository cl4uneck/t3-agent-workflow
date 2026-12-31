// Stage 7 BL-01: collision-safe key redaction in the audit log.
import test from 'node:test';
import assert from 'node:assert/strict';
import { buildAuditEntry, verifyAuditChain } from '../engine/audit.ts';
import { isSensitiveKey, redactSecrets } from '../engine/sanitize.ts';

const K1 = 'AKIA' + 'A'.repeat(16);
const K2 = 'AKIA' + 'B'.repeat(16);
const K3 = 'AKIA' + 'C'.repeat(16);
const SAFE = redactSecrets(K1);

function entryWith(payload: unknown, strict = false) {
  return buildAuditEntry(null, { ts: '2026-01-01T00:00:00Z', event: 'e', actor: 'a', payload }, { strict });
}
function payloadOf(payload: unknown): Record<string, unknown> {
  return entryWith(payload).payload as Record<string, unknown>;
}

test('fixture keys redact to the same safe key and are not sensitive', () => {
  assert.notEqual(SAFE, K1);
  assert.equal(redactSecrets(K2), SAFE);
  assert.equal(redactSecrets(K3), SAFE);
  assert.equal(isSensitiveKey(K1), false);
});

test('two secret keys colliding keep both values', () => {
  const p = payloadOf({ [K1]: 'v1', [K2]: 'v2' });
  assert.deepEqual(p, { [SAFE]: 'v1', [SAFE + '#2']: 'v2' });
});

test('three secret keys colliding keep all values', () => {
  const p = payloadOf({ [K1]: 'v1', [K2]: 'v2', [K3]: 'v3' });
  assert.deepEqual(p, { [SAFE]: 'v1', [SAFE + '#2']: 'v2', [SAFE + '#3']: 'v3' });
});

test('literal redacted key vs secret key, both orders', () => {
  assert.deepEqual(payloadOf({ [SAFE]: 'lit', [K1]: 'sec' }), { [SAFE]: 'lit', [SAFE + '#2']: 'sec' });
  assert.deepEqual(payloadOf({ [K1]: 'sec', [SAFE]: 'lit' }), { [SAFE]: 'sec', [SAFE + '#2']: 'lit' });
});

test('literal key equal to a generated suffix does not get overwritten', () => {
  const p = payloadOf({ [K1]: 'a', [K2]: 'b', [SAFE + '#2']: 'c' });
  assert.deepEqual(Object.values(p).sort(), ['a', 'b', 'c']);
  assert.equal(Object.keys(p).length, 3);
});

test('sensitive keys colliding with each other', () => {
  const k1 = 'password=' + 'x'.repeat(12) + 'one';
  const k2 = 'password=' + 'y'.repeat(12) + 'two';
  const safe1 = redactSecrets(k1);
  const p = payloadOf({ [k1]: 'v1', [k2]: 'v2', normal: 'ok' });
  assert.equal(p.normal, 'ok');
  assert.equal(Object.keys(p).length, 3);
  if (redactSecrets(k2) === safe1) {
    assert.equal(p[safe1], '[REDACTED:sensitive_key]');
    assert.equal(p[safe1 + '#2'], '[REDACTED:sensitive_key]');
  }
  const s = JSON.stringify(p);
  assert.ok(!s.includes('v1') && !s.includes('v2'));
});

test('plain sensitive keys: sensitive key collides with redacted literal key', () => {
  // `token=...` style key is sensitive and redacts; a normal literal key equal to its redaction collides.
  const sk = 'api_token=' + 'z'.repeat(20);
  assert.equal(isSensitiveKey(sk), true);
  const safe = redactSecrets(sk);
  for (const payload of [{ [sk]: 'secret-value', [safe]: 'plain' }, { [safe]: 'plain', [sk]: 'secret-value' }]) {
    const p = payloadOf(payload);
    assert.equal(Object.keys(p).length, 2);
    assert.ok(Object.values(p).includes('plain'));
    assert.ok(Object.values(p).includes('[REDACTED:sensitive_key]'));
    assert.ok(!JSON.stringify(p).includes('secret-value'));
  }
});

test('nested objects and arrays of objects with colliding keys', () => {
  const p = payloadOf({ outer: { inner: { [K1]: 1, [K2]: 2 } }, list: [{ [K1]: 'x', [K2]: 'y' }, { [K3]: 'z' }] });
  assert.deepEqual(p, {
    outer: { inner: { [SAFE]: 1, [SAFE + '#2']: 2 } },
    list: [{ [SAFE]: 'x', [SAFE + '#2']: 'y' }, { [SAFE]: 'z' }],
  });
});

test('ordinary keys unchanged, chain verifies, no leaks', () => {
  const payload = { alpha: 1, beta: { gamma: [1, 'two', null] }, [K1]: 'v1', [K2]: 'v2', note: 'token=' + 'q'.repeat(20) };
  const e0 = entryWith({ alpha: 1, beta: 'b', list: [{ c: 2 }] });
  assert.deepEqual(e0.payload, { alpha: 1, beta: 'b', list: [{ c: 2 }] });
  assert.equal(e0.entryHash, 'e4bb202ec57b1051cb6827bd75085f29c89a7fc7a2ae43542f9508d3bac226d7');
  const e1 = buildAuditEntry(e0, { ts: 't', event: 'e', actor: 'a', payload });
  assert.deepEqual(verifyAuditChain([e0, e1]), { ok: true });
  const s = JSON.stringify(e1);
  assert.ok(!s.includes('A'.repeat(16)) && !s.includes('B'.repeat(16)) && !s.includes('q'.repeat(20)));
  assert.ok(s.includes('v1') && s.includes('v2'));
});

test('legacy stored entry with an own __proto__ verifies without re-sanitizing', () => {
  const stored = JSON.parse(`{"seq":0,"ts":"2026-01-01T00:00:00Z","event":"e","actor":"a",
    "payload":{"__proto__":{"x":1},"ok":2},"previousHash":"${'0'.repeat(64)}",
    "entryHash":"99963ef059d9407e2b0921550c5d75e46f28eaf20bc4a9b2ac9bf01acb1c399b"}`);
  assert.deepEqual(verifyAuditChain([stored]), { ok: true });
  stored.payload.__proto__.x++;
  assert.deepEqual(verifyAuditChain([stored]), { ok: false, index: 0, reason: 'entry_hash_mismatch' });
});

test('__proto__ key is kept as own data property', () => {
  const payload = JSON.parse('{"__proto__": {"x": 1}, "ok": 2}');
  const p = payloadOf(payload);
  assert.ok(Object.prototype.hasOwnProperty.call(p, '__proto__'));
  assert.equal(Object.getPrototypeOf(p), Object.prototype);
});

test('strict mode still fails closed on secret and sensitive keys', () => {
  assert.throws(() => entryWith({ [K1]: 'v' }, true), /fail-closed/);
  assert.throws(() => entryWith({ ok: { password: 'x' } }, true), /fail-closed/);
  assert.throws(() => entryWith({ [K1]: 1, [K2]: 2 }, true), /fail-closed/);
  assert.doesNotThrow(() => entryWith({ ok: 1, list: [{ a: 2 }] }, true));
});
