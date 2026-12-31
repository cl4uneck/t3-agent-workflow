// M4: sanitized, hash-chained audit log.
import { canonicalJson, sha256Hex } from './canonical.ts';
import { isSensitiveKey, redactSecrets, scanForSecrets } from './sanitize.ts';

export const GENESIS_HASH = '0'.repeat(64);

export type AuditEntry = {
  seq: number;
  ts: string;
  event: string;
  actor: string;
  payload: unknown;
  previousHash: string;
  entryHash: string;
};
export type AuditInput = { ts: string; event: string; actor: string; payload?: unknown };
export type AuditOptions = { strict?: boolean; extraMarkers?: string[] };
export type ChainVerdict = { ok: true } | { ok: false; index: number; reason: string };
/** Optional trusted checkpoint; when provided, tail truncation is always detected. */
export type AuditCheckpoint = { expectedLastSeq: number; expectedLastHash: string };

function sanitizeValue(v: unknown, opts: AuditOptions, depth = 0): unknown {
  if (depth > 20) throw new Error('audit payload too deep');
  const markers = opts.extraMarkers ?? [];
  const str = (s: string): string => {
    if (scanForSecrets(s, markers).length > 0) {
      if (opts.strict) throw new Error('audit: secret detected in payload (fail-closed)');
      return redactSecrets(s, markers);
    }
    return s;
  };
  if (typeof v === 'string') return str(v);
  if (v === null || typeof v === 'number' || typeof v === 'boolean') return v;
  if (v === undefined) return null;
  if (Array.isArray(v)) return v.map((x) => sanitizeValue(x, opts, depth + 1));
  if (typeof v === 'object') {
    // Map keeps colliding keys from silently overwriting each other (BL-01);
    // suffix pattern matches redactStructured in sanitize.ts.
    const entries = new Map<string, unknown>();
    const suffix = new Map<string, number>();
    for (const [k, x] of Object.entries(v as Record<string, unknown>)) {
      const base = str(k);
      let safeKey = base;
      let n = suffix.get(base) ?? 1;
      while (entries.has(safeKey)) safeKey = base + '#' + ++n;
      suffix.set(base, n);
      if (isSensitiveKey(k)) {
        if (opts.strict) throw new Error('audit: sensitive key in payload (fail-closed)');
        entries.set(safeKey, '[REDACTED:sensitive_key]');
        continue;
      }
      entries.set(safeKey, sanitizeValue(x, opts, depth + 1));
    }
    return Object.fromEntries(entries);
  }
  return str(String(v));
}

function hashOf(rec: Omit<AuditEntry, 'entryHash'>): string {
  return sha256Hex(canonicalJson(rec));
}

export function buildAuditEntry(previous: AuditEntry | null, input: AuditInput, opts: AuditOptions = {}): AuditEntry {
  const rec = {
    seq: previous ? previous.seq + 1 : 0,
    ts: String(sanitizeValue(input.ts, opts)),
    event: String(sanitizeValue(input.event, opts)),
    actor: String(sanitizeValue(input.actor, opts)),
    payload: sanitizeValue(input.payload ?? null, opts),
    previousHash: previous ? previous.entryHash : GENESIS_HASH,
  };
  return { ...rec, entryHash: hashOf(rec) };
}

export function verifyAuditChain(entries: AuditEntry[], checkpoint?: AuditCheckpoint | { allowEmpty: true }): ChainVerdict {
  if (entries.length === 0) {
    if (checkpoint && (checkpoint as { allowEmpty?: boolean }).allowEmpty === true) return { ok: true };
    return { ok: false, index: 0, reason: 'empty_chain' };
  }
  let prev = GENESIS_HASH;
  for (let i = 0; i < entries.length; i++) {
    const e = entries[i];
    if (!e || typeof e.entryHash !== 'string') return { ok: false, index: i, reason: 'malformed' };
    if (e.seq !== i) return { ok: false, index: i, reason: 'bad_seq' };
    if (e.previousHash !== prev) return { ok: false, index: i, reason: 'previous_hash_mismatch' };
    const { entryHash, ...rest } = e;
    if (hashOf(rest) !== entryHash) return { ok: false, index: i, reason: 'entry_hash_mismatch' };
    prev = entryHash;
  }
  if (checkpoint && !(checkpoint as { allowEmpty?: boolean }).allowEmpty) {
    const ck = checkpoint as AuditCheckpoint;
    const last = entries[entries.length - 1];
    if (Number.isFinite(ck.expectedLastSeq) && last.seq !== ck.expectedLastSeq) return { ok: false, index: entries.length - 1, reason: 'checkpoint_seq_mismatch' };
    if (typeof ck.expectedLastHash === 'string' && last.entryHash !== ck.expectedLastHash) return { ok: false, index: entries.length - 1, reason: 'checkpoint_hash_mismatch' };
  }
  return { ok: true };
}
