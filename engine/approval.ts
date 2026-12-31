// M4: Ed25519 local approval authority. The signing key stays with the owner; verifiers hold only the public key.
import { createHash, createPrivateKey, createPublicKey, generateKeyPairSync, sign, verify } from 'node:crypto';
import { canonicalJson } from './canonical.ts';

export type ApprovalClaim = {
  schemaVersion: 1;
  approvalId: string;
  runId: string;
  digest: string;
  nonce: string;
  action: string;
  issuedAt: number;
  expiresAt: number;
  ownerSubject: string;
  keyId: string;
};
export type SignedApprovalClaim = { claim: ApprovalClaim; signature: string };
export type ApprovalExpectation = { runId: string; digest: string; nonce: string; action: string; keyId?: string; ownerSubject?: string };
export type ApprovalRejection = 'bad_signature' | 'expired' | 'not_yet_valid' | 'digest_mismatch' | 'run_mismatch' | 'action_mismatch' | 'nonce_mismatch' | 'unknown_key' | 'revoked' | 'malformed' | 'owner_mismatch';
export type ApprovalVerdict = { ok: true; claim: ApprovalClaim } | { ok: false; reason: ApprovalRejection };
export type VerifyOptions = { skewMs?: number; revokedApprovalIds?: Iterable<string> };

export function keyIdOf(publicKeyPem: string): string {
  const der = createPublicKey(publicKeyPem).export({ type: 'spki', format: 'der' });
  return createHash('sha256').update(der).digest('hex').slice(0, 32);
}

export function createApprovalKeyPair(): { keyId: string; publicKeyPem: string; privateKeyPem: string } {
  const { publicKey, privateKey } = generateKeyPairSync('ed25519');
  const publicKeyPem = publicKey.export({ type: 'spki', format: 'pem' }).toString();
  const privateKeyPem = privateKey.export({ type: 'pkcs8', format: 'pem' }).toString();
  return { keyId: keyIdOf(publicKeyPem), publicKeyPem, privateKeyPem };
}

const STR_FIELDS = ['approvalId', 'runId', 'digest', 'nonce', 'action', 'ownerSubject', 'keyId'] as const;
const FIELD_SET = new Set<string>(['schemaVersion', 'issuedAt', 'expiresAt', ...STR_FIELDS]);

function wellFormed(c: unknown): c is ApprovalClaim {
  if (!c || typeof c !== 'object') return false;
  const o = c as Record<string, unknown>;
  if (Object.keys(o).length !== FIELD_SET.size || !Object.keys(o).every((k) => FIELD_SET.has(k))) return false;
  if (o.schemaVersion !== 1) return false;
  for (const f of STR_FIELDS) if (typeof o[f] !== 'string' || (o[f] as string).length === 0) return false;
  if (typeof o.ownerSubject !== 'string' || (o.ownerSubject as string).trim().length === 0) return false;
  return Number.isFinite(o.issuedAt) && Number.isFinite(o.expiresAt) && (o.expiresAt as number) > (o.issuedAt as number);
}

export function signApprovalClaim(claim: ApprovalClaim, privateKeyPem: string): SignedApprovalClaim {
  if (!wellFormed(claim)) throw new Error('malformed approval claim');
  const sig = sign(null, Buffer.from(canonicalJson(claim), 'utf8'), createPrivateKey(privateKeyPem));
  return { claim, signature: sig.toString('base64') };
}

export function verifyApprovalClaim(signed: SignedApprovalClaim, publicKeyPem: string, expected: ApprovalExpectation, nowMs: number, opts: VerifyOptions = {}): ApprovalVerdict {
  // PLAN §3.2 forbids early approval: default clock skew is 0 and only a positive, finite skew relaxes it.
  const skew = opts.skewMs ?? 0;
  const no = (reason: ApprovalRejection): ApprovalVerdict => ({ ok: false, reason });
  if (!Number.isFinite(nowMs)) return no('malformed');
  if (opts.skewMs !== undefined && (!Number.isFinite(opts.skewMs) || opts.skewMs < 0)) return no('malformed');
  if (!signed || typeof signed.signature !== 'string' || signed.signature.length === 0 || !wellFormed(signed.claim)) return no('malformed');
  const c = signed.claim;
  // Strict canonical Base64, exactly-64-byte Ed25519 signature.
  let sigBuf: Buffer;
  try {
    sigBuf = Buffer.from(signed.signature, 'base64');
    if (sigBuf.toString('base64') !== signed.signature) return no('malformed');
    if (sigBuf.length !== 64) return no('bad_signature');
  } catch { return no('malformed'); }
  let realKeyId: string;
  let realKey: ReturnType<typeof createPublicKey>;
  try {
    realKey = createPublicKey(publicKeyPem);
    if (realKey.asymmetricKeyType !== 'ed25519') return no('unknown_key');
    realKeyId = keyIdOf(publicKeyPem);
  } catch { return no('unknown_key'); }
  if (c.keyId !== realKeyId || (expected.keyId !== undefined && expected.keyId !== realKeyId)) return no('unknown_key');
  let valid = false;
  try {
    valid = verify(null, Buffer.from(canonicalJson(c), 'utf8'), realKey, sigBuf);
  } catch { valid = false; }
  if (!valid) return no('bad_signature');
  for (const id of opts.revokedApprovalIds ?? []) if (id === c.approvalId) return no('revoked');
  if (c.runId !== expected.runId) return no('run_mismatch');
  if (c.digest !== expected.digest) return no('digest_mismatch');
  if (c.action !== expected.action) return no('action_mismatch');
  if (c.nonce !== expected.nonce) return no('nonce_mismatch');
  if (expected.ownerSubject !== undefined && c.ownerSubject !== expected.ownerSubject) return no('owner_mismatch');
  if (!(nowMs < c.expiresAt)) return no('expired');
  if (c.issuedAt > nowMs + skew) return no('not_yet_valid');
  return { ok: true, claim: c };
}
