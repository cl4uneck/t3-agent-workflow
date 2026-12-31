import { findCaseCollisions, pathComponents, validateRelPath } from '../../engine/paths-guard.ts';
import { detectPromptInjection, scanForSecrets } from '../../engine/sanitize.ts';
import { assertAgentIsolationContract } from './isolated-research.ts';
import { dispatchRole } from './research.ts';

export type AuthorResult = { diff: string; rationale: string; touchedPaths: string[] };
export type Feedback = { trigger: 'retry_after_findings' | 'test_failure'; summary: string; previousDiff: string };

function invalid(): never { throw new Error('INVALID_AUTHOR_RESULT'); }

export function parseAuthorResult(raw: unknown, maxBytes = 200_000, maxFiles = 50): AuthorResult {
  if (!Number.isSafeInteger(maxBytes) || maxBytes <= 0 || !Number.isSafeInteger(maxFiles) || maxFiles <= 0) invalid();
  maxBytes = Math.min(maxBytes, 200_000);
  maxFiles = Math.min(maxFiles, 50);
  if (typeof raw === 'string') {
    if (raw.length > 2_000_000 || Buffer.byteLength(raw) > 2_000_000) invalid();
    try { raw = JSON.parse(raw); } catch { invalid(); }
  }
  if (!raw || typeof raw !== 'object' || ![Object.prototype, null].includes(Object.getPrototypeOf(raw)) ||
      Reflect.ownKeys(raw).length !== 3) invalid();
  const value = (k: string) => Object.getOwnPropertyDescriptor(raw, k)?.value;
  const diff = value('diff'), rationale = value('rationale'), touchedPaths = value('touchedPaths');
  if (!Array.isArray(touchedPaths) || !touchedPaths.length || touchedPaths.length > maxFiles) invalid();
  function bounded(s: unknown, limit: number) {
    if (typeof s !== 'string' || s.length > limit || Buffer.byteLength(s) > limit ||
        !s.trim() || Buffer.from(s).toString('utf8') !== s) invalid();
  }
  bounded(diff, maxBytes);
  bounded(rationale, 4096);
  const paths: string[] = [];
  for (let i = 0; i < touchedPaths.length; i++) {
    const p = Object.getOwnPropertyDescriptor(touchedPaths, String(i))?.value;
    bounded(p, 1024);
    const check = validateRelPath(p);
    if (!check.ok || check.path !== p || p.normalize('NFC') !== p || paths.includes(p)) invalid();
    paths.push(p);
  }
  if (findCaseCollisions(pathComponents(paths)).length) invalid();
  for (const s of [diff, rationale, ...paths]) {
    if (scanForSecrets(s).length) throw new Error('SECRET_DETECTED');
    if (detectPromptInjection(s).length) throw new Error('PROMPT_INJECTION');
  }
  return { diff, rationale, touchedPaths: paths.sort() };
}

type Dispatch = Parameters<typeof dispatchRole>[0];
export function* dispatchAuthor(input: Omit<Dispatch, 'role' | 'distinctModelFamily' | 'trigger'> & {
  feedback?: Feedback; maxBytes?: number; maxFiles?: number;
}) {
  assertAgentIsolationContract(input.mode, input.sandboxAdapter);
  const { choice, feedback } = input;
  const trigger = feedback && choice.escalation &&
    (choice.escalationMode === 'auto' ? !choice.escalationTriggers || choice.escalationTriggers.includes(feedback.trigger)
      : !!input.manualApproval) ? feedback.trigger : undefined;
  const result = yield* dispatchRole({ ...input, role: 'author', distinctModelFamily: true, trigger });
  if (result.raw?.outcome !== 'done') throw new Error(result.raw?.outcome === 'blocked' ? result.audit?.code : 'AUTHOR_FAILED');
  return { ...parseAuthorResult(result.raw.value, input.maxBytes, input.maxFiles),
    authorId: result.selected.model, authorModelFamily: result.selected.family };
}
