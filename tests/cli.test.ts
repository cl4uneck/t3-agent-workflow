// tests/cli.test.ts — end-to-end subprocess tests for the Owner Trusted Local CLI.
// Every CLI command runs as a REAL `node cli/main.ts ...` subprocess against a temp
// directory whose path includes spaces and Cyrillic ("Тест CLI Пробелы").
import { audit14Cases, cycle16Cases, cycle16MatrixCases, cycle17Cases, cycle18Cases, cycle19Cases, cycle20Cases, cycle21Cases, cycle22Cases } from './a14-cases.ts'
import { test } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync, spawn } from 'node:child_process'
import { execFileSync } from 'node:child_process'
import { randomUUID, generateKeyPairSync } from 'node:crypto'
import { DatabaseSync } from 'node:sqlite'
import * as fs from 'node:fs'
import * as os from 'node:os'
import * as path from 'node:path'
import { pathToFileURL } from 'node:url'
import { keyIdOf, verifyApprovalClaim } from '../engine/approval.ts'
import { computeProposalDigest, sha256Hex, canonicalJson } from '../engine/canonical.ts'
import type { ProposalRevision } from '../engine/types.ts'
import { verifyApprovalRef } from '../workflows/fix.ts'

const REPO = path.resolve(import.meta.dirname, '..')
const CLI = path.join(REPO, 'cli', 'main.ts')

function runCli(args: string[], opts: { cwd?: string } = {}): { status: number | null; stdout: string; stderr: string } {
  const r = spawnSync(process.execPath, [CLI, ...args], {
    cwd: opts.cwd ?? REPO,
    encoding: 'utf8',
    windowsHide: true,
    timeout: 120_000,
  })
  return { status: r.status, stdout: r.stdout ?? '', stderr: r.stderr ?? '' }
}

function parseJson(res: { status: number | null; stdout: string; stderr: string }): Record<string, unknown> {
  try {
    return JSON.parse(res.stdout) as Record<string, unknown>
  } catch {
    throw new Error(`CLI did not emit JSON (status=${res.status})\nstdout: ${res.stdout}\nstderr: ${res.stderr}`)
  }
}

function fixture(): { root: string; stateDir: string } {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'Тест CLI Пробелы-'))
  const stateDir = path.join(root, 'state dir')
  fs.mkdirSync(stateDir, { recursive: true })
  return { root, stateDir }
}

function withFixture(fn: (f: { root: string; stateDir: string; run: typeof runCli }) => void | Promise<void>): Promise<void> {
  const f = fixture()
  return (async () => {
    try {
      await fn({ ...f, run: runCli })
    } finally {
      fs.rmSync(f.root, { recursive: true, force: true, maxRetries: 5 })
    }
  })()
}

function approveFlags(stateDir: string, over: Record<string, string> = {}): { status: number | null; stdout: string; stderr: string } {
  const args = [
    'approve',
    '--run-id', over.runId ?? 'run-1',
    '--digest', over.digest ?? sha256Hex('digest-1'),
    '--nonce', over.nonce ?? 'nonce-1',
    '--action', over.action ?? 'apply_local_patch',
    '--ttl-sec', over.ttlSec ?? '3600',
    '--unsafe-raw-digest',
    '--owner', over.owner ?? 'synthetic-owner',
    '--state-dir', stateDir,
    '--json',
  ]
  return runCli(args)
}

test('--help prints all commands and exits 0', () => {
  for (const args of [['--help'], ['help']]) {
    const r = runCli(args)
    assert.equal(r.status, 0, r.stderr)
    for (const word of ['approve', 'revoke', 'status', 'ingest', 'reconcile', 'calibrate', 'install', '--json']) {
      assert.ok(r.stdout.includes(word), `help output should mention ${word}`)
    }
  }
})

test('approve: returned generated and explicit nonces identify signed run-bound approvals', async () => {
  for (const explicit of [false, true]) await withFixture(async ({ stateDir, root }) => {
    const proposal: ProposalRevision = {
      schemaVersion: 1, project: 'pilot', source: { sourceId: 'issue:nonce', sourceRevision: 1 },
      revision: '1', revisionId: 'rev-1', baseSha: 'a'.repeat(40), goal: 'Fix issue',
      allowedActions: ['apply_local_patch'], allowedPaths: ['src/fix.ts'], requiredTests: ['node --test'],
      policy: { riskLevel: 'low' }, limits: { maxFiles: 1, maxLines: 20 }, expiresAt: '2035-01-01T00:00:00Z',
    }
    const file = path.join(root, 'proposal.json')
    fs.writeFileSync(file, JSON.stringify(proposal))
    const runId = `fix-${randomUUID()}`
    const args = ['approve', '--proposal', file, '--run-id', runId, '--action', 'apply_local_patch', '--state-dir', stateDir]
    if (explicit) args.push('--nonce', 'explicit-nonce')
    const res = runCli([...args, '--json'])
    assert.equal(res.status, 0, res.stderr)
    const out = parseJson(res)
    assert.equal(typeof out.nonce, 'string')
    assert.ok(out.nonce)
    if (explicit) assert.equal(out.nonce, 'explicit-nonce')
    const db = new DatabaseSync(path.join(stateDir, 'executor.sqlite'))
    const row = db.prepare('SELECT claim_json, signature FROM approvals WHERE approval_id = ?').get(String(out.approvalId)) as Record<string, unknown>
    db.close()
    const claim = JSON.parse(String(row.claim_json))
    const publicKey = fs.readFileSync(path.join(stateDir, 'keys', 'owner_ed25519.pub.pem'), 'utf8')
    const expected = { runId, digest: computeProposalDigest(proposal), nonce: String(out.nonce), action: 'apply_local_patch', keyId: String(out.keyId) }
    assert.equal(verifyApprovalClaim({ claim, signature: String(row.signature) }, publicKey, expected, Date.now()).ok, true)
    const ref = { ...expected, stateDir, expectedApprovalId: String(out.approvalId) }
    const previousStateDir = process.env.T3_WORKFLOW_STATE_DIR
    process.env.T3_WORKFLOW_STATE_DIR = stateDir
    try {
      assert.equal(verifyApprovalRef(ref).ok, true)
      assert.equal(verifyApprovalRef({ ...ref, runId: 'other-run' }).ok, false)
      assert.equal(verifyApprovalRef({ ...ref, nonce: 'other-nonce' }).ok, false)
    } finally {
      if (previousStateDir === undefined) delete process.env.T3_WORKFLOW_STATE_DIR
      else process.env.T3_WORKFLOW_STATE_DIR = previousStateDir
    }

    const human = runCli(['approve', '--digest', sha256Hex('human'), '--unsafe-raw-digest', '--state-dir', stateDir])
    assert.equal(human.status, 0, human.stderr)
    const humanNonce = human.stdout.match(/nonce:\s+(\S+)/)?.[1]
    assert.ok(humanNonce)
    const humanDb = new DatabaseSync(path.join(stateDir, 'executor.sqlite'))
    const humanRow = humanDb.prepare('SELECT nonce FROM approvals WHERE run_id = ?').get('manual') as Record<string, unknown>
    humanDb.close()
    assert.equal(humanNonce, humanRow.nonce)
    assert.ok(human.stdout.includes(path.join(stateDir, 'keys', 'owner_ed25519.pem')))
    assert.match(human.stdout, /runId:\s+manual/)
    assert.ok(!human.stdout.includes('BEGIN PRIVATE KEY'))
  })
})

test('approve: owner signs an Ed25519 claim, records it in SQLite, and never prints the private key', async () => {
  await withFixture(async ({ stateDir, root }) => {
    const res = approveFlags(stateDir)
    assert.equal(res.status, 0, res.stderr)
    const out = parseJson(res)
    assert.equal(out.ok, true, JSON.stringify(out))
    const approvalId = String(out.approvalId)

    // SQLite journal: exactly one approval row.
    const dbPath = path.join(stateDir, 'executor.sqlite')
    const db = new DatabaseSync(dbPath)
    let row: Record<string, unknown> | undefined
    try {
      const rows = db.prepare('SELECT approval_id, run_id, digest, claim_json, signature, key_id, issued_at, expires_at FROM approvals').all() as Record<string, unknown>[]
      assert.equal(rows.length, 1)
      row = rows[0] as Record<string, unknown>
      assert.equal(String(row.approval_id), approvalId)
      assert.equal(String(row.run_id), 'run-1')
      assert.equal(String(row.key_id), String(out.keyId))
    } finally {
      db.close()
    }

    // Keypair files exist; keyId derives from the public key.
    const privFile = path.join(stateDir, 'keys', 'owner_ed25519.pem')
    const pubFile = path.join(stateDir, 'keys', 'owner_ed25519.pub.pem')
    assert.ok(fs.existsSync(privFile))
    assert.ok(fs.existsSync(pubFile))
    const privPem = fs.readFileSync(privFile, 'utf8')
    const pubPem = fs.readFileSync(pubFile, 'utf8')
    assert.match(privPem, /BEGIN PRIVATE KEY/)
    assert.equal(keyIdOf(pubPem), String(out.keyId))

    // The signature stored in the journal verifies against the trusted public key.
    const signed = { claim: JSON.parse(String(row.claim_json)), signature: String(row.signature) }
    const verdict = verifyApprovalClaim(signed, pubPem, { runId: 'run-1', digest: sha256Hex('digest-1'), nonce: 'nonce-1', action: 'apply_local_patch', keyId: String(out.keyId) }, Date.now())
    assert.equal(verdict.ok, true, JSON.stringify(verdict))

    // The private key never reaches stdout or stderr.
    const combined = res.stdout + res.stderr
    assert.ok(!combined.includes('PRIVATE KEY'), 'PEM header must not leak')
    assert.ok(!combined.includes(privPem.trim()), 'private key bytes must not leak')

    // Proposal mode: canonical digest is computed from the proposal revision.
    const proposal: ProposalRevision = {
      schemaVersion: 1,
      project: 'pilot',
      source: { sourceId: 'issue:1', sourceRevision: 1, evidenceSummary: 'reproduced on synthetic fixture' },
      revision: '2',
      baseSha: 'a'.repeat(40),
      goal: 'Preserve the UTF-8 CSV first row',
      revisionId: 'rev-2',
      allowedActions: ['apply_local_patch'],
      allowedPaths: ['src/csv.ts'],
      requiredTests: ['node --test'],
      policy: { riskLevel: 'low' },
      limits: { maxFiles: 2, maxLines: 20 },
      expiresAt: '2035-01-01T00:00:00Z',
    }
    const proposalFile = path.join(root, 'proposal.json')
    fs.writeFileSync(proposalFile, JSON.stringify(proposal))
    const expectedDigest = computeProposalDigest(proposal)
    const pRes = runCli(['approve', '--proposal', proposalFile, '--digest', expectedDigest, '--run-id', 'run-2', '--nonce', 'nonce-2', '--ttl-sec', '1800', '--state-dir', stateDir, '--json'])
    assert.equal(pRes.status, 0, pRes.stderr)
    const pOut = parseJson(pRes)
    assert.equal(pOut.source, 'proposal')
    assert.equal(String(pOut.digest), expectedDigest)
    assert.equal(String(pOut.ttlSec), '1800')
    assert.ok(!(pRes.stdout + pRes.stderr).includes(privPem.trim()))
  })
})

test('status: JSON report verifies the audit chain and journal tables', async () => {
  await withFixture(async ({ stateDir }) => {
    approveFlags(stateDir)
    const s = runCli(['status', '--state-dir', stateDir, '--json'])
    assert.equal(s.status, 0, s.stderr)
    const out = parseJson(s)
    assert.equal(out.ok, true)
    assert.equal(out.auditChainOk, true, JSON.stringify(out))
    assert.equal(out.writesFrozen, false)
    assert.ok(Number(out.checkpointSeq) >= 1)
    assert.equal((out.counts as Record<string, number>).approvals, 1)
    assert.equal((out.counts as Record<string, number>).revocations, 0)
    const approvals = out.approvals as Array<Record<string, unknown>>
    assert.equal(approvals.length, 1)
    assert.equal(approvals[0]?.revoked, false)

    // Readable (non-JSON) summary also exits 0.
    const r = runCli(['status', '--state-dir', stateDir])
    assert.equal(r.status, 0, r.stderr)
    assert.ok(r.stdout.includes('auditChainOk'))
  })
})

test('revoke: records revocation in the journal; repeated revoke reports alreadyRevoked', async () => {
  await withFixture(async ({ stateDir }) => {
    const approve = parseJson(approveFlags(stateDir))
    const approvalId = String(approve.approvalId)

    const r1 = runCli(['revoke', '--approval-id', approvalId, '--reason', 'test revoke', '--actor', 'owner', '--state-dir', stateDir, '--json'])
    assert.equal(r1.status, 0, r1.stderr)
    const o1 = parseJson(r1)
    assert.equal(o1.ok, true)
    assert.equal(o1.alreadyRevoked, false)

    const r2 = runCli(['revoke', '--approval-id', approvalId, '--reason', 'again', '--actor', 'owner', '--state-dir', stateDir, '--json'])
    assert.equal(r2.status, 0, r2.stderr)
    assert.equal(parseJson(r2).alreadyRevoked, true)

    const db = new DatabaseSync(path.join(stateDir, 'executor.sqlite'))
    try {
      const rows = db.prepare('SELECT approval_id, reason, actor FROM revocations').all() as Record<string, unknown>[]
      assert.equal(rows.length, 1)
      assert.equal(String(rows[0]?.approval_id), approvalId)
      assert.equal(String(rows[0]?.reason), 'test revoke')
    } finally {
      db.close()
    }

    const r3 = runCli(['revoke', '--approval-id', 'does-not-exist', '--state-dir', stateDir, '--json'])
    assert.notEqual(r3.status, 0)
    assert.equal(parseJson(r3).code, 'APPROVAL_NOT_FOUND')
  })
})

test('ingest: repeated import is idempotent (1 identity, revision 1) and suggests duplicates without merging', async () => {
  await withFixture(async ({ stateDir, root }) => {
    const issueFile = path.join(REPO, 'examples', 'csv-first-row', 'issues', 'issue-1.json')
    const base = ['ingest', '--input', issueFile, '--project', 'pilot', '--state-dir', stateDir, '--json']

    const first = parseJson(runCli(base))
    assert.equal(first.ok, true, JSON.stringify(first))
    assert.equal((first.totals as Record<string, number>).inQueue, 1)
    assert.equal((first.identities as Array<Record<string, unknown>>)[0]?.revision, 1)

    const second = parseJson(runCli(base))
    assert.equal(second.ok, true)
    assert.equal((second.totals as Record<string, number>).inQueue, 1)
    assert.equal((second.totals as Record<string, number>).changed, 0)
    assert.equal((second.identities as Array<Record<string, unknown>>)[0]?.revision, 1)

    // A second, near-identical issue (different immutable id) must be SUGGESTED as a
    // duplicate pair — never auto-merged across identities.
    const dupFile = path.join(root, 'dup issue.json')
    fs.writeFileSync(
      dupFile,
      JSON.stringify([
        {
          id: 2,
          title: 'Импорт CSV не сохраняет первую строку',
          body: 'При импорте UTF-8 CSV без заголовка первая запись пропадает.\n\nSynthetic test case: input `Ada,42\nLin,37\n` with default options must return two rows, preserving `Ada,42`.',
          state: 'open',
          labels: ['bug'],
          url: 'https://github.com/example/csv-importer/issues/2',
          updated_at: '',
        },
      ]),
    )
    const third = parseJson(runCli(['ingest', '--input', dupFile, '--project', 'pilot', '--state-dir', stateDir, '--json']))
    assert.equal(third.ok, true, JSON.stringify(third))
    assert.equal((third.totals as Record<string, number>).inQueue, 2, 'two distinct identities, never merged')
    const dups = third.suggestedDuplicates as Array<{ left: string; right: string; similarity: number }>
    assert.ok(dups.length >= 1, `expected a suggested duplicate pair, got ${JSON.stringify(dups)}`)
    assert.ok(
      dups.some((p) => p.left === 'github:github.com:pilot:1' && p.right === 'github:github.com:pilot:2'),
      `pair should reference both identities: ${JSON.stringify(dups)}`,
    )
    assert.ok(dups.every((p) => p.similarity >= 0.75))

    assert.ok(fs.existsSync(path.join(stateDir, 'queues', `${(await import('node:crypto')).createHash('sha256').update('pilot').digest('hex')}.json`)), 'project-specific queue must persist')
    assert.ok((third.priorities as unknown[]).length === 2)
  })
})

test('reconcile: backup, witness rollback detection via restore-check, and unfenced reconcile refusal', async () => {
  await withFixture(async ({ stateDir, root }) => {
    // Seed two sequential approvals so the checkpoint sequence advances.
    approveFlags(stateDir, { runId: 'r-a', digest: sha256Hex('d-a'), nonce: 'n-a' })
    approveFlags(stateDir, { runId: 'r-b', digest: sha256Hex('d-b'), nonce: 'n-b' })

    const backupFile = path.join(root, 'bak.sqlite')
    const b = parseJson(runCli(['reconcile', '--backup', backupFile, '--state-dir', stateDir, '--target-repo', root, '--json']))
    assert.equal(b.ok, true, JSON.stringify(b))
    assert.equal(b.mode, 'backup')
    const backupSeq = Number(b.checkpointSeq)
    assert.ok(backupSeq >= 1)

    // Witness equal to the snapshot's own checkpoint: no rollback, writes stay open.
    const witness = path.join(stateDir, 'witness.json')
    const rSafe = parseJson(runCli(['reconcile', '--restore-check', backupFile, '--restore-dir', path.join(root, 'restore-safe'), '--witness-file', witness, '--witness-seq', String(backupSeq), '--state-dir', stateDir, '--json']))
    assert.equal(rSafe.ok, true, JSON.stringify(rSafe))
    assert.equal(rSafe.rollbackDetected, false)
    assert.equal(rSafe.writesFrozen, false)
    assert.equal(rSafe.auditChainOk, true)

    // Witness HIGHER than the snapshot's checkpoint: rollback detected, writes frozen.
    const tamperedWitness = path.join(root, 'witness-future.json')
    fs.writeFileSync(tamperedWitness, JSON.stringify({ checkpointSeq: backupSeq + 1, auditHeadHash: JSON.parse(fs.readFileSync(witness, 'utf8')).auditHeadHash }))
    const rFrozen = parseJson(runCli(['reconcile', '--restore-check', backupFile, '--restore-dir', path.join(root, 'restore-frozen'), '--witness-file', tamperedWitness, '--state-dir', stateDir, '--json']))
    assert.equal(rFrozen.ok, true, JSON.stringify(rFrozen))
    assert.equal(rFrozen.rollbackDetected, true, JSON.stringify(rFrozen))
    assert.equal(rFrozen.writesFrozen, true)

    // Fenced reconciliation: refusing without the fencing proof blocks the operation.
    const noFence = runCli(['reconcile', '--intent-id', 'bogus-intent', '--state-dir', stateDir, '--target-repo', root, '--json'])
    assert.notEqual(noFence.status, 0)
    assert.equal(parseJson(noFence).code, 'FENCE_REQUIRED')
    assert.ok(noFence.stdout.includes('FENCE_REQUIRED'))

    // Seed a reserved intent bound to the existing approval. Its workspace is absent,
    // so a complete fencing proof safely reconciles it as absent.
    const seededApproval = parseJson(approveFlags(stateDir, { runId: 'fence-seed', nonce: 'fence-seed' }))
    const intentId = randomUUID()
    const baseSha = 'b'.repeat(40)
    const dbSeed = new DatabaseSync(path.join(stateDir, 'executor.sqlite'))
    try {
      dbSeed.prepare(`INSERT INTO intents (intent_id, project_id, run_id, digest, action, approval_id, base_sha, patch_hash, patch, target_repo, revision_id, workspace_path, status, created_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)`)
        .run(intentId, 'pilot', 'fence-seed', sha256Hex('digest-1'), 'apply_local_patch', seededApproval.approvalId, baseSha, sha256Hex(''), '', root, 'rev-fence', path.join(stateDir, 'work', intentId), 'reserved', Date.now())
      dbSeed.prepare('INSERT INTO project_locks (project_id, intent_id, acquired_at) VALUES (?,?,?)').run('pilot', intentId, Date.now())
      // The fixture deliberately seeds a reserved intent directly; update its witness commitment.
      const state: Record<string, unknown> = {}
      for (const table of ['approvals', 'source_revisions', 'approval_context', 'revocations', 'intents', 'project_locks', 'receipts', 'reconciliations']) state[table] = dbSeed.prepare(`SELECT * FROM ${table}`).all().map(row => canonicalJson(row)).sort()
      state.writes_frozen = (dbSeed.prepare("SELECT value FROM journal_meta WHERE key = 'writes_frozen'").get() as { value: unknown }).value
      const witnessData = JSON.parse(fs.readFileSync(witness, 'utf8'))
      witnessData.stateCommitmentHash = sha256Hex(canonicalJson(state))
      fs.writeFileSync(witness, JSON.stringify(witnessData))
    } finally { dbSeed.close() }
    const fenced = parseJson(runCli(['reconcile', '--intent-id', intentId, '--writer-stopped', '--workspace-revoked', '--evidence-hash', 'c'.repeat(64), '--fenced-by', 'owner', '--stopped-at', String(Date.now()), '--state-dir', stateDir, '--json']))
    assert.equal(fenced.ok, true, JSON.stringify(fenced))
    assert.equal(fenced.outcome, 'absent')
  })
})

test('calibrate: dedup threshold on 30 pairs (20 train / 10 test) and top-5 agreement on 20 cards', async () => {
  await withFixture(async ({ root }) => {
    const dup = { title: 'CSV import drops header row on UTF-8 files', body: 'Importing a UTF-8 CSV without a header loses the first record and the BOM stays in the first cell.' }
    const nonDupPairs: Array<[string, string]> = [
      ['Deploy pipeline caching and queue backpressure', 'Auth cookie session timeout refresh flow'],
      ['Search index rebalancing during live traffic', 'Notification email template localization'],
      ['Database connection pool exhaustion under load', 'Dark mode toggle persists across restarts'],
      ['Grafana dashboard query timeout tuning', 'CLI autocomplete suggestions ordering'],
      ['Webhook retry backoff policy for 429s', 'Log rotation compresses stale archive files'],
      ['Kubernetes pod anti-affinity rules', 'Settings import/export JSON validation'],
      ['Frontend bundle splitting by route', 'Background worker heartbeat monitoring'],
      ['OAuth refresh token rotation edge cases', 'CSV export quoting and escaping rules'],
      ['Feature flag rollout percentage split', 'Mobile push notification badge counts'],
      ['API rate limit headers parsing', 'Keyboard shortcut conflicts in editor'],
      ['Health check endpoint liveness probe', 'Docker image layer cache invalidation'],
      ['Circuit breaker open-state metrics', 'Report aggregation window boundary'],
      ['TLS certificate auto-renewal job', 'User preference timezone conversion'],
      ['Streaming response backpressure handling', 'Input sanitization for markdown renderer'],
      ['Dead letter queue retry counter reset', 'Accessibility focus trap in modal dialog'],
    ]
    const pairs: Array<{ left: { sourceId: string; projectId: string; title: string; body: string }; right: { sourceId: string; projectId: string; title: string; body: string }; label: boolean }> = []
    for (let i = 0; i < 15; i++) {
      pairs.push({
        left: { sourceId: `dup-${i}-a`, projectId: 'proj', title: dup.title, body: dup.body },
        right: { sourceId: `dup-${i}-b`, projectId: 'proj', title: dup.title, body: dup.body },
        label: true,
      })
      pairs.push({
        left: { sourceId: `nd-${i}-a`, projectId: 'proj', title: nonDupPairs[i]?.[0] ?? `topic ${i}`, body: 'Completely unrelated description with disjoint vocabulary set.' },
        right: { sourceId: `nd-${i}-b`, projectId: 'proj', title: nonDupPairs[i]?.[1] ?? `other ${i}`, body: 'Another unrelated description, no shared meaningful terms.' },
        label: false,
      })
    }
    const pairsFile = path.join(root, 'pairs.json')
    fs.writeFileSync(pairsFile, JSON.stringify(pairs))

    // 20 cards: 5 top (score 18), 10 mid (11), 5 low (4). Owner top-5 = the 5 top cards.
    const cards: Array<Record<string, unknown>> = []
    const ownerTopK: string[] = []
    for (let i = 0; i < 5; i++) {
      const sourceId = `top-${i}`
      ownerTopK.push(sourceId)
      cards.push({
        sourceId,
        createdAt: `2026-01-01T00:00:0${i}.000Z`,
        impact: { value: 3, evidence: 'owner' },
        urgency: { value: 3, evidence: 'owner' },
        confidence: { value: 3, evidence: 'owner' },
        effort: { value: 0, evidence: 'owner' },
      })
    }
    for (let i = 0; i < 10; i++) {
      cards.push({
        sourceId: `mid-${i}`,
        createdAt: `2026-01-02T00:00:0${i}.000Z`,
        impact: { value: 2, evidence: 'owner' },
        urgency: { value: 2, evidence: 'owner' },
        confidence: { value: 2, evidence: 'owner' },
        effort: { value: 1, evidence: 'owner' },
      })
    }
    for (let i = 0; i < 5; i++) {
      cards.push({
        sourceId: `low-${i}`,
        createdAt: `2026-01-03T00:00:0${i}.000Z`,
        impact: { value: 1, evidence: 'owner' },
        urgency: { value: 1, evidence: 'owner' },
        confidence: { value: 1, evidence: 'owner' },
        effort: { value: 2, evidence: 'owner' },
      })
    }
    const cardsFile = path.join(root, 'cards.json')
    fs.writeFileSync(cardsFile, JSON.stringify({ cards, ownerTopK }))

    const res = runCli(['calibrate', '--pairs', pairsFile, '--cards', cardsFile, '--json'])
    assert.equal(res.status, 0, res.stderr)
    const out = parseJson(res)
    assert.equal(out.ok, true, JSON.stringify(out))

    const cal = out.calibration as Record<string, unknown>
    assert.equal(cal.bestThreshold, 0.75)
    const test = cal.test as Record<string, number>
    assert.equal(test.f1, 1, JSON.stringify(cal))
    assert.equal(test.precision, 1)
    assert.equal(test.recall, 1)
    assert.equal((cal.falsePositives as unknown[]).length, 0)
    assert.equal((cal.falseNegatives as unknown[]).length, 0)

    const topk = out.topk as Record<string, unknown>
    assert.equal(topk.k, 5)
    assert.equal(topk.agreement, 5, JSON.stringify(topk))
    assert.equal(topk.precision, 1)
    assert.equal(topk.ownerRecall, 1)
    assert.equal(topk.f1, 1)
    assert.deepEqual(topk.missedOwnerIds, [])
    assert.deepEqual(topk.extraPredictedIds, [])
  })
})

test('install: validates triage, installs versioned shims, and leaves settings.json untouched', async () => {
  await withFixture(async ({ root }) => {
    const appDir = path.join(root, 'apps')
    const settingsFile = path.join(root, 'settings.json')
    fs.writeFileSync(settingsFile, '{"labs":{"workflows":false}}\n')
    const before = fs.readFileSync(settingsFile, 'utf8')

    const res = runCli([
      'install',
      '--t3-workflows-dir', appDir,
      '--check-config', path.join(REPO, 'triage.ts'),
      '--settings-path', settingsFile,
      '--json',
    ])
    if (!fs.existsSync(path.join(REPO, 'workflows', 'triage.ts')) || !fs.existsSync(path.join(REPO, 'workflows', 'fix.ts'))) {
      assert.notEqual(res.status, 0)
      assert.equal(parseJson(res).code, 'MISSING_SOURCE')
      assert.equal(fs.readFileSync(settingsFile, 'utf8'), before)
      return
    }
    assert.equal(res.status, 0, res.stderr)
    const out = parseJson(res)
    assert.equal(out.ok, true, JSON.stringify(out))
    assert.equal(out.configValid, true)
    assert.equal(out.project, 'pilot')
    assert.equal(out.settingsUnchanged, true)

    // Versioned files installed.
    for (const rel of ['triage.ts', 'fix.ts', 'lib/research.ts', 'lib/snapshot.ts', 'VERSION.json']) {
      assert.ok(fs.existsSync(path.join(appDir, 'workflows', rel)), `missing ${rel}`)
    }
    const version = JSON.parse(fs.readFileSync(path.join(appDir, 'workflows', 'VERSION.json'), 'utf8'))
    assert.equal(version.schemaVersion, 1)
    const headSha = execFileSync('git', ['rev-parse', 'HEAD'], { cwd: REPO, encoding: 'utf8', windowsHide: true }).trim()
    assert.equal(version.sourceSha, headSha)

    // Both managed entry points contain file:// imports of the canonical sources.
    const triageShim = fs.readFileSync(path.join(appDir, 'workflows', 'triage.ts'), 'utf8')
    const fixShim = fs.readFileSync(path.join(appDir, 'workflows', 'fix.ts'), 'utf8')
    const managedHeader = '// t3-multi-agent-workflow managed shim'
    assert.ok(triageShim.startsWith(managedHeader))
    assert.ok(fixShim.startsWith(managedHeader))
    const triageUrl = JSON.stringify(pathToFileURL(path.join(appDir, 'bundles', version.bundleId, 'workflows', 'triage.ts')).href)
    const fixUrl = JSON.stringify(pathToFileURL(path.join(appDir, 'bundles', version.bundleId, 'workflows', 'fix.ts')).href)
    assert.ok(triageShim.includes(`import ${triageUrl}\nexport * from ${triageUrl}\n`))
    assert.ok(fixShim.includes(`import ${fixUrl}\nexport * from ${fixUrl}\n`))
    assert.doesNotMatch(triageShim, /export\s*\{\s*default\s*\}/)

    // settings.json untouched and no settings file was created inside the workflows dir.
    assert.equal(fs.readFileSync(settingsFile, 'utf8'), before)
    assert.ok(!fs.existsSync(path.join(appDir, 'settings.json')))
    assert.equal(out.filesCreated.length, 5)

    // An existing unmanaged entry point is never overwritten.
    const unmanagedDir = path.join(root, 'unmanaged destination')
    const unmanagedWorkflows = path.join(unmanagedDir, 'workflows')
    fs.mkdirSync(unmanagedWorkflows, { recursive: true })
    const unmanagedTriage = path.join(unmanagedWorkflows, 'triage.ts')
    fs.writeFileSync(unmanagedTriage, '// user-owned workflow\nexport const untouched = true\n')
    const refusal = runCli(['install', '--t3-workflows-dir', unmanagedDir, '--check-config', path.join(REPO, 'triage.ts'), '--settings-path', settingsFile, '--json'])
    assert.notEqual(refusal.status, 0)
    assert.match(refusal.stdout, /refusing to overwrite unmanaged file/i)
    assert.equal(fs.readFileSync(unmanagedTriage, 'utf8'), '// user-owned workflow\nexport const untouched = true\n')
    assert.equal(fs.readFileSync(settingsFile, 'utf8'), before)

    // Junctions/symlinks anywhere in the destination path are rejected before writing.
    const junctionRoot = path.join(root, 'junction destination')
    const outsideWorkflows = path.join(root, 'outside workflows')
    fs.mkdirSync(outsideWorkflows, { recursive: true })
    fs.mkdirSync(junctionRoot, { recursive: true })
    fs.symlinkSync(outsideWorkflows, path.join(junctionRoot, 'workflows'), 'junction')
    const unsafe = runCli(['install', '--t3-workflows-dir', junctionRoot, '--check-config', path.join(REPO, 'triage.ts'), '--settings-path', settingsFile, '--json'])
    assert.notEqual(unsafe.status, 0)
    assert.equal(parseJson(unsafe).code, 'UNSAFE_DESTINATION')
    assert.deepEqual(fs.readdirSync(outsideWorkflows), [])
    assert.equal(fs.readFileSync(settingsFile, 'utf8'), before)
  })
})

test('invalid proposals and usage errors are rejected with structured output', async () => {
  await withFixture(async ({ stateDir, root }) => {
    // Missing digest and missing proposal.
    const noDigest = runCli(['approve', '--state-dir', stateDir, '--json'])
    assert.notEqual(noDigest.status, 0)
    assert.equal(parseJson(noDigest).code, 'INVALID_DIGEST')

    // Bad proposal file.
    const bad = path.join(root, 'bad.json')
    fs.writeFileSync(bad, JSON.stringify({ schemaVersion: 99, project: 'x' }))
    const badProposal = runCli(['approve', '--proposal', bad, '--state-dir', stateDir, '--json'])
    assert.notEqual(badProposal.status, 0)
    assert.equal(parseJson(badProposal).code, 'INVALID_PROPOSAL')

    // Unknown command.
    const unknown = runCli(['frobnicate', '--json'])
    assert.notEqual(unknown.status, 0)
    assert.match(unknown.stdout, /UNKNOWN_COMMAND/)

    // Random nonce keeps two identical approvals distinct; but idempotence is enforced by the engine tuple.
    const a = approveFlags(stateDir, { runId: randomUUID(), nonce: randomUUID() })
    assert.equal(a.status, 0, a.stderr)
  })
})


test('read-only and revocation commands work without private key', async () => {
  await withFixture(async ({ stateDir, root }) => {
    const approval = parseJson(approveFlags(stateDir))
    fs.renameSync(path.join(stateDir, 'keys', 'owner_ed25519.pem'), path.join(root, 'moved.pem'))
    for (const args of [['status'], ['revoke', '--approval-id', String(approval.approvalId)], ['reconcile', '--backup', path.join(root, 'backup.sqlite')]]) {
      const r = runCli([...args, '--state-dir', stateDir, '--json'])
      assert.equal(r.status, 0, r.stdout + r.stderr)
    }
  })
})

test('manual and JSON identities persist; secrets are redacted', async () => {
  await withFixture(async ({ stateDir, root }) => {
    const uuid = randomUUID()
    const args = ['ingest', '--manual-title', 'same', '--manual-uuid', uuid, '--state-dir', stateDir, '--json']
    assert.equal(parseJson(runCli(args)).ok, true)
    assert.equal((parseJson(runCli(args)).totals as Record<string, number>).inQueue, 1)
    const file = path.join(root, 'items.json')
    fs.writeFileSync(file, JSON.stringify({ sourceId: `manual:${uuid}`, title: 'same' }))
    assert.equal((parseJson(runCli(['ingest', '--input', file, '--state-dir', stateDir, '--json'])).totals as Record<string, number>).inQueue, 1)
    for (const json of [false, true]) {
      const r = runCli(['approve', '--ttl-sec', 'TEST_SECRET_MARKER_123456', ...(json ? ['--json'] : [])])
      assert.notEqual(r.status, 0)
      assert.doesNotMatch(r.stdout + r.stderr, /TEST_SECRET_MARKER_123456/)
    }
  })
})

test('real rollback reports mismatched witness and freezes restored journal', async () => {
  await withFixture(async ({ stateDir, root }) => {
    approveFlags(stateDir)
    const backup = path.join(root, 'old.sqlite')
    assert.equal(runCli(['reconcile', '--backup', backup, '--state-dir', stateDir, '--json']).status, 0)
    approveFlags(stateDir, { runId: 'second', nonce: 'second' })
    const report = parseJson(runCli(['reconcile', '--restore-check', backup, '--restore-dir', path.join(root, 'restore'), '--witness-file', path.join(stateDir, 'witness.json'), '--json']))
    assert.equal(report.ok, true); assert.equal(report.rollbackDetected, true); assert.equal(report.witnessHashMatch, false); assert.equal(report.writesFrozen, true)
  })
})


test('A14-05 concurrent ingestion retains every identity after a crashed lock holder', async () => {
  await withFixture(async ({ stateDir }) => {
    const queueDir = path.join(stateDir, 'queues')
    fs.mkdirSync(queueDir)
    const queuePath = path.join(queueDir, sha256Hex('pilot') + '.json')
    const crashed = spawnSync(process.execPath, ['-e',
      "const db = new (require('node:sqlite').DatabaseSync)(process.argv[1]); db.exec('BEGIN IMMEDIATE'); process.exit(9)",
      queuePath + '.lock.db'], { windowsHide: true })
    assert.equal(crashed.status, 9)
    fs.writeFileSync(queuePath + '.lock', '') // abandoned legacy PID file
    const ids = Array.from({ length: 16 }, () => randomUUID())
    const results = await Promise.all(ids.map(id => new Promise<{code: number | null; output: string}>((resolve, reject) => {
      const child = spawn(process.execPath, [CLI, 'ingest', '--manual-title', id, '--manual-uuid', id, '--state-dir', stateDir, '--json'], { windowsHide: true })
      let output = ''; child.stdout.on('data', chunk => { output += chunk }); child.stderr.resume()
      child.on('error', reject); child.on('close', code => resolve({ code, output }))
    })))
    for (const r of results) {
      assert.equal(r.code, 0, r.output)
      assert.equal(JSON.parse(r.output).ok, true)
    }
    assert.deepEqual(results.map(r => JSON.parse(r.output).totals.inQueue).sort((a, b) => a - b), ids.map((_, i) => i + 1))
    const queue = JSON.parse(fs.readFileSync(queuePath, 'utf8'))
    assert.deepEqual(Object.keys(queue.records).sort(), ids.map(id => `manual:${id}`).sort())
  })
})

test('installer rejects a hardlinked version manifest', async () => {
  await withFixture(async ({ root }) => {
    const dest = path.join(root, 'app', 'workflows'); fs.mkdirSync(dest, { recursive: true })
    const original = path.join(root, 'original.json'); const contents = JSON.stringify({ managed: 't3-multi-agent-workflow managed shim' })
    fs.writeFileSync(original, contents); fs.linkSync(original, path.join(dest, 'VERSION.json'))
    const r = runCli(['install', '--t3-workflows-dir', path.join(root, 'app'), '--json'])
    assert.notEqual(r.status, 0); assert.equal(parseJson(r).code, 'UNSAFE_DESTINATION'); assert.equal(fs.readFileSync(original, 'utf8'), contents)
  })
})

test('cycle 2: source binding, safe keys, fence validation and JSON redaction', async () => {
  await withFixture(async ({ root, stateDir }) => {
    const empty = parseJson(runCli(['status', '--state-dir', stateDir, '--json']))
    assert.equal(empty.keysProvisioned, false)
    assert.equal(fs.existsSync(path.join(stateDir, 'keys', 'owner_ed25519.pem')), false)
    const fenced = parseJson(runCli(['reconcile', '--intent-id', 'absent', '--writer-stopped', '--workspace-revoked', '--fence-hash', 'a'.repeat(64), '--state-dir', stateDir, '--json']))
    assert.equal(fenced.code, 'FENCE_REQUIRED')
    const file = path.join(root, 'proposal.json')
    fs.writeFileSync(file, JSON.stringify({ schemaVersion: 1, project: 'pilot', source: null, revision: '1', baseSha: 'a'.repeat(40), goal: 'goal', revisionId: 'r', allowedActions: ['apply_local_patch'], allowedPaths: ['src/a'], requiredTests: ['test'], policy: {}, limits: {}, expiresAt: '2035-01-01T00:00:00Z' }))
    assert.equal(parseJson(runCli(['approve', '--proposal', file, '--state-dir', stateDir, '--json'])).code, 'INVALID_PROPOSAL')
    const out = runCli(['ingest', '--manual-title', 'Bug with "password=dummy123"', '--state-dir', stateDir, '--json'])
    assert.equal(parseJson(out).ok, true)
    assert.equal(out.stdout.includes('dummy123'), false)
    assert.equal(approveFlags(stateDir).status, 0)
    const priv = path.join(stateDir, 'keys', 'owner_ed25519.pem'), pub = path.join(stateDir, 'keys', 'owner_ed25519.pub.pem')
    fs.unlinkSync(pub); fs.linkSync(priv, pub)
    assert.equal(parseJson(runCli(['status', '--state-dir', stateDir, '--json'])).code, 'INVALID_KEY')
  })
})

test('cycle 2: manual replay and imported GitHub identity and labels', async () => {
  await withFixture(async ({ root, stateDir }) => {
    const args = ['ingest', '--manual-title', 'manual', '--manual-uuid', '12345678-1234-4123-8123-123456789abc', '--state-dir', stateDir, '--json']
    assert.equal((parseJson(runCli(args)).identities as any[])[0].revision, 1)
    assert.equal((parseJson(runCli(args)).identities as any[])[0].revision, 1)
    const input = path.join(root, 'input.json')
    fs.writeFileSync(input, JSON.stringify({ sourceId: 'github:github.com:org/repo:1', id: 2, title: 'x' }))
    assert.equal(parseJson(runCli(['ingest', '--input', input, '--state-dir', stateDir, '--json'])).code, 'INVALID_SOURCE_ID')
    fs.writeFileSync(input, JSON.stringify({ sourceId: 'github:github.com:org/repo:1', id: 1, title: 'x', labels: [{ name: 'bug' }, { name: 'bug' }] }))
    const result = parseJson(runCli(['ingest', '--input', input, '--state-dir', stateDir, '--json']))
    const queue = JSON.parse(fs.readFileSync(String(result.queuePath), 'utf8'))
    assert.deepEqual(queue.records['github:github.com:org/repo:1'].snapshot.labels, ['bug'])
    fs.writeFileSync(input, JSON.stringify({ title: 'missing id' }))
    assert.equal(parseJson(runCli(['ingest', '--input', input, '--state-dir', stateDir, '--json'])).code, 'INVALID_SOURCE_ID')
  })
})

test('cycle 2: restore witness completeness, corrupt snapshot and unsafe target', async () => {
  await withFixture(async ({ root, stateDir }) => {
    const approval = parseJson(approveFlags(stateDir))
    assert.equal(runCli(['revoke', '--approval-id', String(approval.approvalId), '--state-dir', stateDir, '--json']).status, 0)
    const backup = path.join(root, 'backup.db')
    assert.equal(runCli(['reconcile', '--backup', backup, '--state-dir', stateDir, '--json']).status, 0)
    const witness = JSON.parse(fs.readFileSync(path.join(stateDir, 'witness.json'), 'utf8'))
    const flags = ['--witness-seq', String(witness.checkpointSeq), '--witness-hash', witness.auditHeadHash]
    const complete = parseJson(runCli(['reconcile', '--restore-check', backup, '--restore-dir', path.join(root, 'complete'), ...flags, '--witness-state-hash', witness.stateCommitmentHash, '--json']))
    assert.equal(complete.witnessComplete, true); assert.equal(complete.writesFrozen, false)
    for (const full of [true, false]) {
      const args = full ? [...flags, '--witness-state-hash', witness.stateCommitmentHash] : flags
      const human = runCli(['reconcile', '--restore-check', backup, '--restore-dir', path.join(root, 'human-' + full), ...args])
      assert.equal(human.status, 0)
      for (const field of ['witnessComplete=' + full, 'witnessHashMatch=true', 'writesFrozen=' + !full, 'rollbackDetected=false'])
        assert.ok(human.stdout.includes(field), human.stdout)
    }
    const db = new DatabaseSync(backup); db.exec('DELETE FROM revocations'); db.close()
    const partial = parseJson(runCli(['reconcile', '--restore-check', backup, '--restore-dir', path.join(root, 'partial'), ...flags, '--json']))
    assert.equal(partial.witnessComplete, false); assert.equal(partial.writesFrozen, true)
    const corrupt = path.join(root, 'corrupt'); fs.writeFileSync(corrupt, 'not sqlite')
    const report = parseJson(runCli(['reconcile', '--restore-check', corrupt, '--restore-dir', path.join(root, 'corrupt-out'), ...flags, '--json']))
    assert.equal(report.rollbackDetected, true); assert.equal(report.writesFrozen, true)
    const real = path.join(root, 'real'); fs.mkdirSync(real)
    const link = path.join(root, 'link'); fs.symlinkSync(real, link, 'junction')
    const unsafe = parseJson(runCli(['reconcile', '--restore-check', backup, '--restore-dir', link, ...flags, '--json']))
    assert.equal(unsafe.code, 'UNSAFE_DESTINATION'); assert.equal(fs.existsSync(path.join(real, 'journal.db')), false)
  })
})

test('cycle 2: unmanaged manifest does not leave shims', async () => {
  await withFixture(async ({ root }) => {
    const app = path.join(root, 'app'), workflows = path.join(app, 'workflows')
    fs.mkdirSync(workflows, { recursive: true }); fs.writeFileSync(path.join(workflows, 'VERSION.json'), '{}')
    assert.equal(parseJson(runCli(['install', '--t3-workflows-dir', app, '--json'])).code, 'UNMANAGED_FILE')
    assert.equal(fs.existsSync(path.join(workflows, 'triage.ts')), false)
    assert.equal(fs.existsSync(path.join(workflows, 'fix.ts')), false)
  })
})


test('approve rejects a keys junction before publishing key files', async () => {
  await withFixture(({ root, stateDir }) => {
    const outside = path.join(root, 'outside')
    fs.mkdirSync(outside)
    fs.symlinkSync(outside, path.join(stateDir, 'keys'), 'junction')
    const result = approveFlags(stateDir)
    assert.notEqual(result.status, 0)
    assert.equal(parseJson(result).code, 'INVALID_KEY')
    assert.deepEqual(fs.readdirSync(outside).filter(name => name.endsWith('.pem')), [])
  })
})

test('reconcile validates fence keypair and future timestamp before intent lookup', async () => {
  await withFixture(({ stateDir }) => {
    assert.equal(approveFlags(stateDir).status, 0)
    const args = ['reconcile', '--intent-id', 'nonexistent', '--writer-stopped', '--workspace-revoked', '--fence-hash', 'a'.repeat(64), '--fenced-by', 'owner', '--stopped-at']
    const run = (time: number) => parseJson(runCli([...args, String(time), '--state-dir', stateDir, '--json']))
    assert.equal(run(Date.now() + 86400000).code, 'FENCE_REQUIRED')
    const pair = generateKeyPairSync('ed25519')
    fs.writeFileSync(path.join(stateDir, 'keys', 'owner_ed25519.pem'), pair.privateKey.export({ type: 'pkcs8', format: 'pem' }))
    assert.equal(run(Date.now()).code, 'FENCE_REQUIRED')
  })
})

test('ingest JSON redacts embedded escaped whitespace and Unicode secret keys', async () => {
  await withFixture(({ stateDir }) => {
    for (const title of [JSON.stringify('{"password":\n234567}'), JSON.stringify('{"\\u0070assword":\n234567}')]) {
      const out = runCli(['ingest', '--manual-title', title, '--state-dir', stateDir, '--json'])
      assert.equal(out.status, 0)
      assert.equal(parseJson(out).ok, true)
      assert.match(out.stdout, /REDACTED/)
      assert.doesNotMatch(out.stdout, /234567/)
    }
  })
})

test('ingest rejects unsafe numeric GitHub IDs and preserves exact large decimal strings', async () => {
  await withFixture(({ root, stateDir }) => {
    const input = path.join(root, 'ids.json')
    const args = ['ingest', '--input', input, '--repo-id', 'org/repo', '--state-dir', stateDir, '--json']
    const ids = ['9007199254740992', '9007199254740993']
    const prefix = 'github:github.com:org/repo:'
    for (const id of ids) {
      for (const explicit of [false, true]) {
        const fields = explicit ? ',"sourceId":"' + prefix + id + '"' : ''
        // Keep the exact numeric token until the CLI parses the file.
        fs.writeFileSync(input, '{"title":"issue","id":' + id + fields + '}')
        const result = runCli(args)
        assert.notEqual(result.status, 0)
        assert.equal(parseJson(result).code, 'INVALID_SOURCE_ID')
      }
    }
    fs.writeFileSync(input, JSON.stringify(ids.map((id, i) => ({ title: 'issue', id, sourceId: i ? prefix + id : undefined }))))
    const result = parseJson(runCli(args))
    assert.deepEqual((result.identities as any[]).map(r => r.sourceId).sort(), ids.map(id => prefix + id))
  })
})

test('ingest rejects GitHub issue numbers and explicit source IDs without immutable id', async () => {
  await withFixture(({ root, stateDir }) => {
    const input = path.join(root, 'missing-id.json')
    for (const item of [{ number: 5, title: 'A' }, { sourceId: 'github:github.com:org/repo:5', title: 'A' }]) {
      fs.writeFileSync(input, JSON.stringify(item))
      const result = runCli(['ingest', '--input', input, '--state-dir', stateDir, '--json'])
      assert.notEqual(result.status, 0)
      assert.equal(parseJson(result).code, 'INVALID_SOURCE_ID')
    }
  })
})

test('A6-04 ingest rejects unsafe identifiers without echoing them', async () => {
  await withFixture(({ stateDir }) => {
    for (const flag of ['--repo-id', '--project', '--host']) {
      for (const value of ['{"password":["audit234567"]}', 'password=audit234567', 'bad\naudit234567', 'bad"audit234567']) {
        const out = runCli(['ingest', '--manual-title', 'safe', flag, value, '--state-dir', stateDir, '--json'])
        assert.doesNotMatch(out.stdout + out.stderr, /audit234567/)
        assert.notEqual(out.status, 0)
        assert.equal(parseJson(out).ok, false)
        assert.match(out.stdout, /INVALID_SOURCE_ID/)
      }
    }
  })
})

test('A5/A6/A8/A9 ingest returns valid redacted JSON for compound and nested secrets', async () => {
  await withFixture(({ root, stateDir }) => {
    const truncated = JSON.stringify(JSON.stringify('{"password":["audit234567"]}')).slice(0, -1)
    for (const title of [
      ...audit14Cases,
      // A13-01..04
      JSON.stringify(JSON.stringify('{"msg":[1],"password":"audit234567"}')).slice(0, -1),
      '"TOKEN=one" PASSWORD="hello audit234567" id=23',
      "PASSWORD=foo[1]{'p':\n'audit234567'}",
      'PASSWORD=foo[1]{\\"p\\":\n\\t\\"audit234567\\"}',
      'PASSWORD=foo\\ audit234567 id=23',
      // A12-01..03
      'PASSWORD="one" TOKEN=foo PASSWORD="audit234567"',
      'PASSWORD=foo[1]{\\"p\\":\n\\"audit234567\\"}',
      'PASSWORD=foo[1]{"p":\n\n"audit234567"',
      'PASSWORD=\\"prefix\\"audit234567 id=23',
      'PASSWORD=foo"hello audit234567"',
      // A11-01..03
      '"note" PASSWORD="audit234567"',
      'PASSWORD=\\"audit234567"',
      'PASSWORD=foo[1]{"p":\n"audit234567"',
      // A10-01..04 and B10-1..2
      truncated.replace(':', ':\n') + '\n{"ok":1}',
      truncated.replace(':', ':\r\n') + '\r\n{"ok":1}',
      JSON.stringify(JSON.stringify('{"password":"audit234567"}')).slice(0, -1).replace('audit', '\naudit') + '\n{"ok":1}',
      'password="abc \\"audit234567\\"\\',
      'password="secret_val\\',
      'password="secret_val\\\nnext',
      "password='secret_val\\",
      'PASSWORD=\\"audit234567\\"',
      'PASSWORD=foo[1]{"p": "audit234567"',
      truncated.replace(':', ':\n'),
      truncated + '\t{"ok":1}',
      '{"msg":"-----BEGIN PRIVATE KEY-----\\nfirst","n":9007199254740993}\n-----BEGIN PRIVATE KEY-----\naudit234567\n-----END PRIVATE KEY-----',
      'password="abc \\"audit234567[1]\\""',
      "password='abc \\'audit234567[1]\\''",
      'PASSWORD=foo[1]{"p":"audit234567"}',
      '{"db[0].password.TEST_SECRET_MARKER_123":["audit234567"]',
      JSON.stringify('{"\\u0070asswords":\n["audit234567"]}'),
      '{"password":{"value":"audit234567"}}',
      '{"db.password":"audit234567"}',
      'password="audit234567[1]"',
      '-----BEGIN PRIVATE KEY-----\naudit234567\n{"ok":true}',
      '-----BEGIN PRIVATE KEY-----\naudit234567\nsee [1]',
      '-----BEGIN PRIVATE KEY-----\naudit234567\n[1]\n-----END PRIVATE KEY-----',
      'PASSWORD=audit234567{"a":1}',
      JSON.stringify(JSON.stringify('{"password":["audit234567"]}')).slice(0, -1) + '\n{"ok":1}',
      '{"db[0].password":["audit234567"]',
      '{"password":"audit234567 TEST_SECRET_MARKER_123"',
      JSON.stringify(JSON.stringify('{"password":["audit234567"]}')).slice(0, -1),
      '12" screen\\n {"db\\/password\\/active":["audit234567"]}',
      'see " \\n {"x$password":"audit234567"}',
      '['.repeat(60) + 'bad ' + JSON.stringify(JSON.stringify('{"password":["audit234567"]}')),
      '12" screen {"password":["audit234567"]}',
      String.raw`{"msg":"{\"password\":[\"audit234567\"]}","msg":"ok"}`,
      '{"db.PaSsWoRd.value":["audit234567"]}',
    ]) {
      const input = path.join(root, 'issue.json')
      fs.writeFileSync(input, JSON.stringify({ id: 123, title }))
      const args = title.startsWith('--') ? ['--input', input] : ['--manual-title', title]
      const out = runCli(['ingest', ...args, '--state-dir', stateDir, '--json'])
      assert.equal(out.status, 0)
      assert.equal(parseJson(out).ok, true)
      assert.match(out.stdout, /REDACTED/)
      assert.doesNotMatch(out.stdout, /audit234567|secret_val|TEST_SECRET_MARKER_123/)
    }
  })
})

test('A7-06 and A8-05 unsafe explicit GitHub identities never reach the queue', async () => {
  await withFixture(({ root, stateDir }) => {
    const input = path.join(root, 'identity.json')
    for (const sourceId of [
      'github:github.com:password=audit234567:123', 'github:password=audit234567:42:123',
      'github:github.com: :123', 'github:password:audit234567:123', 'github:github.com:a b:123',
    ]) {
      fs.writeFileSync(input, JSON.stringify({ id: 123, sourceId, title: 'x' }))
      const out = runCli(['ingest', '--input', input, '--state-dir', stateDir, '--json'])
      assert.notEqual(out.status, 0)
      assert.equal(parseJson(out).code, 'INVALID_SOURCE_ID')
      assert.doesNotMatch(out.stdout + out.stderr, /audit234567/)
      const queues = path.join(stateDir, 'queues')
      assert.deepEqual(fs.existsSync(queues) ? fs.readdirSync(queues).filter(f => f.endsWith('.json')) : [], [])
    }
  })
})

test('A8-05 assembled GitHub identity is checked before persistence', async () => {
  await withFixture(({ root, stateDir }) => {
    const input = path.join(root, 'identity.json')
    fs.writeFileSync(input, JSON.stringify({ id: 123, title: 'x' }))
    const out = runCli(['ingest', '--input', input, '--host', 'password', '--repo-id', 'audit234567', '--state-dir', stateDir, '--json'])
    assert.equal(parseJson(out).code, 'INVALID_SOURCE_ID')
    assert.doesNotMatch(out.stdout + out.stderr, /audit234567/)
    const queues = path.join(stateDir, 'queues')
    assert.deepEqual(fs.existsSync(queues) ? fs.readdirSync(queues).filter(f => f.endsWith('.json')) : [], [])
  })
})

test('A9-06 GitHub ports are confined to the host', async () => {
  await withFixture(({ root, stateDir }) => {
    const input = path.join(root, 'port.json')
    fs.writeFileSync(input, JSON.stringify({ id: 123, title: 'x' }))
    const ingest = (host: string, repo: string) => runCli(['ingest', '--input', input, '--host', host, '--repo-id', repo, '--state-dir', stateDir, '--json'])
    for (const [host, repo] of [['github.com', '8443:org/repo'], ['github.com:abc', 'org/repo'], ['github.com:123456', 'org/repo'], ['github.com/path', 'org/repo']]) {
      const out = ingest(host, repo)
      assert.notEqual(out.status, 0)
      assert.equal(parseJson(out).code, 'INVALID_SOURCE_ID')
    }
    const valid = ingest('github.com:8443', 'org/repo')
    assert.equal(parseJson(valid).ok, true)
    assert.match(valid.stdout, /github:github.com:8443:org\/repo:123/)
  })
})

test('A10-07 manual project names allow colons while GitHub repository IDs reject them', async () => {
  await withFixture(({ root, stateDir }) => {
    const args = ['ingest', '--project', 'team:demo', '--state-dir', stateDir, '--json']
    const manual = runCli([...args, '--manual-title', 'test'])
    assert.equal(manual.status, 0)
    assert.equal(parseJson(manual).ok, true)
    const input = path.join(root, 'github.json')
    fs.writeFileSync(input, JSON.stringify({ id: 123, title: 'test' }))
    for (const flags of [['--manual-title', 'test', '--host', 'github.com', '--repo-id', '8443:org/repo'], ['--input', input]]) {
      const rejected = runCli([...args, ...flags])
      assert.notEqual(rejected.status, 0)
      assert.match(rejected.stdout, /INVALID_SOURCE_ID/)
    }
  })
})

test('A14-06 failed SQLite initialization retains its cause and allows immediate recovery', async () => {
  await withFixture(({ stateDir }) => {
    const lock = path.join(stateDir, 'queues', sha256Hex('pilot') + '.json.lock.db')
    fs.mkdirSync(lock, { recursive: true })
    const args = ['ingest', '--manual-title', 'recovered', '--state-dir', stateDir, '--json']
    const failed = runCli(args)
    assert.equal(failed.status, 1)
    assert.match(String(parseJson(failed).error), /unable to open database|disk I\/O/i)
    fs.rmdirSync(lock)
    assert.equal(parseJson(runCli(args)).ok, true)
  })
})

test('A14-07 one CLI response preserves transaction and rename errors and reports a committed queue', async () => {
  await withFixture(({ root, stateDir }) => {
    const preload = path.join(root, 'fault.mjs')
    const args = ['ingest', '--manual-title', 'record', '--state-dir', stateDir, '--json']
    const queueDir = path.join(stateDir, 'queues')
    const queue = path.join(queueDir, sha256Hex('pilot') + '.json')
    function fault(source: string, status = 1) {
      fs.writeFileSync(preload, source)
      const res = spawnSync(process.execPath, ['--import', pathToFileURL(preload).href, CLI, ...args],
        { encoding: 'utf8', windowsHide: true, timeout: 30000 })
      assert.equal(res.status, status, res.stderr + res.stdout)
      const data = parseJson(res)
      assert.equal(data.ok, status === 0)
      assert.deepEqual(fs.readdirSync(queueDir).filter(f => f.endsWith('.tmp')), [])
      return data
    }
    const sqlite = "import { DatabaseSync } from 'node:sqlite'; const proto = DatabaseSync.prototype; const exec = proto.exec;"
    const init = fault(sqlite + "proto.exec = () => { throw Error('ENOSPC init') }; proto.close = () => { throw Error('close failed') }")
    assert.match(String(init.error), /ENOSPC init/)
    assert.equal(fs.existsSync(queue), false)
    const rename = "import fs from 'node:fs'; import { syncBuiltinESMExports } from 'node:module'; const rename = fs.renameSync; let attempts = 0;"
    const busy = fault(rename + "fs.renameSync = () => { throw Object.assign(Error('EBUSY rename'), {code:'EBUSY'}) }; syncBuiltinESMExports()")
    assert.match(String(busy.error), /EBUSY rename/)
    assert.equal(fs.existsSync(queue), false)
    const release = fault(sqlite + "proto.exec = function(sql) { if (sql === 'COMMIT') throw Error('EPERM release'); return exec.call(this, sql) }")
    assert.equal(release.code, 'QUEUE_RELEASE')
    assert.equal(release.queueCommitted, true)
    assert.match(String(release.error), /EPERM release/)
    assert.equal(Object.keys(JSON.parse(fs.readFileSync(queue, 'utf8')).records).length, 1)
    fault(rename + "fs.renameSync = (...args) => { if (++attempts < 3) throw Object.assign(Error('busy'), {code:'EACCES'}); rename(...args) }; syncBuiltinESMExports()", 0)
    assert.equal(Object.keys(JSON.parse(fs.readFileSync(queue, 'utf8')).records).length, 2)
  })
})

test('C16 ingest returns valid redacted JSON across all quote-prefix, truncated-tail, Unicode-operator and PEM probes', async () => {
  await withFixture(({ root, stateDir }) => {
    for (const title of cycle16Cases) {
      const input = path.join(root, 'c16.json')
      fs.writeFileSync(input, JSON.stringify({ id: 200, title }))
      const args = title.startsWith('--') ? ['--input', input] : ['--manual-title', title]
      const out = runCli(['ingest', ...args, '--state-dir', stateDir, '--json'])
      assert.equal(out.status, 0, out.stderr)
      assert.equal(parseJson(out).ok, true)
      assert.match(out.stdout, /REDACTED/)
      assert.doesNotMatch(out.stdout, /audit234567/)
    }
    const batch = path.join(root, 'c16-matrix.json')
    fs.writeFileSync(batch, JSON.stringify(cycle16MatrixCases.map((title, idx) => ({ id: 300 + idx, title, body: title }))))
    const batchOut = runCli(['ingest', '--input', batch, '--state-dir', stateDir, '--json'])
    assert.equal(batchOut.status, 0, batchOut.stderr)
    assert.equal(parseJson(batchOut).ok, true)
    assert.match(batchOut.stdout, /REDACTED/)
    assert.doesNotMatch(batchOut.stdout, /audit234567/)
  })
})

for (const [cycle, cases] of [['C17 F1..F6', cycle17Cases], ['C18 A17-01..07', cycle18Cases], ['C19 A18-01..08', cycle19Cases], ['C20 A19-01..08', cycle20Cases], ['C21 A20-A01..06', cycle21Cases], ['C22 A21-A01..06', cycle22Cases]] as const) {
  test(cycle + ' ingest preserves exact sanitized titles', async () => {
    await withFixture(({ root, stateDir }) => {
      const batch = path.join(root, 'titles.json')
      fs.writeFileSync(batch, JSON.stringify(cases.map(([title], i) => ({ id: i + 1, title }))))
      const out = runCli(['ingest', '--input', batch, '--state-dir', stateDir, '--json'])
      assert.equal(out.status, 0, out.stderr)
      assert.doesNotMatch(out.stdout, /audit234567/)
      const identities = parseJson(out).identities as Array<{ title: string }>
      assert.deepEqual(identities.map(item => item.title), cases.map(([, expected]) => expected))
    })
  })
}

test('C17 F7 queue writes preserve primary errors and propagate standalone close errors', async () => {
  await withFixture(({ root, stateDir }) => {
    const preload = path.join(root, 'queue-fault.mjs')
    for (const failWrite of [true, false]) {
      fs.writeFileSync(preload, [
        "import fs from 'node:fs'",
        "import { syncBuiltinESMExports } from 'node:module'",
        "const { writeFileSync, closeSync } = fs",
        "let target",
        "fs.writeFileSync = (fd, ...args) => {",
        "  if (typeof fd === 'number') {",
        "    target = fd",
        "    if (" + failWrite + ") throw Error('ENOSPC write')",
        "  }",
        "  return writeFileSync(fd, ...args)",
        "}",
        "fs.closeSync = fd => { closeSync(fd); if (fd === target) throw Error('secondary close') }",
        "syncBuiltinESMExports()",
      ].join('\n'))
      const out = spawnSync(process.execPath, ['--import', pathToFileURL(preload).href, CLI,
        'ingest', '--manual-title', 'record', '--state-dir', stateDir, '--json'],
        { encoding: 'utf8', windowsHide: true, timeout: 30000 })
      assert.equal(out.status, 1, out.stderr)
      assert.deepEqual(parseJson(out), { ok: false, command: 'ingest', code: 'INTERNAL',
        error: failWrite ? 'ENOSPC write' : 'secondary close' })
      assert.deepEqual(fs.readdirSync(path.join(stateDir, 'queues')).filter(f => /\.(tmp|json)$/.test(f)), [])
    }
  })
})
