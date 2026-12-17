// cli/calibrate.ts — dedup threshold calibration (20 train / 10 test) and top-5 ranking agreement.
import * as fs from 'node:fs'
import * as path from 'node:path'
import { calibrateThreshold, checkDuplicate } from '../engine/dedup.ts'
import type { LabeledPair } from '../engine/dedup.ts'
import { scorePriority, compareScores, compareTopKRanking } from '../engine/scoring.ts'
import type { ScoredCard } from '../engine/scoring.ts'
import type { CliContext } from './main.ts'

export async function calibrate(ctx: CliContext): Promise<number> {
  const out: Record<string, unknown> = {}

  if (ctx.has('pairs')) {
    const pairsFile = path.resolve(ctx.value('pairs'))
    let raw: unknown
    try {
      raw = JSON.parse(fs.readFileSync(pairsFile, 'utf8'))
    } catch (e) {
      return ctx.error('PAIRS_READ', `cannot read pairs: ${e instanceof Error ? e.message : String(e)}`)
    }
    const pairs = (Array.isArray(raw) ? raw : [raw]) as LabeledPair[]
    if (pairs.length < 30) {
      return ctx.error('NOT_ENOUGH_PAIRS', `--pairs must contain at least 30 labeled pairs (20 train + 10 test), got ${pairs.length}`)
    }
    const train = pairs.slice(0, 20)
    const test = pairs.slice(20, 30)
    const result = calibrateThreshold(train, test)
    const falsePositives: Array<{ left: string; right: string; similarity: number }> = []
    const falseNegatives: Array<{ left: string; right: string; similarity: number }> = []
    for (const p of test) {
      const r = checkDuplicate(p.left, p.right, { threshold: result.bestThreshold })
      const positive = r.relation === 'suggested_duplicate' || r.relation === 'exact_duplicate'
      if (p.label && !positive) falseNegatives.push({ left: p.left.sourceId, right: p.right.sourceId, similarity: r.similarity })
      if (!p.label && positive) falsePositives.push({ left: p.left.sourceId, right: p.right.sourceId, similarity: r.similarity })
    }
    out.calibration = {
      bestThreshold: result.bestThreshold,
      train: result.train,
      test: result.test,
      trainSize: train.length,
      testSize: test.length,
      falsePositives,
      falseNegatives,
    }
  }

  if (ctx.has('cards')) {
    const cardsFile = path.resolve(ctx.value('cards'))
    let raw: unknown
    try {
      raw = JSON.parse(fs.readFileSync(cardsFile, 'utf8'))
    } catch (e) {
      return ctx.error('CARDS_READ', `cannot read cards: ${e instanceof Error ? e.message : String(e)}`)
    }
    const obj = (raw ?? {}) as Record<string, unknown>
    const list = (Array.isArray(obj) ? obj : (obj.cards ?? [])) as Array<Record<string, unknown>>
    const ownerTopK = (Array.isArray(obj) ? [] : (obj.ownerTopK ?? [])) as unknown
    const ownerTopIds = (Array.isArray(ownerTopK) ? ownerTopK : []) as string[]
    if (list.length < 20) {
      return ctx.error('NOT_ENOUGH_CARDS', `--cards must contain at least 20 scored cards, got ${list.length}`)
    }
    const scored: ScoredCard[] = []
    for (const c of list) {
      const sc = scorePriority({
        sourceId: String(c.sourceId),
        createdAt: String(c.createdAt ?? ''),
        impact: c.impact as never,
        urgency: c.urgency as never,
        confidence: c.confidence as never,
        effort: c.effort as never,
      })
      if (sc.status !== 'scored' || sc.score === null) {
        return ctx.error('CARD_UNSCORED', `card ${String(c.sourceId)} is missing one or more dimension ratings`)
      }
      scored.push({ sourceId: String(c.sourceId), createdAt: String(c.createdAt ?? ''), score: sc.score })
    }
    scored.sort(compareScores)
    const predictedIds = scored.map((s) => s.sourceId)
    const topk = compareTopKRanking(predictedIds, ownerTopIds, 5)
    out.topk = {
      k: topk.k,
      predictedTopK: topk.predictedTopK,
      ownerTopK: topk.ownerTopK,
      agreement: topk.intersection.length,
      precision: topk.precision,
      ownerRecall: topk.ownerRecall,
      f1: topk.f1,
      missedOwnerIds: topk.missedOwnerIds,
      extraPredictedIds: topk.extraPredictedIds,
    }
  }

  if (!out.calibration && !out.topk) {
    return ctx.error('NO_INPUT', 'pass --pairs <labeled-pairs.json> and/or --cards <labeled-cards.json>')
  }

  return ctx.report(out, (d) => {
    const lines: string[] = []
    const cal = d.calibration as Record<string, unknown> | undefined
    if (cal) {
      const train = cal.train as { truePositives: number; falsePositives: number; trueNegatives: number; falseNegatives: number; precision: number; recall: number; f1: number }
      const test = cal.test as { truePositives: number; falsePositives: number; trueNegatives: number; falseNegatives: number; precision: number; recall: number; f1: number }
      const fpos = cal.falsePositives as Array<Record<string, unknown>>
      const fneg = cal.falseNegatives as Array<Record<string, unknown>>
      lines.push(
        `Calibration (${cal.trainSize} train / ${cal.testSize} test pairs)`,
        `  bestThreshold: ${cal.bestThreshold}`,
        `  train: precision ${train.precision} recall ${train.recall} f1 ${train.f1} (tp ${train.truePositives} fp ${train.falsePositives} tn ${train.trueNegatives} fn ${train.falseNegatives})`,
        `  test:  precision ${test.precision} recall ${test.recall} f1 ${test.f1} (tp ${test.truePositives} fp ${test.falsePositives} tn ${test.trueNegatives} fn ${test.falseNegatives})`,
        `  test false positives: ${fpos.length === 0 ? '(none)' : fpos.map((p) => `${p.left}~${p.right} (${Number(p.similarity).toFixed(3)})`).join(', ')}`,
        `  test false negatives: ${fneg.length === 0 ? '(none)' : fneg.map((p) => `${p.left}~${p.right} (${Number(p.similarity).toFixed(3)})`).join(', ')}`,
      )
    }
    const topk = d.topk as Record<string, unknown> | undefined
    if (topk) {
      lines.push(
        `Top-5 owner ranking agreement`,
        `  predicted: ${(topk.predictedTopK as string[]).join(', ')}`,
        `  owner:     ${(topk.ownerTopK as string[]).join(', ')}`,
        `  agreement: ${topk.agreement}/5  precision ${topk.precision} ownerRecall ${topk.ownerRecall} f1 ${topk.f1}`,
        `  missed by model: ${(topk.missedOwnerIds as string[]).join(', ') || '(none)'}`,
        `  extra predicted: ${(topk.extraPredictedIds as string[]).join(', ') || '(none)'}`,
      )
    }
    return lines.join('\n')
  })
}