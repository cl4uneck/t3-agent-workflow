import { validateConfig } from './engine/config.ts'
import type { TriageConfig } from './engine/types.ts'

const config: TriageConfig = {
  schemaVersion: 1, project: 'pilot', repositories: [{ host: 'github.com', repoId: 'example/project', baseBranch: 'main' }],
  dedup: { threshold: 0.75 }, scoring: { weights: { impact: 0.4, effort: 0.3, confidence: 0.3 }, min: 0, max: 1 },
  research: { lanes: [{ role: 'research_reproduction', timeoutMs: 60000 }, { role: 'research_impact', timeoutMs: 60000 }] },
  budget: { maxCalls: 4, maxDurationMs: 300000, maxConcurrency: 2 },
  providers: (['research_reproduction','research_impact','author','reviewer'] as const).map(role => ({ role, provider: 'synthetic', model: 'fixture', paid: false, providerHardLimitEnforced: false })),
  allowedActions: ['propose'], allowedPaths: ['src'], blockedPaths: ['secrets'], requiredTests: ['node --test'], approvalTtlMs: 3600000, isolationMode: 'synthetic'
}
export default config
export function loadAndValidateConfig(input: unknown) { return validateConfig(input) }
