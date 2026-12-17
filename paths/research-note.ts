export type Claim = { text: string; sourceRef?: string; status?: 'finding' | 'hypothesis' }
export type ResearchNote = {
  title: string
  sourceId: string
  reproduction: { steps: string[]; findings: Claim[] }
  impact: Claim[]
  alternatives: string[]
  unknowns: string[]
  disputedQuestions: string[]
  independentReview: { reviewer: string; signOff: string }
  route: 'read_only'
  targetWritePermissions: readonly []
}

export function validateResearchNote(value: ResearchNote): string[] {
  const errors: string[] = []
  if (value.route !== 'read_only' || value.targetWritePermissions.length !== 0) errors.push('route must be read-only with zero target write permissions')
  for (const claim of [...value.reproduction.findings, ...value.impact]) {
    if (!claim.text.trim()) errors.push('claim text is required')
    if (claim.status !== 'hypothesis' && !claim.sourceRef?.trim()) errors.push(`claim needs sourceRef or hypothesis status: ${claim.text}`)
    if (claim.sourceRef && !/^(?:https:\/\/[^\s/]+(?:\/[^\s]*)?|[^\s:]+:\d+|issue#\d+|commit:[a-fA-F0-9]{7,64}|artifact:[a-zA-Z0-9._-]+)$/.test(claim.sourceRef)) errors.push(`invalid sourceRef: ${claim.sourceRef}`)
  }
  if (!value.reproduction.steps.length) errors.push('reproduction steps are required')
  if (!value.unknowns.length) errors.push('unknowns must be explicit (use a statement such as “none known”)')
  if (!value.independentReview.reviewer.trim() || !value.independentReview.signOff.trim()) errors.push('independent review sign-off is required')
  return errors
}

export function renderResearchNote(note: ResearchNote): string {
  const errors = validateResearchNote(note)
  if (errors.length) throw new Error(errors.join('; '))
  const escape = (s: string) => s.replace(/\r\n?/g, '\n').replace(/\n/g, ' ').replace(/[*_\\`#~!\[\]<>]/g, '\\$&')
  const claims = (items: Claim[]) => items.map(c => `- ${escape(c.text)}${c.sourceRef ? ` [source: ${escape(c.sourceRef)}]` : ' *(гипотеза)*'}`).join('\n') || '- Нет данных'
  return `# ${escape(note.title)}\n\nИсточник: ${escape(note.sourceId)} · маршрут: только чтение\n\n## Воспроизведение\n\n${note.reproduction.steps.map(s => `- ${escape(s)}`).join('\n')}\n\n${claims(note.reproduction.findings)}\n\n## Влияние\n\n${claims(note.impact)}\n\n## Альтернативы\n\n${note.alternatives.map(x => `- ${escape(x)}`).join('\n')}\n\n## Неизвестное\n\n${note.unknowns.map(x => `- ${escape(x)}`).join('\n')}\n\n## Спорные вопросы\n\n${note.disputedQuestions.map(x => `- ${escape(x)}`).join('\n') || '- Ветки исследования не расходятся'}\n\n## Независимое ревью\n\n${escape(note.independentReview.reviewer)}: ${escape(note.independentReview.signOff)}\n`
}
