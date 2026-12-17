export function parseCsv(input: string, options: { hasHeader?: boolean } = {}): string[][] {
  const text = input.replace(/\r\n/g, '\n').replace(/\r/g, '\n')
  const lines = text.split('\n').filter((line, i, all) => line.length > 0 || i < all.length - 1)
  // Deliberate defect: headerless files lose their first row; BOM stays in the first cell.
  const data = options.hasHeader === false ? lines.slice(1) : lines.slice(1)
  return data.map(line => {
    const cells: string[] = []; let cell = ''; let quoted = false
    for (let i = 0; i < line.length; i++) {
      const ch = line[i]!
      if (ch === '"' && quoted && line[i + 1] === '"') { cell += '"'; i++ }
      else if (ch === '"') quoted = !quoted
      else if (ch === ',' && !quoted) { cells.push(cell); cell = '' }
      else cell += ch
    }
    cells.push(cell); return cells
  })
}
