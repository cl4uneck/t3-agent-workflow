import test from 'node:test'
import assert from 'node:assert/strict'
import { readFile } from 'node:fs/promises'
import { parseCsv } from '../src/csv.ts'

const fixture = async (name: string) => readFile(new URL(`../fixtures/${name}`, import.meta.url), 'utf8')
test('headered input skips only its header and retains data rows', async () => {
  const rows = parseCsv(await fixture('with-header.csv'), { hasHeader: true })
  assert.equal(rows.length, 2); assert.deepEqual(rows[0], ['Ada', '42'])
})
test('headerless input keeps its first row', async () => {
  const rows = parseCsv(await fixture('no-header.csv'))
  assert.equal(rows.length, 2); assert.deepEqual(rows[0], ['Ada', '42'])
})
test('UTF-8 BOM is removed without changing the first row', async () => {
  const rows = parseCsv(await fixture('utf8-bom.csv'), { hasHeader: true })
  assert.equal(rows.length, 2); assert.deepEqual(rows[0], ['Ada', '42'])
})

test('UTF-8 BOM is stripped from parsed header and headerless first cell', async () => {
  const input = await fixture('utf8-bom.csv')
  const headers = parseCsv(input.split(/\r?\n/, 1)[0])[0]
  assert.ok(headers); assert.equal(headers[0].includes('\uFEFF'), false)
  const rows = parseCsv('\uFEFFAda,42\nBob,7')
  assert.ok(rows[0]); assert.equal(rows[0][0], 'Ada'); assert.equal(rows[0][0].includes('\uFEFF'), false)
})
