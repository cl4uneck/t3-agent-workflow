import * as fs from 'node:fs'
import * as path from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { TelemetryError } from './event-schema.ts'

export function privateDir(dir: string): void {
  fs.mkdirSync(dir, { recursive: true, mode: 0o700 })
  if (!fs.lstatSync(dir).isDirectory()) throw new TelemetryError('TELEMETRY_UNSAFE_STATE')
}

export function privateFile(file: string): void {
  try { fs.closeSync(fs.openSync(file, 'wx', 0o600)) }
  catch (err) { if ((err as NodeJS.ErrnoException).code !== 'EEXIST') throw err }
  const st = fs.lstatSync(file)
  if (!st.isFile() || st.nlink !== 1) throw new TelemetryError('TELEMETRY_UNSAFE_STATE')
  if (process.platform !== 'win32') fs.chmodSync(file, 0o600)
}

export function openDatabase(file: string): DatabaseSync {
  if (!file || file === ':memory:' || file.startsWith('file:')) throw new TelemetryError('TELEMETRY_UNSAFE_STATE')
  privateDir(path.dirname(file))
  privateFile(file)
  const db = new DatabaseSync(file)
  try {
    db.exec('PRAGMA busy_timeout=5000; PRAGMA journal_mode=DELETE; PRAGMA synchronous=FULL;')
    return db
  } catch (err) { db.close(); throw err }
}

export function transaction<T>(db: DatabaseSync, fn: () => T): T {
  db.exec('BEGIN IMMEDIATE')
  try {
    const result = fn()
    db.exec('COMMIT')
    return result
  } catch (err) {
    if (db.isTransaction) db.exec('ROLLBACK')
    throw err
  }
}
