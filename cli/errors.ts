// cli/errors.ts — CLI error types shared by command modules (importing cli/main.ts would run it).
export class CliUsageError extends Error {
  constructor(message: string) {
    super(message)
    this.name = 'CliUsageError'
  }
}

export class CliCommandError extends Error {
  readonly code: string
  readonly extra: Record<string, unknown>
  constructor(code: string, message: string, extra: Record<string, unknown> = {}) {
    super(message)
    this.name = 'CliCommandError'
    this.code = code
    this.extra = extra
  }
}
