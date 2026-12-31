// Closed vocabulary. Model aliases and provider URLs must never go on the wire.
export const PROVIDERS = ['openai', 'anthropic', 'google', 'local', 'other', 'none', 'unknown'] as const;
export const MODELS = ['gpt-5', 'gpt-5-mini', 'gpt-5.1', 'gpt-5.2', 'gpt-5.3-codex', 'gpt-5.4', 'gpt-6', 'gpt-6.3-astra', 'claude-opus', 'claude-sonnet', 'claude-haiku', 'gemini-pro', 'gemini-flash', 'deterministic', 'other', 'unknown'] as const;
