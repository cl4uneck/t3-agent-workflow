# Where did the first row go?

A CSV parser receives a file with no header. The first record disappears, so two people become one.

| [Input](repo/fixtures/no-header.csv) | Before | After |
| --- | --- | --- |
| `Ada,42` | Dropped | `["Ada", "42"]` |
| `Lin,37` | `["Lin", "37"]` | `["Lin", "37"]` |

The [parser](repo/src/csv.ts) always skips the first line and has no explicit handling for a UTF-8 byte order mark (BOM). The [patch](expected-fix.patch) strips a leading BOM and skips a row only when the caller explicitly sets `hasHeader: true`.

## Reproduce it

From the project root, with Node.js 24 and Git on PATH, run

```sh
node --test tests/examples.test.ts
```

The test copies the fixture into a temporary Git repository, confirms the expected failures, applies the patch, then runs the [four CSV checks](repo/tests/csv.test.ts) again. It removes the temporary copy at the end. The original parser stays intentionally broken so you can repeat the exercise.

The outer test file reports **three passes**. Two check how research notes and proposals are validated. The third checks the CSV behavior before and after the patch.

## Try owner approval

The [Windows walkthrough](../../docs/FIRST_RUN.md) uses the same [synthetic issue](issues/issue-1.json) and patch in a real T3 workflow. Review the scope, sign the local action, and inspect the candidate diff. The example is limited to UTF-8.
