# Change log

## Unreleased

- Added `.howlproject` (`howl_provider_core`) marker for canonical `howl-workspace` registration and added a CI canonical placement guard checking `.howlproject` and ensuring no `ROADMAP.md` exists in the source repository.

## 0.3.0

No orphaned commands after a hard kill (Linux): commands run under a standard-library reaper
that is signalled (SIGUSR1, via PR_SET_PDEATHSIG) when the provider host dies and kills the
command's process group, including grandchildren. Timeout and cancellation keep the
command's SIGTERM grace period. Stdio passes through. Signal deaths report `128 + N` instead
of `-N`, and unexecutable commands report 127. The reaper is skipped (direct launch) when
`sys.executable` is empty, the app is frozen, or `reaper.py` is missing. Found in HowlDream
dogfooding, where a SIGKILLed harness left a `claude -p` call running. Per-call
`timeout_seconds` may now be up to 3600 (was 600), and limit errors state the allowed range.
Tests: `tests/test_child_lifecycle.py` (real SIGKILL of a host with a grandchild).

Honor the ecosystem's `FORBID_LOCAL_INFERENCE` environment variable alongside
`HOWL_FORBID_LOCAL_INFERENCE`. Either prohibition overrides explicit local opt-in;
an invalid generic value fails closed. Regression tests exercise both aliases
without dispatching inference.

Add optional `CommandConfig.prompt_mode` (`"stdin"` default, or `"argv"` with `{prompt}`
substitution, `DEVNULL` stdin, NUL/local-flag validation, and `OSError`/`E2BIG` handling)
and the `"agy-json"` `AgyJSONAdapter` for `agy --output-format json`. Tighten
`classify_failure()` against CLI usage/help flag substrings (such as `exit_code == 2`
output mentioning `--print-timeout`) so immediate CLI usage errors remain
`PROCESS_FAILURE` (`NON_RETRYABLE`) instead of false-positive `TIMEOUT`.

## 0.2.1

Mission 007 F2: restore optional bearer prefixes for all credential assignments
and hyphenated GitHub tokens. Add historical Writer Google, Slack, JWT and
standalone bearer patterns. Scrub decoded command output and reported metadata
before consumer persistence, including failure telemetry. Synthetic regressions
cover all adapters, downstream receipts, logs and errors.


0.2.0: one set of secret-redaction rules for every component that persists text
(issue #4). `redact(text, secrets=())`, `scrub(value, secrets=())` and
`secret_env_values(environ)` are public; the patterns are the union of the
copies in howldream, howlcreate and howlproof (adding AWS access keys and
`github_pat_` tokens where they were missing). `CommandProvider` uses the same
environment-secret rule it used inline before.

Command semantic tests now allow two seconds of startup headroom. Separate timeout
and cancellation tests prove child readiness and process cleanup; malformed JSON
responses have explicit coverage. Production limits and policy are unchanged.

## 0.1.0

Added explicit local opt-in with an overriding prohibition, guarded HTTP transport,
operator-controlled bounded command execution, truthful execution metadata, and
finite attempt accounting. No provider service discovery or local model execution.

## Resilience hardening (2026-10-02)

- Categorized command failures using allowlisted static messages and recovery policies.
- Preserved known usage/cost/model/request telemetry when adapter parsing fails.
- Added raw-output/parse-state metadata and stricter numeric/identity filtering.
- Retained restrictive local policy, bounded processes, no automatic transport retries.

- Invalid nested OpenAI/Gemini completion shapes retain failure telemetry instead of leaking parser exceptions.
