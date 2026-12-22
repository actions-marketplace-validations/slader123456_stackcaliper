# GitHub Copilot Instructions (Public Repository)

This repository publishes the MIT-licensed GitHub Action (`action.yml`), standalone zero-dependency `stackcaliper-guard` CLI (`rust-guard/`), OpenAPI 3.1 contract (`openapi.json`), and runnable client examples (`examples/`). Full 12-guide documentation lives on the [GitHub Wiki tab](https://github.com/slader123456/stackcaliper/wiki).

## Full-File Reading & Scope Discipline
- Read every target file and its callers from line 1 to EOF before proposing changes; match existing conventions, error codes, and output formats (`CONTRIBUTING.md`, `SECURITY.md`).
- Keep `rust-guard/Cargo.toml` free of external runtime crate dependencies (`[dependencies]` must remain empty).
- Never transmit scanned repository files over the network from `stackcaliper-guard`.

## Action & CLI Security / Contract Parity
- Build `rust-guard` from an isolated temporary directory outside the caller workspace with wrapper environment variables unset and `--offline` (never run `cargo build` directly from `$GITHUB_WORKSPACE` or pipe remote scripts into `sh`).
- Validate `sarif-file` and `--summary-markdown` against control characters, `..` traversal, absolute paths, and symlink components/targets before writing with `O_NOFOLLOW`.
- Strip CR/LF/NUL on every value written to `GITHUB_OUTPUT`, escape terminal control chars, escape GitHub Actions workflow commands (`%`, `%0D`, `%0A`, `%3A`, `%2C`), and RFC 3986 percent-encode SARIF 2.1.0 `artifactLocation.uri`.
- Keep directory walking iterative with symlink skipping and bounded nesting depth (`64`), fail closed on I/O errors (exit `2`), decode non-UTF-8 files lossily instead of skipping, parse YAML quotes/block scalars cleanly, scan `.env*` and `.dev.vars*` for credentials, and fail closed when `.git/index` is missing or unreadable (supporting monorepo subdirectories and `.git` worktree files).
- Preserve all CLI flags (`--format text|json|sarif`, `--strict`, `--summary-markdown <path>`, `--version`), exit codes (`0` clean/non-strict, `1` findings with `--strict`, `2` usage/IO error), `0-100` `risk_score`, uncapped `raw_score`, `risk_grade` (`A..F`), `remediation_sla`, category breakdown, and all 9 `action.yml` outputs (`description` under 125 chars, Node-24 compatible action pins).

## OpenAPI, Examples & Documentation Parity
- All protected REST endpoints and 16 MCP `tools/call` tools (plus protected `resources/read` and `prompts/get`) require `Authorization: Bearer sc_live_...` HTTP headers (never query-string `?api_key=` / `?token=`).
- Default display currency is `CAD` across 6 ISO 4217 currencies (`CAD`, `USD`, `EUR`, `GBP`, `AUD`, `JPY`) and 12 `?lang=` locales (`en`, `fr`, `es`, `de`, `pt`, `it`, `nl`, `ja`, `ko`, `zh`, `hi`, `ar` RTL).
- Keep counts and snippets synchronized across `README.md`, `openapi.json`, and the 12-guide GitHub Wiki.
- Keep `examples/action_test_full_spectrum_triggers.sh` secret-pattern prefixes split so static self-scans pass cleanly with zero findings.

## Required Verification Before Merge
- `cargo test --manifest-path rust-guard/Cargo.toml`
- `cargo clippy --manifest-path rust-guard/Cargo.toml -- -D warnings`
- `cargo run --manifest-path rust-guard/Cargo.toml -- . --strict`
- `python3 -m json.tool openapi.json > /dev/null`
- `python3 -m py_compile examples/python_client.py`
- `if command -v node >/dev/null 2>&1; then node --check examples/node_mcp_and_rest.mjs; fi`
- `bash -n examples/curl_cookbook.sh examples/action_test_clean_baseline.sh examples/action_test_full_spectrum_triggers.sh`
- `bash examples/action_test_clean_baseline.sh .`
- `bash examples/action_test_full_spectrum_triggers.sh .`
- Zero Unicode em-dashes (`\u2014`) or en-dashes (`\u2013`), zero committed secrets, and zero non-public details anywhere.
