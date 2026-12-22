//! StackCaliper zero-dependency static repository scanner for PR gates and local CLI checks.
//!
//! SCRIPT_VERSION = "1.31.0"
//! ROOT_CAUSE_HISTORY:
//! - RCH-RUST-GUARD-001: Python-only scanner required Python 3.11+ inside every target CI runner.
//!   Invariant: Compile a self-contained std-only Rust binary implementing full parity across SC-* rules and SARIF 2.1.0.
//! - RCH-RUST-GUARD-002: Rust scanner lacked Node-20 Action deprecation alerts, CISA KEV dependency pin detection, Risk Score/Grade/SLA grading, and Markdown PR summary output.
//!   Invariant: Enforce SC-CI-002 and SC-CVE-001 (manifests only), compute 0-100 RiskSummary parity, skip marketing/, and emit Markdown PR tables.
//! - RCH-RUST-GUARD-003: Rust scanner lacked the 800+ feed-compiled rule table and detailed Risk Score point breakdown parity with Python Guard.
//!   Invariant: Include compiled generated_rules.rs cleanly, maintain 1:1 scope/line/dedup parity with scanner.py, and emit raw_score, active_rules_checked, category_breakdown, and per-finding points.
//! - RCH-RUST-GUARD-004: Local untracked gitignored .env files containing developer deploy tokens caused directory scans to fail despite .gitignore exclusion.
//!   Invariant: Skip local .env/.dev.vars files only when matched in root .gitignore and absent from .git/index while still scanning tracked/unignored .env and .env.example files.
//! - RCH-RUST-GUARD-005: SC-CI-002 only flagged checkout/setup-python/setup-node Node-20 pins and missed upload-artifact, download-artifact, cache, codeql-action, and wrangler-action Node-20 tags/SHAs.
//!   Invariant: Mirror expanded Node-20 tag/SHA detection in 1:1 parity with scanner.py.
//! - RCH-RUST-GUARD-006: PR Job Summary Markdown lacked status SVG badges, GitHub callout alerts, and diff remediation blocks matching Python Guard.
//!   Invariant: Emit identical status badges, [!TIP]/[!WARNING]/[!CAUTION] callouts, breakdown tables, and diff remediation blocks cleanly.
//! - RCH-RUST-GUARD-007: SC-PY-001 false-positived on gitpython==3.1.43 and python:3.12-alpine3.9, single-file non-workflow YAMLs disabled SC-IAC-*, node: checks lacked digit boundaries, and remediation text named an internal vendor.
//!   Invariant: Mirror Python scanner.py SC-PY-001/SC-NODE-001 anchors, single-file workflow YAML detection, requirements-prod.txt, and Worker secret bindings text in 1:1 parity.
//! - RCH-RUST-GUARD-008: GitHub Code Scanning (CWE-674, CWE-636, CWE-693, CWE-184, CWE-116) flagged recursive symlink traversal, unbounded JSON nesting, fail-open file reads/non-UTF-8 skipping, unconditional path exclusions, missing .env*/.dev.vars* coverage, unquoted YAML '#' splitting, fail-open .git/index parsing, and unencoded SARIF URIs.
//!   Invariant: Match Python scanner.py 1:1 with iterative depth-64 symlink-skipping walking, MAX_JSON_DEPTH=64, fail-closed fs::read + lossy UTF-8 scanning, zero self/project-dir skips (split PEM marker), .env*/.dev.vars*/IaC/shell SC-SEC-001 + SC-CRED-*, quote/block-scalar YAML comment stripping, fail-closed DIRC/worktree/subdir index parsing, sanitized Markdown paths, and RFC 3986 percent-encoded SARIF artifactLocation.uri.
//! - RCH-RUST-GUARD-009: AI Scan alerts #5, #11, #13, #16-#19 and proactive CWE audit exposed unconditional SKIP_DIRS bypassing tracked files in dist/target, whitespace-sensitive manifest CVE substring matching, root-only action.yml classification, raw log/error paths and '::'/'##[' delimiters, comment-skipped SC-CRED-* rules, incomplete manifest/code language coverage, bare CR splitting parity, unbounded double reads, BOM blindness, standalone file_path line-hash collision in findings_to_json, and missing SARIF uriBaseId.
//!   Invariant: Use tracked-source-aware GitRepoState with O(N*M) gitignore(5) matching (skipping only .git unconditionally), zero-dependency structured manifest dependency extraction, nested action.yml/.github/workflows detection plus node12/16/20 using: checks, shared sanitize_log_field neutralizing C0/C1/bidi/'::'/'##[', raw-line SC-CRED-* matching, universal CR/LF/CRLF splitting, single bounded 32 MiB reads with 200k file cap, UTF-8/UTF-16 BOM decoding, inline findings_to_json formatting without standalone file_path line, RFC 3986 relative SARIF URIs with uriBaseId=%SRCROOT%, and SCRIPT_VERSION 1.22.0 parity with scanner.py.
//! - RCH-RUST-GUARD-010: 100x CWE audit exposed skipped SC-SEC-001 scans in wrangler configs, non-O_NOFOLLOW reads and symlinked .git pointers, sparse-index sdir/tree entries, nested .git parent-ignore leakage, missing ancestor dir ignore propagation, O(N^2) unclosed paren rescanning, unbounded .gitignore/findings/Markdown tables, backslash GFM table breakout, missing json_escape C1/bidi/line-sep escaping, case-sensitive filename/rule checks, non-UTF-8 lossy filename gaps, broken dot/URI secret tails, missing pnpm-lock/setup.py/pom.xml/build.gradle/csproj extraction, strict JSON surrogate/control/leading-zero gaps, and YAML/word-boundary/python-version parity gaps.
//!   Invariant: Enforce Unix O_NOFOLLOW+is_file bounded reads, reject symlinked .git/gitdir and sdir/0o040000 index entries, scan wrangler raw lines for SC-SEC-001, isolate nested .git dirs, check ancestor dir ignores, cap gitignore (64 KiB/2048 rules/512 chars), spec buffers (16 KiB incremental paren delta), findings (50k), and Markdown rows (200), escape backslash before pipe in Markdown cells, escape C1/bidi/U+2028/U+2029 in json_escape, enforce strict JSON surrogate/control/leading-zero parsing, support dot/URI secret tails and structured pnpm/setup.py/pom/gradle/csproj extraction, use to_string_lossy filenames and ASCII-CI workflow/model/filename checks, and align SCRIPT_VERSION 1.23.0 1:1 with scanner.py.
//! - RCH-RUST-GUARD-011: Public Code Scanning alerts #20-#25 and P1-P9 flagged skipped non-.git symlinks (CWE-693), unbounded finding pushes and line/path/node/entry limits (CWE-400), literal ##[/:: delimiters in JSON/SARIF stdout (CWE-74), fail-open JSON/TOML manifest parsing (CWE-636), pre-open FIFO hangs, XML cross-line comments, symlinked gitdir ancestors, and workspace: pnpm/YAML whitespace gaps.
//!   Invariant: Resolve non-.git symlinks strictly inside scan root with visited_dirs cycle guard and logical_path classification while reading with O_NOFOLLOW, enforce push_finding (MAX_FINDINGS=10k), MAX_REL_PATH_BYTES=4096, MAX_FILE_LINES=500k, MAX_JSON_NODES=500k, MAX_VISITED_DIRS=50k, MAX_DIR_ENTRIES=100k, MAX_GIT_INDEX_ENTRIES=500k, and MAX_MANIFEST_DEPS=100k, emit lossless \u0023/\u003a for consecutive ## and :: in json_escape and neutralize them in sanitize_ctrl_md, enforce strict RFC 8259 LineJsonParser + UTF-8/16 JSON manifest decoding + fail-closed extract_manifest_dependencies, pre-lstat before open(), walk gitdir ancestors with lstat, strip XML comments across lines, strip YAML comments on ASCII space/tab only, support workspace: pnpm 2/4-space entries, and align SCRIPT_VERSION 1.24.0 1:1 with scanner.py.
//! - RCH-RUST-GUARD-012: Release v1.25.0 synchronizes Guard version parity alongside Python scanner.py bounded line-splitting fix, self-hosted fast-lxc runner migration, and token-lifecycle governance.
//!   Invariant: Keep SCRIPT_VERSION 1.25.0 aligned 1:1 with Cargo.toml, Cargo.lock, and src/stackcaliper/guard/scanner.py.
//! - RCH-RUST-GUARD-013: Single-threaded compiled rule scanning checked all rules against every line across all files.
//!   Invariant: Prefilter line_rules against whole-file text/lower_text after bounded line splitting and execute Phase 2 candidate scanning with std::thread::scope + AtomicUsize work-stealing, returning lowest-index errors and byte-identical sorted deduplicated output matching SCRIPT_VERSION 1.26.0.
//! - RCH-RUST-GUARD-014: CWE-400/636/693/61/74 audit flagged post-loop MAX_MANIFEST_DEPS checks, silent MAX_MANIFEST_SPEC_BYTES skips, unclosed pom.xml/csproj EOF states, single-line /* */ token fusion, empty .git/index paths, fail-open .gitignore errors, symlink-into-ignored-dir skipping, root-ancestor .git false rejection, unjoined panics, missing MAX_TOTAL_SCANNED_BYTES, unsanitized Markdown rule_id/level, and non-atomic test temp dirs.
//!   Invariant: Enforce push_dep before every insert, fail closed on manifest/XML/comment overflows, push space for single-line /* */, reject empty index paths, cache Rc<[GitignoreRule]> failing closed on non-NotFound/symlink .gitignore, disable gitignore skip inside symlink subtrees, check .git relative to root, enforce 256 MiB total scan budget and scan_repository_with_workers with fail-closed thread joins, sanitize Markdown rule_id/level, and keep SCRIPT_VERSION 1.27.0 aligned 1:1 with scanner.py.
//! - RCH-RUST-GUARD-015: Release v1.28.0 expands compiled generated_rules.rs past 1,950 synced catalog rules and locks 7-way version parity with contracts.py and Python scanner.py.
//!   Invariant: Keep SCRIPT_VERSION 1.28.0 aligned 1:1 with Cargo.toml, Cargo.lock, contracts.py, and src/stackcaliper/guard/scanner.py.
//! - RCH-RUST-GUARD-016: PR Guard lacked zero-dependency cryptographic verification for live 15m SC-LIVE-* rules synced from /api/v1/guard/live-rules.
//!   Invariant: Implement zero-crate, zero-unsafe FIPS 180-4 SHA-256/512 and strict RFC 8032 Ed25519 verification over injective length-prefixed SC-GUARD-LIVE-V1 transcripts, enforce closed schema/control-char/needle anti-DoS bounds, add additive live-overlay scanning APIs, and lock SCRIPT_VERSION 1.29.0.
//! - RCH-RUST-GUARD-017: TRUSTED_GUARD_PUBKEYS was empty pending founder key provisioning and version lock moved to 1.29.1.
//!   Invariant: Pin founder Ed25519 public key 8a68fc5f83b2edbc48f7bb65a97f176fdd29b128369e00410ec9abde2d2461b4 in TRUSTED_GUARD_PUBKEYS and lock SCRIPT_VERSION 1.29.1 1:1 with contracts.py and scanner.py.
//! - RCH-RUST-GUARD-018: Release v1.29.2 synchronizes 7-way CONTRACT_VERSION with Run 50981336672 Edge/Python/Rust manifest-pin Guard parity and CI promotion hardening.
//!   Invariant: Lock SCRIPT_VERSION 1.29.2 1:1 with Cargo.toml, Cargo.lock, contracts.py, and src/stackcaliper/guard/scanner.py.
//! - RCH-RUST-GUARD-019: Release v1.29.3 synchronizes 7-way CONTRACT_VERSION with Run 51075884537 multi-metal PoP convergence barrier and RFC 9110 multi-ETag parity.
//!   Invariant: Lock SCRIPT_VERSION 1.29.3 1:1 with Cargo.toml, Cargo.lock, contracts.py, and src/stackcaliper/guard/scanner.py.
//! - RCH-RUST-GUARD-020: Code Scanning alerts #20/#23/#25-#31 and proactive CWE audit flagged Ed25519 (CWE-327), parallel/eager finding caps (CWE-400), unbounded PEP 508/TOML/manifest clones (CWE-789), unhashed short_description (CWE-345), replayable polled_at (CWE-294), unconditional # JSON escaping (CWE-74), missing env scope, and O(1) SARIF CWE metadata.
//!   Invariant: Add #![forbid(unsafe_code)], replace Ed25519/SHA-512 with pure-Rust FIPS 204 ML-DSA-87, bound parallel in-flight findings via FindingSink + SeqCst prefix-witness cutoff, enforce 512/256/32/16384 manifest bounds, hash/validate short_description, enforce strict UTC freshness/watermark checks, escape # unconditionally, use ct_eq_bytes, and emit SARIF 2.1.0 CWE/OWASP tags on SCRIPT_VERSION 1.30.0.
//! - RCH-RUST-GUARD-021: Guard lacked multi-language SC-CWE-* metadata lookup, token_ci matching, markup (.svg/.html/.xml) scope, SC-CI-003 untrusted GHA run: expression checks, SARIF defaultConfiguration/fullDescription/help/3-digit CWE tags, Markdown CWE column, and authenticated cwe_ids/owasp_ids in ML-DSA-87 live rules.
//!   Invariant: Preserve pinned ML-DSA-87 pubkey, add SC-CI-003, token_ci, markup scope, 17 code exts, COMPILED_RULE_CWE_META binary search + live rule CWE override, SARIF 2.1.0 info->note + 3-digit CWE tags + help text/markdown, Markdown CWE/Taxonomy column, and length-prefixed cwe_ids/owasp_ids in SC-GUARD-RULES-V1 matching Python and Edge JS 1:1 on SCRIPT_VERSION 1.31.0.

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::fs::{self, OpenOptions};
use std::io::{self, Read};
use std::path::{Component, Path, PathBuf};
use std::rc::Rc;
use std::sync::atomic::{AtomicUsize, Ordering};

pub const SCRIPT_VERSION: &str = "1.31.0";
pub const TRUSTED_GUARD_PUBKEYS: &[&str] = &["e189e8c730f9153d4b452f6638f0f320973ef217891ce74ed052068a0a1791d901630fa0478442c8e702228d67acdc699d7afa7358f2bd46deb4712a061bceeb26969ecde0d7311008ada1b34fdaa9ac1c687e9800c53ae5a363281052477814d4eb4d86ffecd3b76f1f6ba491c560761079b0b958598cef9f136273bfaa2e2904f6ed3bef44b4408a8bc2cbf409d18b6b1efb0dd0aca4bbc537f021af8eb964efaf9d43de352a125ab4919c159d973e6d9814c0d51cf223b2ef8aa59edb3afeea5f2ab97ecec49302e7e6c934648e3605d7f1d5b1b2f589d102223aa573bdd3c613a11ad3cfc8dd87882a31e61893c99f444d3233e26c156f6708d9d04ed4cfebb0d4adc3eeda9f52ccb95c6763f6196b94453bbe57de6681809f0edbdfca9df859a46d2a478b2301cb66110b330562adf2229679f5dbd5bf158f778bec18650f9f7ba6e789e05fd39d277137b254ae94178b8b3095cb716d982962cce35580f42cc6ccf086016292f4190880cec0cb3bae68d3e1dc8368e5ccd85adfe09ab8f879c9a961983ffeb5d11f4842f15aa262419131fbde693f8aad92bc8d871f07b9efdff1947eca7ef849ee2c348d1e75e742ab62bf43e8c202b250f95e8b8ace12feaf640f166d3e9019d39bf3d26286e5149c2e8cc750a7df3eb8ac76d91c99ec0ae83ca0bba3657ecd5fc65fb503b58f578acbe1fa826ecda4d72418b62b4414858e374c9f90aad1e12cab0fba29070e87e569fe701013c86791e63abace306f07f031666d08d4504b5cc012c39ece7e33557f18c3de2105e44d51ca8a6f367a5146ac58c1160c184018dba2edb5c37c9f80ae0ee0471c036e54463fc7844505775bf9ea1b288dc76497659c7e086eb3edc2a5dd7dff3e95dc1d2be6b3d210f7c00c8a939dd4298c3fb1e7081c36568532913e5433f92032e772f6c019e3f82e9ce64cddafc65815ca2fefa8a54c2420742f695c37abe9d92fea0e8c2ac21b94cd598e0a72f9e7eb2148abefa2840928c51e2b636745ed590b133ce5835e7b4e056966f44cced707309c49e0c2fec37fd45232259cc226ebc0fbd3328d680b8a112ebc8c1ecd358544006912fa645af14539cfebf2a3db89034f54de2654dc53f92e79a82cb76a73b62e94e08a6f43278df2e8dd102df497ee95f44503e93f8ecce4c5832f87aa37e208e10db445bae81da10231f95a1464df9da718330f9909d0ba364a024c90e6733846714d479c3763db6850162ffc70d329b7a3362d0e75d4156d68d1858b27103265762f9df07a67c3776c8cd8e3582432f8ed337d2f4ba3eb5aa0ae0a17f56b543d8d3d911b9cb25543d12d783caafc515bcdd1fd3eb3107be20c47906005b53eeaef2566f887ce4c1179a12abaa0abad57352e4f8653be0856a90af834f1be71b4be8a50a98b8f394c9d77816b7ecf3d1827f99b13fa1eab6b91c6340bd56e86649257466a6e23cf9fd6a7869782188d4b162b37d4eaaac7b4fa41bb864f0a495611d1630a5f3ecf3cb41a6ac3c3894e9e1091a6aff6d0dbe52f40b179154d8ce69dfa6b3e841c5c4d01fd98056ec77ff007957beded7c064a0cee255c3e41e4b5a6df675e48ad9497f8154434f08f885e5352d6b203b3afe373c1c042dddc6fe9fcc03cd6cfe80943f77bca2c0d7faa2acc7d50975a6cc52944bc24956a7ef3662a9fd1fd06672bfed128b7c0dd8b3448d8881c03108f2304910bfa80c563dcc17d484f635a25b7438d2262d5d4153f78ebaa9d2155752df318551be62d03b7f1018198b5f6f72818d9233f50564a1b10d8cfa947b82a3d5fb307f05fa25feff571cbb04a17797151fc4e390472fe44769816e9a59b68c1bc88020f9a6f0308967ded8dcaa11e363115dd8872c371ec6056f6299b38f8d2d0cb8bb4623af103eb949721c5d4a09dfb157a52c5ae8423416af4cbb251188a82579956b22007cb083ceff4f9f2f581bb15dc23dfff85d7bb452c001d95f6c1ad7dbeb3a2c597f03b61b5964e8601493d0794f825a83080655ec8c363bdcbc6f72a1d34f4d11bcd337ffc03785b1c10e9aa91bf6f443c57edbe7ed746bbdf7e956402a948df93426da536e286cba90f8f7427281ff3a2252d3c41d737563e29e80b70064dec6661907e7601ed09816772ba2818b2ce80e2c4d37cce3427b6d49557b3627d218728e2676c52e53916559e47c0da6461cfbd0247f1416617d79a6c497687cf12b9110ab26a09b101c27ea51be88d6971399f2f3b48c115dc2b1df0303bb48837a7a4e232d0675d82fbcd986e3aee5900ef947a963aadedc76617ffcf0f155bb8f9723ed90757116cb304276c10cfb02e48bb43d7213f85e4e0fb601d40259ddf0a0e4af4f7ed97c64e60d4c27454868290655b4fb4281204a9b7ab4cd537fdcd632697e8d9f66a31271557327e3b113d3e85cbb34d3e538ca82d8fa758f0e8c8e5fc97d233afc0cc663300b58d8a1be9a997b7eecea4116bb026f9caa0070f20041189e8ff5229608ee5a764db882d93efe93a8eeacf2ab2e618ebea9b39a5aad316364d2c6ab245b357b2d5449978e7221ea6640f2abe92792b104cc884f03764138e241b37228abc8327b50c4cf7d4d542f6306d57dff2ef308c65e9e5df3627b5e47fb9a571fe003380591a89811d34f88b09a6a16b1ef46991229c5dbda84098f7903d6a1b5691b1bd85582427177afc548fb8e142bc41f027d73c396e83be7a35adc70623a07465252c8991707e9fbe392e71c39598aefdb112116d76115dbd9f8a90c39f071f2b2fe0a1b397d71cfd1bb0c2b197ac994573f099156cad5e693d3f8d8a184038ec8e73d1b7d07da2d009df9d964aa73ba60d581528cb7c537a7b6d7a725a3782d16e0d66ccb210bb54b4f4a6c8412aa300f12cabbdb05bd8f8792367354877872c6b97c4c17bc44c3dc6ce3d62940fa3765dd99799116f9ac58a6bb684bd0a6b53fc73900d0d9161a4accfbd001d13b99999e69a1369e563100055157e6993168bb17a19508e547590bbe5a76c91193d97b8ab4deedf3ce431e67c098fbfbef783880f8217da64629865217e738fefb3d2244ccb6531fd5be28af34c686fe6f891310a561bc315d36e77f5200def0659539ac0498c3fef310556d11c3f8de3c0c89dc3356f76a11d988d9d7032b95785b6975065a2a2471b4b4766133f4655060b98f5af715aa5f8aad90c65583f3b9d0661e2cf2e461531694fcd32e30f05324d5c53d1e9355c58018136d22e4fe02e63506e47a3849c216aa40c008549230e562d630cd4e06860bd340f3f4c44c2149e49ffe957972785fab2e61f936ca68403db31f29e6efb0984be3bb93420b53f64532aba8bce2adf36dcaf262cb9d67f06e349a24c4c40952679ed8070b7a571ecb72d583d1855d6cd873d226651b49fe78b1f4eef0801de7262f3e144c5fadfa15e7a02880fefbf483dc0e867c34635cd1c189d7e67cdb202d8b7b0e18711aa4a4a41851f930d49b3cc610250d723677b7eda698d27457001e49c135bedca2cc88a2980fc5d84af50da01e98a5d23e8c95b22c268add6911b82372a5c63bdb5bfcb99f88ec899ec8086444b11586ceed15af90e80ae7565be32e011a6e5a6e1804a49f654a1c01516791ddbdcc6534f234669301735d7714c234ed44261"];
pub const LIVE_GUARD_SCHEMA_VERSION: &str = "1.0.0";
pub const LIVE_GUARD_MAX_RULES: usize = 64;
pub const LIVE_GUARD_MAX_BYTES: usize = 2 * 1024 * 1024;
pub const LIVE_GUARD_MAX_AGE_SECS: u64 = 3_600;
pub const LIVE_GUARD_MAX_FUTURE_SKEW_SECS: u64 = 300;
pub const MLDSA87_PK_BYTES: usize = 2592;
pub const MLDSA87_SIG_BYTES: usize = 4627;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LiveOverlayRule {
    pub id: String,
    pub category: String,
    pub scope: String,
    pub match_kind: String,
    pub needle: String,
    pub min_tail: usize,
    pub level: String,
    pub name: String,
    pub message: String,
    pub remediation: String,
    pub short_description: String,
    pub monthly_savings_usd: i64,
    pub source_url: String,
    pub observed_at: String,
    pub cwe_ids: Vec<String>,
    pub owasp_ids: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LiveRulesMetadata {
    pub schema_version: String,
    pub contract_version: String,
    pub polled_at: String,
    pub poll_generation: u64,
    pub refresh_interval_seconds: u64,
    pub base_rule_count: u64,
    pub live_rule_count: usize,
    pub rules_sha256: String,
    pub signature_status: String,
}

#[cfg(any(target_os = "macos", target_os = "ios", target_os = "freebsd", target_os = "openbsd", target_os = "netbsd", target_os = "dragonfly"))]
const OS_O_NOFOLLOW: i32 = 0x0100;
#[cfg(all(target_os = "linux", any(target_arch = "aarch64", target_arch = "arm", target_arch = "powerpc", target_arch = "powerpc64", target_arch = "m68k")))]
const OS_O_NOFOLLOW: i32 = 0o100000;
#[cfg(any(
    all(target_os = "linux", any(target_arch = "mips", target_arch = "mips64", target_arch = "sparc", target_arch = "sparc64")),
    target_os = "solaris",
    target_os = "illumos",
))]
const OS_O_NOFOLLOW: i32 = 0x20000;
#[cfg(all(unix, not(any(
    target_os = "macos",
    target_os = "ios",
    target_os = "freebsd",
    target_os = "openbsd",
    target_os = "netbsd",
    target_os = "dragonfly",
    all(target_os = "linux", any(target_arch = "aarch64", target_arch = "arm", target_arch = "powerpc", target_arch = "powerpc64", target_arch = "m68k")),
    all(target_os = "linux", any(target_arch = "mips", target_arch = "mips64", target_arch = "sparc", target_arch = "sparc64")),
    target_os = "solaris",
    target_os = "illumos",
))))]
const OS_O_NOFOLLOW: i32 = 0o400000;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GuardFinding {
    pub rule_id: String,
    pub level: String,
    pub file_path: String,
    pub line: usize,
    pub message: String,
    pub remediation: String,
    pub estimated_monthly_savings_usd: Option<i64>,
}

#[derive(Debug, Clone, Copy)]
pub struct RuleDescriptor {
    pub id: &'static str,
    pub name: &'static str,
    pub short_description: &'static str,
    pub default_level: &'static str,
}

pub const RULE_DESCRIPTORS: &[RuleDescriptor] = &[
    RuleDescriptor {
        id: "SC-CF-001",
        name: "Legacy Wrangler TOML",
        short_description: "Migrate wrangler.toml to wrangler.jsonc.",
        default_level: "warning",
    },
    RuleDescriptor {
        id: "SC-CF-002",
        name: "Cloudflare Worker Safety",
        short_description: "Require valid JSONC, observability traces, and limits.cpu_ms.",
        default_level: "error",
    },
    RuleDescriptor {
        id: "SC-PAY-001",
        name: "Sunsetting Payment Rail",
        short_description: "Replace sunsetting LemonSqueezy billing rail (ends March 31, 2027).",
        default_level: "error",
    },
    RuleDescriptor {
        id: "SC-CI-001",
        name: "Deprecated GitHub CI Pin",
        short_description: "Upgrade retired GitHub runners or Node-16 actions.",
        default_level: "error",
    },
    RuleDescriptor {
        id: "SC-CI-002",
        name: "Node-20 GitHub Action Sunset",
        short_description: "Pin Node-24 compatible v7 action commit SHAs ahead of the Node-20 runner sunset.",
        default_level: "warning",
    },
    RuleDescriptor {
        id: "SC-CI-003",
        name: "GitHub Actions Expression Injection",
        short_description: "Bind untrusted GitHub event fields via env: instead of inline ${{ }} inside run: commands.",
        default_level: "error",
    },
    RuleDescriptor {
        id: "SC-CVE-001",
        name: "Actively Exploited Dependency Pin",
        short_description: "Upgrade vulnerable package pins exposed to active CISA KEV or critical CVEs.",
        default_level: "error",
    },
    RuleDescriptor {
        id: "SC-AI-001",
        name: "Retired AI Model Identifier",
        short_description: "Replace retired or costly legacy LLM identifiers.",
        default_level: "error",
    },
    RuleDescriptor {
        id: "SC-PY-001",
        name: "End-of-Life Python Version",
        short_description: "Upgrade Python version floor to >=3.11.",
        default_level: "warning",
    },
    RuleDescriptor {
        id: "SC-NODE-001",
        name: "End-of-Life Node.js Version",
        short_description: "Upgrade Node.js runtime to active LTS (>=22).",
        default_level: "warning",
    },
    RuleDescriptor {
        id: "SC-SEC-001",
        name: "Embedded Live Credential",
        short_description: "Remove hardcoded API keys, GitHub tokens, or private keys before push.",
        default_level: "error",
    },
];

#[derive(Debug, Clone, Copy)]
pub struct CompiledRule {
    pub id: &'static str,
    pub category: &'static str,
    pub scope: &'static str,
    pub match_kind: &'static str,
    pub needle: &'static str,
    pub min_tail: usize,
    pub level: &'static str,
    pub name: &'static str,
    pub short_description: &'static str,
    pub message: &'static str,
    pub remediation: &'static str,
    pub monthly_savings_usd: i64,
}

include!("generated_rules.rs");

const CANONICAL_CATEGORIES: &[&str] = &[
    "advisories",
    "ai_cost_drift",
    "eol_sunsets",
    "iac_ci_security",
    "secrets_credentials",
];

const CANDIDATE_CACHE_DIRS: &[&str] = &[
    "__pycache__",
    ".venv",
    "venv",
    "node_modules",
    "dist",
    "target",
    "build",
    ".wrangler",
];

const LOCAL_ENV_TEMPLATES: &[&str] = &[
    ".env.example",
    ".env.sample",
    ".env.template",
    ".dev.vars.example",
    ".dev.vars.sample",
    ".dev.vars.template",
];

const MAX_SCAN_DEPTH: usize = 64;
const MAX_JSON_DEPTH: usize = 64;
const MAX_SCANNABLE_FILE_BYTES: usize = 32 * 1024 * 1024;
const MAX_SCANNED_FILES: usize = 200_000;
const MAX_GIT_INDEX_BYTES: usize = 64 * 1024 * 1024;
const MAX_GITIGNORE_BYTES: usize = 64 * 1024;
const MAX_GITIGNORE_RULES: usize = 2_048;
const MAX_GITIGNORE_PAT_LEN: usize = 512;
const MAX_MANIFEST_SPEC_BYTES: usize = 16 * 1024;
const MAX_FINDINGS: usize = 10_000;
const MAX_REL_PATH_BYTES: usize = 4_096;
const MAX_FILE_LINES: usize = 500_000;
const MAX_JSON_NODES: usize = 500_000;
const MAX_VISITED_DIRS: usize = 50_000;
const MAX_DIR_ENTRIES: usize = 100_000;
const MAX_GIT_INDEX_ENTRIES: usize = 500_000;
const MAX_MANIFEST_DEPS: usize = 100_000;
const MAX_INFLIGHT_FINDINGS: usize = MAX_FINDINGS + 1;
const MAX_PKG_NAME_BYTES: usize = 512;
const MAX_DEP_VERSION_BYTES: usize = 256;
const MAX_VERSION_CLAUSES: usize = 32;
const MAX_GITIGNORE_CACHE_FILES: usize = 256;
const MAX_GITIGNORE_TOTAL_RULES: usize = 8_192;
const MAX_TOTAL_SCANNED_BYTES: usize = 256 * 1024 * 1024;
const MAX_XML_BUF_BYTES: usize = 64 * 1024;
const MAX_MARKDOWN_FINDINGS: usize = 200;

fn ct_eq_bytes(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff: u8 = 0;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= std::hint::black_box(x ^ y);
    }
    std::hint::black_box(diff) == 0
}

fn max_findings_err() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        format!("Guard findings exceed maximum safe limit ({MAX_FINDINGS})"),
    )
}

struct FindingSink<'a> {
    findings: &'a mut Vec<GuardFinding>,
    global_budget: Option<&'a AtomicUsize>,
    deferred_by_global: bool,
}

impl<'a> FindingSink<'a> {
    fn new(findings: &'a mut Vec<GuardFinding>, global_budget: Option<&'a AtomicUsize>) -> Self {
        Self {
            findings,
            global_budget,
            deferred_by_global: false,
        }
    }

    fn ensure_slot(&mut self) -> io::Result<()> {
        if self.findings.len() >= MAX_FINDINGS {
            return Err(max_findings_err());
        }
        if let Some(global) = self.global_budget {
            if global.load(Ordering::Relaxed) >= MAX_INFLIGHT_FINDINGS {
                self.deferred_by_global = true;
                return Err(io::Error::other("deferred_global_finding_budget"));
            }
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn push_raw(
        &mut self,
        rule_id: &str,
        level: &str,
        file_path: &str,
        line: usize,
        message: &str,
        remediation: &str,
        estimated_monthly_savings_usd: Option<i64>,
    ) -> io::Result<()> {
        if self.findings.len() >= MAX_FINDINGS {
            return Err(max_findings_err());
        }
        if let Some(global) = self.global_budget {
            let mut cur = global.load(Ordering::Relaxed);
            loop {
                if cur >= MAX_INFLIGHT_FINDINGS {
                    self.deferred_by_global = true;
                    return Err(io::Error::other("deferred_global_finding_budget"));
                }
                match global.compare_exchange_weak(cur, cur + 1, Ordering::Relaxed, Ordering::Relaxed) {
                    Ok(_) => break,
                    Err(actual) => cur = actual,
                }
            }
        }
        self.findings.push(GuardFinding {
            rule_id: rule_id.to_string(),
            level: level.to_string(),
            file_path: file_path.to_string(),
            line,
            message: message.to_string(),
            remediation: remediation.to_string(),
            estimated_monthly_savings_usd,
        });
        Ok(())
    }
}

fn push_dep_bounded(
    deps: &mut Vec<DepEntry>,
    norm_pkg: &str,
    raw_ver: &str,
    op: &str,
    line: usize,
) -> io::Result<()> {
    if deps.len() >= MAX_MANIFEST_DEPS {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("Manifest dependency count exceeds limit ({MAX_MANIFEST_DEPS})"),
        ));
    }
    if norm_pkg.len() > MAX_PKG_NAME_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("Manifest package name exceeds limit ({MAX_PKG_NAME_BYTES} bytes)"),
        ));
    }
    if raw_ver.len() > MAX_DEP_VERSION_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("Manifest dependency version exceeds limit ({MAX_DEP_VERSION_BYTES} bytes)"),
        ));
    }
    deps.push(DepEntry {
        pkg: norm_pkg.to_string(),
        version: raw_ver.to_ascii_lowercase(),
        op: op.to_string(),
        line,
    });
    Ok(())
}

fn normalize_pkg_bounded(name: &str) -> io::Result<String> {
    let trimmed = name.trim();
    if trimmed.len() > MAX_PKG_NAME_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("Manifest package name exceeds limit ({MAX_PKG_NAME_BYTES} bytes)"),
        ));
    }
    Ok(normalize_pkg(trimmed))
}

fn push_finding(findings: &mut Vec<GuardFinding>, finding: GuardFinding) -> io::Result<()> {
    if findings.len() >= MAX_FINDINGS {
        return Err(max_findings_err());
    }
    findings.push(finding);
    Ok(())
}

fn is_bidi_char(code: u32) -> bool {
    matches!(
        code,
        0x061C
            | 0x200E
            | 0x200F
            | 0x202A
            | 0x202B
            | 0x202C
            | 0x202D
            | 0x202E
            | 0x2066
            | 0x2067
            | 0x2068
            | 0x2069
    )
}

/// Neutralize control chars, C1/Unicode newlines, bidi overrides, and runner log-command delimiters.
pub fn sanitize_log_field(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut prev = '\0';
    for ch in text.chars() {
        let code = ch as u32;
        if ch == '\n' {
            out.push_str("\\n");
        } else if ch == '\r' {
            out.push_str("\\r");
        } else if ch == '\t' {
            out.push_str("\\t");
        } else if code < 0x20 || (0x7F..=0x9F).contains(&code) {
            out.push_str(&format!("\\x{code:02x}"));
        } else if code == 0x2028 || code == 0x2029 || is_bidi_char(code) {
            out.push_str(&format!("\\u{code:04x}"));
        } else if ch == ':' && prev == ':' {
            out.push_str("\\x3a");
        } else if ch == '#' && prev == '#' {
            out.push_str("\\x23");
        } else {
            out.push(ch);
        }
        prev = ch;
    }
    out
}

/// Split strictly on CRLF, LF, or bare CR in 1:1 parity with Python scanner.py.
fn split_universal_lines(text: &str) -> Vec<&str> {
    let bytes = text.as_bytes();
    let n = bytes.len();
    let mut lines = Vec::new();
    let mut start = 0usize;
    let mut i = 0usize;
    while i < n {
        if bytes[i] == b'\r' {
            lines.push(&text[start..i]);
            if i + 1 < n && bytes[i + 1] == b'\n' {
                i += 2;
            } else {
                i += 1;
            }
            start = i;
        } else if bytes[i] == b'\n' {
            lines.push(&text[start..i]);
            i += 1;
            start = i;
        } else {
            i += 1;
        }
    }
    if start < n {
        lines.push(&text[start..n]);
    }
    lines
}

fn split_universal_lines_bounded(text: &str, max_lines: usize) -> io::Result<Vec<&str>> {
    let bytes = text.as_bytes();
    let n = bytes.len();
    let mut lines = Vec::new();
    let mut start = 0usize;
    let mut i = 0usize;
    while i < n {
        if bytes[i] == b'\r' {
            if lines.len() >= max_lines {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("File line count exceeds maximum safe limit ({max_lines})"),
                ));
            }
            lines.push(&text[start..i]);
            if i + 1 < n && bytes[i + 1] == b'\n' {
                i += 2;
            } else {
                i += 1;
            }
            start = i;
        } else if bytes[i] == b'\n' {
            if lines.len() >= max_lines {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("File line count exceeds maximum safe limit ({max_lines})"),
                ));
            }
            lines.push(&text[start..i]);
            i += 1;
            start = i;
        } else {
            i += 1;
        }
    }
    if start < n {
        if lines.len() >= max_lines {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("File line count exceeds maximum safe limit ({max_lines})"),
            ));
        }
        lines.push(&text[start..n]);
    }
    Ok(lines)
}

fn decode_json_manifest_strict(raw: &[u8], path: &Path) -> io::Result<String> {
    if let Some(rest) = raw.strip_prefix(&[0xEF, 0xBB, 0xBF]) {
        std::str::from_utf8(rest).map(|s| s.to_string()).map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!("Invalid UTF-8 JSON manifest: {}", sanitize_log_field(&path.to_string_lossy())),
            )
        })
    } else if let Some(rest) = raw.strip_prefix(&[0xFF, 0xFE]) {
        if !rest.len().is_multiple_of(2) {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "Truncated UTF-16LE JSON manifest"));
        }
        let units: Vec<u16> = rest.as_chunks::<2>().0.iter().map(|&p| u16::from_le_bytes(p)).collect();
        String::from_utf16(&units).map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!("Invalid UTF-16LE JSON manifest: {}", sanitize_log_field(&path.to_string_lossy())),
            )
        })
    } else if let Some(rest) = raw.strip_prefix(&[0xFE, 0xFF]) {
        if !rest.len().is_multiple_of(2) {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "Truncated UTF-16BE JSON manifest"));
        }
        let units: Vec<u16> = rest.as_chunks::<2>().0.iter().map(|&p| u16::from_be_bytes(p)).collect();
        String::from_utf16(&units).map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!("Invalid UTF-16BE JSON manifest: {}", sanitize_log_field(&path.to_string_lossy())),
            )
        })
    } else {
        std::str::from_utf8(raw).map(|s| s.to_string()).map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!("Invalid UTF-8 JSON manifest: {}", sanitize_log_field(&path.to_string_lossy())),
            )
        })
    }
}

fn decode_utf16_bytes(bytes: &[u8], little_endian: bool) -> String {
    let (pairs, rem) = bytes.as_chunks::<2>();
    let units = pairs.iter().map(|&pair| {
        if little_endian {
            u16::from_le_bytes(pair)
        } else {
            u16::from_be_bytes(pair)
        }
    });
    let mut out: String = char::decode_utf16(units)
        .map(|r| r.unwrap_or('\u{FFFD}'))
        .collect();
    if !rem.is_empty() {
        out.push('\u{FFFD}');
    }
    out
}

fn decode_scannable_bytes(raw: &[u8]) -> String {
    if let Some(rest) = raw.strip_prefix(&[0xEF, 0xBB, 0xBF]) {
        String::from_utf8_lossy(rest).into_owned()
    } else if let Some(rest) = raw.strip_prefix(&[0xFF, 0xFE]) {
        decode_utf16_bytes(rest, true)
    } else if let Some(rest) = raw.strip_prefix(&[0xFE, 0xFF]) {
        decode_utf16_bytes(rest, false)
    } else {
        String::from_utf8_lossy(raw).into_owned()
    }
}

fn read_bounded_bytes(path: &Path, max_bytes: usize) -> io::Result<Vec<u8>> {
    let pre_meta = fs::symlink_metadata(path)?;
    if pre_meta.file_type().is_symlink() || !pre_meta.file_type().is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "Refusing to read non-regular file: {}",
                sanitize_log_field(&path.to_string_lossy())
            ),
        ));
    }
    if pre_meta.len() > max_bytes as u64 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "File exceeds maximum scannable size ({max_bytes} bytes): {}",
                sanitize_log_field(&path.to_string_lossy())
            ),
        ));
    }
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(OS_O_NOFOLLOW);
    }
    let file = opts.open(path)?;
    let fmeta = file.metadata()?;
    if !fmeta.file_type().is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "Refusing to read non-regular file: {}",
                sanitize_log_field(&path.to_string_lossy())
            ),
        ));
    }
    if fmeta.len() > max_bytes as u64 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "File exceeds maximum scannable size ({max_bytes} bytes): {}",
                sanitize_log_field(&path.to_string_lossy())
            ),
        ));
    }
    let mut buf = Vec::new();
    file.take((max_bytes as u64).saturating_add(1))
        .read_to_end(&mut buf)?;
    if buf.len() > max_bytes {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "File exceeds maximum scannable size ({max_bytes} bytes): {}",
                sanitize_log_field(&path.to_string_lossy())
            ),
        ));
    }
    Ok(buf)
}

fn is_dot_env_or_vars_file(fname: &str) -> bool {
    let low = fname.to_ascii_lowercase();
    low == ".env"
        || low.starts_with(".env.")
        || low.ends_with(".env")
        || low == ".dev.vars"
        || low.starts_with(".dev.vars.")
}

fn is_code_ext(ext_low: &str) -> bool {
    matches!(
        ext_low,
        "py" | "js"
            | "mjs"
            | "cjs"
            | "ts"
            | "mts"
            | "cts"
            | "tsx"
            | "jsx"
            | "rs"
            | "go"
            | "rb"
            | "php"
            | "java"
            | "kt"
            | "cs"
            | "sh"
            | "bash"
            | "zsh"
            | "c"
            | "cc"
            | "cpp"
            | "cxx"
            | "h"
            | "hpp"
            | "swift"
            | "scala"
            | "groovy"
            | "dart"
            | "ex"
            | "exs"
            | "pl"
            | "pm"
            | "ps1"
            | "sql"
            | "lua"
    )
}

fn is_hash_comment_ext(ext_low: &str) -> bool {
    matches!(
        ext_low,
        "py" | "sh"
            | "bash"
            | "zsh"
            | "rb"
            | "toml"
            | "yml"
            | "yaml"
            | "tf"
            | "tfvars"
            | "hcl"
            | "cfg"
            | "lock"
            | "mod"
            | "sum"
            | "ex"
            | "exs"
            | "pl"
            | "pm"
            | "ps1"
    )
}

fn is_slash_comment_ext(ext_low: &str) -> bool {
    matches!(
        ext_low,
        "js" | "mjs"
            | "cjs"
            | "ts"
            | "mts"
            | "cts"
            | "tsx"
            | "jsx"
            | "rs"
            | "go"
            | "java"
            | "kt"
            | "cs"
            | "php"
            | "tf"
            | "tfvars"
            | "hcl"
            | "jsonc"
            | "gradle"
            | "kts"
            | "c"
            | "cc"
            | "cpp"
            | "cxx"
            | "h"
            | "hpp"
            | "swift"
            | "scala"
            | "groovy"
            | "dart"
    )
}

fn is_manifest_filename(fname: &str, ext_low: &str) -> bool {
    let low = fname.to_ascii_lowercase();
    matches!(
        low.as_str(),
        "pyproject.toml"
            | "package.json"
            | "package-lock.json"
            | "pnpm-lock.yaml"
            | "yarn.lock"
            | "requirements.txt"
            | "requirements-dev.txt"
            | "requirements-prod.txt"
            | "pipfile"
            | "pipfile.lock"
            | "poetry.lock"
            | "uv.lock"
            | "setup.py"
            | "setup.cfg"
            | "cargo.toml"
            | "cargo.lock"
            | "go.mod"
            | "go.sum"
            | "pom.xml"
            | "build.gradle"
            | "build.gradle.kts"
            | "gemfile"
            | "gemfile.lock"
            | "composer.json"
            | "composer.lock"
            | "packages.config"
            | "directory.packages.props"
            | "mix.exs"
            | "pubspec.yaml"
            | "pubspec.lock"
    ) || matches!(ext_low, "csproj" | "fsproj" | "vbproj")
        || (low.starts_with("requirements") && low.ends_with(".txt"))
}

fn is_cve_manifest_filename(fname: &str, ext_low: &str) -> bool {
    let low = fname.to_ascii_lowercase();
    if matches!(
        low.as_str(),
        ".python-version" | ".nvmrc" | ".node-version" | "dockerfile"
    ) || low.starts_with("dockerfile.")
    {
        return false;
    }
    is_manifest_filename(fname, ext_low)
}

fn is_workflow_or_action_path(full_path: &Path) -> bool {
    let fname_low = full_path
        .file_name()
        .map(|s| s.to_string_lossy().to_ascii_lowercase())
        .unwrap_or_default();
    if matches!(fname_low.as_str(), "action.yml" | "action.yaml") {
        return true;
    }
    let ext_low = full_path
        .extension()
        .map(|s| s.to_string_lossy().to_ascii_lowercase())
        .unwrap_or_default();
    if !matches!(ext_low.as_str(), "yml" | "yaml") {
        return false;
    }
    let parent = match full_path.parent() {
        Some(p) => p,
        None => return false,
    };
    let parts: Vec<String> = parent
        .components()
        .filter_map(|c| match c {
            Component::Normal(s) => Some(s.to_string_lossy().to_ascii_lowercase()),
            _ => None,
        })
        .collect();
    for pair in parts.windows(2) {
        if pair[0] == ".github" && pair[1] == "workflows" {
            return true;
        }
    }
    false
}

fn is_scannable_file(path: &Path, is_workflow_target: bool) -> bool {
    rule_matches_file_scope(path, is_workflow_target, "any_code_and_config")
}

fn line_is_non_code_comment(trimmed: &str, fname: &str, ext_low: &str) -> bool {
    if trimmed.is_empty() {
        return true;
    }
    let low_name = fname.to_ascii_lowercase();
    let uses_hash = is_hash_comment_ext(ext_low)
        || low_name == "dockerfile"
        || low_name.starts_with("dockerfile.")
        || low_name.starts_with("requirements")
        || is_dot_env_or_vars_file(fname)
        || matches!(
            low_name.as_str(),
            "gemfile"
                | "pipfile"
                | ".nvmrc"
                | ".node-version"
                | ".python-version"
                | ".ruby-version"
                | ".tool-versions"
        );
    let uses_slash = is_slash_comment_ext(ext_low);
    if uses_hash && trimmed.starts_with('#') {
        return true;
    }
    if uses_slash && trimmed.starts_with("//") {
        return true;
    }
    if matches!(ext_low, "sql" | "lua") && trimmed.starts_with("--") {
        return true;
    }
    if matches!(ext_low, "svg" | "html" | "htm" | "xml")
        && trimmed.starts_with("<!--")
        && trimmed.ends_with("-->")
    {
        return true;
    }
    false
}

fn strip_workflow_yaml_comment(
    line: &str,
    block_indent: Option<usize>,
) -> (&str, Option<usize>) {
    let mut cur_block = block_indent;
    if let Some(parent_indent) = cur_block {
        if line.trim().is_empty() {
            return (line, Some(parent_indent));
        }
        let indent = line.bytes().take_while(|b| *b == b' ').count();
        if indent > parent_indent {
            return (line, Some(parent_indent));
        }
        cur_block = None;
    }

    let bytes = line.as_bytes();
    let mut in_sq = false;
    let mut in_dq = false;
    let mut esc = false;
    let mut cut = bytes.len();
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if in_sq {
            if b == b'\'' {
                if i + 1 < bytes.len() && bytes[i + 1] == b'\'' {
                    i += 2;
                    continue;
                }
                in_sq = false;
            }
        } else if in_dq {
            if esc {
                esc = false;
            } else if b == b'\\' {
                esc = true;
            } else if b == b'"' {
                in_dq = false;
            }
        } else if b == b'\'' {
            in_sq = true;
        } else if b == b'"' {
            in_dq = true;
        } else if b == b'#' && (i == 0 || matches!(bytes[i - 1], b' ' | b'\t')) {
            cut = i;
            break;
        }
        i += 1;
    }
    let code = &line[..cut];
    let trimmed = code.trim();
    if is_yaml_block_scalar_header(trimmed) {
        let mut lead = line.bytes().take_while(|b| *b == b' ').count();
        let rest_b = &line.as_bytes()[lead..];
        if rest_b.len() >= 2 && rest_b[0] == b'-' && matches!(rest_b[1], b' ' | b'\t') && trimmed.contains(':') {
            lead += 1 + rest_b[1..].iter().take_while(|&&b| b == b' ' || b == b'\t').count();
        }
        return (code, Some(lead));
    }
    let _ = cur_block;
    (code, None)
}

fn is_yaml_block_scalar_header(trimmed: &str) -> bool {
    let b = trimmed.as_bytes();
    if b.is_empty() {
        return false;
    }
    let mut end = b.len();
    let mut saw_digit = false;
    let mut saw_chomp = false;
    for _ in 0..2 {
        if end == 0 {
            break;
        }
        let last = b[end - 1];
        if !saw_digit && matches!(last, b'1'..=b'9') {
            saw_digit = true;
            end -= 1;
        } else if !saw_chomp && matches!(last, b'+' | b'-') {
            saw_chomp = true;
            end -= 1;
        } else {
            break;
        }
    }
    if end == 0 || !matches!(b[end - 1], b'|' | b'>') {
        return false;
    }
    let before = &trimmed[..end - 1];
    before == ":"
        || before.ends_with(':')
        || before.ends_with(": ")
        || before.ends_with(":\t")
        || before == "-"
        || before.ends_with("- ")
        || before.ends_with("-\t")
        || (before.ends_with(' ') && before.trim_end().ends_with([':', '-']))
}

fn encode_sarif_uri(file_path: &str) -> String {
    let norm = file_path.replace('\\', "/");
    let mut out_segs = Vec::new();
    for seg in norm.split('/') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." {
            out_segs.push("%2E%2E".to_string());
            continue;
        }
        let mut enc = String::with_capacity(seg.len());
        for &b in seg.as_bytes() {
            if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
                enc.push(b as char);
            } else {
                enc.push_str(&format!("%{b:02X}"));
            }
        }
        out_segs.push(enc);
    }
    out_segs.join("/")
}

fn sanitize_ctrl_md(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut prev = '\0';
    for ch in text.chars() {
        let code = ch as u32;
        if matches!(code, 0x0D | 0x0A | 0x09 | 0x2028 | 0x2029) {
            out.push(' ');
        } else if code < 0x20 || (0x7F..=0x9F).contains(&code) || is_bidi_char(code) {
            if code <= 0xFF {
                out.push_str(&format!("\\x{code:02x}"));
            } else {
                out.push_str(&format!("\\u{code:04x}"));
            }
        } else if ch == ':' && prev == ':' {
            out.push_str("\\x3a");
        } else if ch == '#' && prev == '#' {
            out.push_str("\\x23");
        } else {
            out.push(ch);
        }
        prev = ch;
    }
    out
}

fn sanitize_md_cell(text: &str) -> String {
    let base = text
        .replace('\\', "\\\\")
        .replace('|', "\\|")
        .replace('`', "'")
        .replace('<', "&lt;")
        .replace('>', "&gt;");
    sanitize_ctrl_md(&base)
}

fn sanitize_diff_text(text: &str) -> String {
    let base = text.replace('`', "'");
    sanitize_ctrl_md(&base)
}

fn rel_path_to_posix(rel_path: &Path) -> String {
    let mut parts = Vec::new();
    for comp in rel_path.components() {
        if let Component::Normal(s) = comp {
            parts.push(s.to_string_lossy().into_owned());
        }
    }
    parts.join("/")
}

pub fn finding_points(level: &str) -> u32 {
    if level.eq_ignore_ascii_case("error") {
        25
    } else if level.eq_ignore_ascii_case("warning") {
        10
    } else {
        3
    }
}

pub fn finding_category(rule_id: &str) -> &'static str {
    if rule_id.starts_with("SC-ADV-")
        || rule_id.starts_with("SC-CVE-")
        || rule_id.starts_with("SC-LIVE-ADV-")
    {
        "advisories"
    } else if rule_id.starts_with("SC-EOL-")
        || rule_id.starts_with("SC-PY-")
        || rule_id.starts_with("SC-NODE-")
        || rule_id.starts_with("SC-PAY-")
        || rule_id.starts_with("SC-LIVE-EOL-")
    {
        "eol_sunsets"
    } else if rule_id.starts_with("SC-MODEL-")
        || rule_id.starts_with("SC-AI-")
        || rule_id.starts_with("SC-LIVE-MODEL-")
    {
        "ai_cost_drift"
    } else if rule_id.starts_with("SC-CRED-")
        || rule_id.starts_with("SC-SEC-")
        || rule_id.starts_with("SC-LIVE-CRED-")
    {
        "secrets_credentials"
    } else {
        "iac_ci_security"
    }
}

fn rule_matches_file_scope(path: &Path, is_workflow_target: bool, scope: &str) -> bool {
    let fname_cow = path
        .file_name()
        .map(|s| s.to_string_lossy())
        .unwrap_or_default();
    let fname = fname_cow.as_ref();
    let fname_low = fname.to_ascii_lowercase();
    let ext = path
        .extension()
        .map(|s| s.to_string_lossy().to_ascii_lowercase())
        .unwrap_or_default();
    let is_manifest = is_manifest_filename(fname, &ext);
    let is_dockerfile = fname_low == "dockerfile"
        || fname_low.starts_with("dockerfile.")
        || ext == "dockerfile"
        || matches!(
            fname_low.as_str(),
            "docker-compose.yml" | "docker-compose.yaml" | "compose.yml" | "compose.yaml"
        );
    let is_wrangler = matches!(
        fname_low.as_str(),
        "wrangler.toml" | "wrangler.jsonc" | "wrangler.json"
    );
    let is_iac = matches!(ext.as_str(), "tf" | "tfvars" | "hcl" | "bicep")
        || (matches!(ext.as_str(), "yml" | "yaml") && !is_workflow_target)
        || matches!(
            fname_low.as_str(),
            "netlify.toml" | "fly.toml" | "samconfig.toml"
        );
    let is_code = is_code_ext(&ext);
    let is_markup = matches!(ext.as_str(), "svg" | "html" | "htm") || (ext == "xml" && !is_manifest);
    let is_env = is_dot_env_or_vars_file(fname)
        || matches!(
            fname_low.as_str(),
            ".nvmrc" | ".python-version" | ".node-version" | ".ruby-version" | ".tool-versions"
        );
    match scope {
        "manifest" => is_manifest,
        "dockerfile" => is_dockerfile,
        "workflow" => is_workflow_target,
        "iac" => is_iac,
        "wrangler" => is_wrangler,
        "code" => is_code,
        "markup" => is_markup,
        "env" => is_env,
        "any_code_and_config" => {
            is_manifest
                || is_dockerfile
                || is_workflow_target
                || is_iac
                || is_wrangler
                || is_code
                || is_markup
                || is_env
        }
        _ => false,
    }
}

fn normalize_pkg(name: &str) -> String {
    let trimmed = name.trim().to_ascii_lowercase();
    let mut out = String::with_capacity(trimmed.len());
    let mut prev_dash = false;
    for ch in trimmed.chars() {
        if matches!(ch, '-' | '_' | '.') {
            if !prev_dash && !out.is_empty() {
                out.push('-');
                prev_dash = true;
            }
        } else {
            out.push(ch);
            prev_dash = false;
        }
    }
    while out.ends_with('-') {
        out.pop();
    }
    out
}

#[derive(Debug, Clone)]
struct DepEntry {
    pkg: String,
    version: String,
    op: String,
    line: usize,
}

#[derive(Debug, Clone)]
struct ParsedManifestRule {
    pkg: String,
    ver: String,
    requires_caret: bool,
    is_prefix: bool,
    is_colon_fb: bool,
}

fn parse_manifest_rule_needle(rule_id: &str, needle: &str) -> Option<ParsedManifestRule> {
    let is_eol = rule_id.starts_with("SC-EOL-") || rule_id.starts_with("SC-LIVE-EOL-");
    let n = needle.trim().to_ascii_lowercase();
    if let Some((pkg, ver)) = n.split_once("==") {
        return Some(ParsedManifestRule {
            pkg: normalize_pkg(pkg),
            ver: ver.trim().trim_start_matches('v').to_string(),
            requires_caret: false,
            is_prefix: is_eol,
            is_colon_fb: false,
        });
    }
    if let Some((pkg, ver)) = n.split_once("\": \"") {
        let p = pkg.trim().trim_matches('"');
        let v_raw = ver.trim().trim_matches('"');
        let req_caret = v_raw.starts_with('^');
        let v = v_raw
            .trim_start_matches(['^', '~', '='])
            .trim_end_matches('.')
            .trim_start_matches('v');
        return Some(ParsedManifestRule {
            pkg: normalize_pkg(p),
            ver: v.to_string(),
            requires_caret: req_caret,
            is_prefix: is_eol,
            is_colon_fb: false,
        });
    }
    if let Some((pkg, ver)) = n.split_once(" = \"") {
        return Some(ParsedManifestRule {
            pkg: normalize_pkg(pkg),
            ver: ver.trim().trim_matches('"').trim_start_matches('v').to_string(),
            requires_caret: false,
            is_prefix: is_eol,
            is_colon_fb: false,
        });
    }
    if n.ends_with(')') {
        if let Some((pkg, ver)) = n.split_once(" (") {
            let v = ver.strip_suffix(')').unwrap_or(ver).trim().trim_start_matches('v');
            return Some(ParsedManifestRule {
                pkg: normalize_pkg(pkg),
                ver: v.to_string(),
                requires_caret: false,
                is_prefix: is_eol,
                is_colon_fb: false,
            });
        }
    }
    if n.contains('/') {
        if let Some((pkg, ver)) = n.rsplit_once(" v") {
            return Some(ParsedManifestRule {
                pkg: pkg.trim().to_string(),
                ver: ver.trim().trim_start_matches('v').to_string(),
                requires_caret: false,
                is_prefix: is_eol,
                is_colon_fb: false,
            });
        }
    }
    if n.contains(':') && !n.starts_with("http:") && !n.starts_with("https:") {
        if let Some((pkg, ver)) = n.rsplit_once(':') {
            let p = pkg.trim();
            let v = ver.trim().trim_start_matches('v');
            if !p.is_empty() && !v.is_empty() {
                return Some(ParsedManifestRule {
                    pkg: normalize_pkg(p),
                    ver: v.to_string(),
                    requires_caret: false,
                    is_prefix: is_eol,
                    is_colon_fb: true,
                });
            }
        }
    }
    None
}

fn is_pin_op_match(op: &str) -> bool {
    matches!(
        op,
        "" | "=" | "==" | "===" | "~=" | "^" | "~" | "~>" | "<="
    )
}

fn dep_matches_pin(dep: &DepEntry, rule: &ParsedManifestRule) -> bool {
    if !is_pin_op_match(&dep.op) {
        return false;
    }
    if dep.pkg != rule.pkg {
        return false;
    }
    if rule.requires_caret && dep.op != "^" {
        return false;
    }
    if rule.is_prefix {
        dep.version == rule.ver || dep.version.starts_with(&format!("{}.", rule.ver))
    } else {
        dep.version == rule.ver
    }
}

fn split_version_op(raw_spec: &str) -> (&'static str, String) {
    let mut s = raw_spec.trim();
    if let Some(rest) = s.strip_prefix("npm:") {
        if let Some(at) = rest.rfind('@') {
            if at > 0 {
                s = rest[at + 1..].trim();
            }
        }
    }
    for op in [
        "===", "==", "~=", ">=", "<=", "!=", "~>", "^", "~", "=", ">", "<",
    ] {
        if let Some(rest) = s.strip_prefix(op) {
            return (op, rest.trim().trim_start_matches(['v', 'V']).to_string());
        }
    }
    ("", s.trim_start_matches(['v', 'V']).to_string())
}

fn strip_hash_comment_outside_quotes(line: &str) -> &str {
    let bytes = line.as_bytes();
    let mut in_q: Option<u8> = None;
    let mut esc = false;
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if let Some(q) = in_q {
            if esc {
                esc = false;
            } else if b == b'\\' && q == b'"' {
                esc = true;
            } else if b == q {
                in_q = None;
            }
        } else if b == b'\'' || b == b'"' {
            in_q = Some(b);
        } else if b == b'#' {
            return &line[..i];
        }
        i += 1;
    }
    line
}

fn extract_quoted_strings(s: &str) -> Vec<String> {
    let bytes = s.as_bytes();
    let mut out = Vec::new();
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'"' || b == b'\'' {
            let quote = b;
            i += 1;
            let start = i;
            while i < bytes.len() && bytes[i] != quote {
                i += 1;
            }
            if i < bytes.len() {
                out.push(s[start..i].to_string());
                i += 1;
            }
        } else {
            i += 1;
        }
    }
    out
}

fn extract_first_quoted_value(s: &str) -> Option<String> {
    let trimmed = s.trim_start();
    if let Some(rest) = trimmed.strip_prefix("\"\"\"") {
        let end = rest.find("\"\"\"")?;
        return Some(rest[..end].to_string());
    }
    if let Some(rest) = trimmed.strip_prefix("'''") {
        let end = rest.find("'''")?;
        return Some(rest[..end].to_string());
    }
    let first = trimmed.as_bytes().first().copied()?;
    if first != b'"' && first != b'\'' {
        return None;
    }
    let rest = &trimmed[1..];
    let end = rest.find(first as char)?;
    Some(rest[..end].to_string())
}

fn extract_inline_toml_field(buf: &str, field: &str) -> Option<String> {
    let bytes = buf.as_bytes();
    let fb = field.as_bytes();
    let mut pos = 0usize;
    while let Some(rel) = buf[pos..].find(field) {
        let start = pos + rel;
        let prev_ok = start == 0
            || !(bytes[start - 1].is_ascii_alphanumeric() || bytes[start - 1] == b'_');
        let after = start + fb.len();
        let next_ok = after >= bytes.len()
            || !(bytes[after].is_ascii_alphanumeric() || bytes[after] == b'_');
        if prev_ok && next_ok {
            let rest = buf[after..].trim_start();
            if let Some(after_eq) = rest.strip_prefix('=') {
                if let Some(val) = extract_first_quoted_value(after_eq) {
                    return Some(val);
                }
            }
        }
        pos = start + fb.len();
    }
    None
}

fn extract_key_quoted_eq(code: &str, key: &str) -> Option<String> {
    let trimmed = code.trim_start();
    let rest = trimmed.strip_prefix(key)?;
    if let Some(first) = rest.as_bytes().first() {
        if first.is_ascii_alphanumeric() || *first == b'_' || *first == b'-' {
            return None;
        }
    }
    let after_eq = rest.trim_start().strip_prefix('=')?;
    extract_first_quoted_value(after_eq)
}

fn parse_pep508_spec(raw: &str, line: usize, deps: &mut Vec<DepEntry>) -> io::Result<()> {
    if raw.len() > MAX_MANIFEST_SPEC_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("Manifest dependency spec exceeds {MAX_MANIFEST_SPEC_BYTES} bytes"),
        ));
    }
    let no_cmt = strip_hash_comment_outside_quotes(raw);
    let s = no_cmt.split(';').next().unwrap_or("").trim();
    if s.is_empty()
        || s.starts_with('-')
        || s.starts_with("git+")
        || s.starts_with("http://")
        || s.starts_with("https://")
    {
        return Ok(());
    }
    let bytes = s.as_bytes();
    if !bytes[0].is_ascii_alphanumeric() {
        return Ok(());
    }
    let mut i = 0usize;
    while i < bytes.len()
        && (bytes[i].is_ascii_alphanumeric() || matches!(bytes[i], b'.' | b'_' | b'-'))
    {
        if i >= MAX_PKG_NAME_BYTES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("Manifest package name exceeds limit ({MAX_PKG_NAME_BYTES} bytes)"),
            ));
        }
        i += 1;
    }
    let raw_pkg_slice = &s[..i];
    if i < bytes.len() && bytes[i] == b'[' {
        if let Some(close_rel) = s[i..].find(']') {
            i += close_rel + 1;
        } else {
            return Ok(());
        }
    }
    let mut rest = s[i..].trim();
    if let Some(inner) = rest.strip_prefix('(').and_then(|r| r.strip_suffix(')')) {
        rest = inner.trim();
    }
    if rest.is_empty() {
        return Ok(());
    }
    let pkg = normalize_pkg_bounded(raw_pkg_slice)?;
    let mut clause_count = 0usize;
    for clause in rest.split(',') {
        clause_count += 1;
        if clause_count > MAX_VERSION_CLAUSES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("Manifest version clause count exceeds limit ({MAX_VERSION_CLAUSES})"),
            ));
        }
        let c = clause.trim();
        if c.is_empty() {
            continue;
        }
        let mut op = "";
        let mut v_part = c;
        for cand in ["===", "==", "~=", "<=", ">=", "!=", ">", "<", "="] {
            if let Some(after) = c.strip_prefix(cand) {
                op = cand;
                v_part = after.trim_start();
                break;
            }
        }
        let vb = v_part.as_bytes();
        let mut vi = 0usize;
        while vi < vb.len()
            && (vb[vi].is_ascii_alphanumeric()
                || matches!(vb[vi], b'.' | b'_' | b'+' | b'!' | b'-'))
        {
            if vi >= MAX_DEP_VERSION_BYTES {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("Manifest dependency version exceeds limit ({MAX_DEP_VERSION_BYTES} bytes)"),
                ));
            }
            vi += 1;
        }
        if vi == 0 {
            continue;
        }
        if matches!(op, "!=" | ">" | "<" | ">=") {
            continue;
        }
        let ver_slice = v_part[..vi].trim_start_matches(['v', 'V']);
        push_dep_bounded(deps, &pkg, ver_slice, op, line)?;
    }
    Ok(())
}

#[derive(Debug)]
enum LineJsonVal {
    Other,
    Str(String),
    Arr(Vec<(LineJsonVal, usize)>),
    Obj(Vec<(String, usize, LineJsonVal, usize)>),
}

struct LineJsonParser<'a> {
    bytes: &'a [u8],
    pos: usize,
    line: usize,
    depth: usize,
    nodes: usize,
}

impl<'a> LineJsonParser<'a> {
    fn new(src: &'a str) -> Self {
        Self {
            bytes: src.as_bytes(),
            pos: 0,
            line: 1,
            depth: 0,
            nodes: 0,
        }
    }

    fn skip_ws(&mut self) {
        while self.pos < self.bytes.len() {
            match self.bytes[self.pos] {
                b' ' | b'\t' => self.pos += 1,
                b'\r' => {
                    self.line += 1;
                    if self.pos + 1 < self.bytes.len() && self.bytes[self.pos + 1] == b'\n' {
                        self.pos += 2;
                    } else {
                        self.pos += 1;
                    }
                }
                b'\n' => {
                    self.line += 1;
                    self.pos += 1;
                }
                _ => break,
            }
        }
    }

    fn parse_str(&mut self) -> Result<String, ()> {
        if self.pos >= self.bytes.len() || self.bytes[self.pos] != b'"' {
            return Err(());
        }
        self.pos += 1;
        let mut out = String::new();
        let mut plain_start = self.pos;
        while self.pos < self.bytes.len() {
            let b = self.bytes[self.pos];
            if b == b'"' {
                out.push_str(&String::from_utf8_lossy(&self.bytes[plain_start..self.pos]));
                self.pos += 1;
                return Ok(out);
            }
            if b == b'\\' {
                out.push_str(&String::from_utf8_lossy(&self.bytes[plain_start..self.pos]));
                self.pos += 1;
                if self.pos >= self.bytes.len() {
                    return Err(());
                }
                let esc = self.bytes[self.pos];
                self.pos += 1;
                match esc {
                    b'"' => out.push('"'),
                    b'\\' => out.push('\\'),
                    b'/' => out.push('/'),
                    b'b' => out.push('\u{0008}'),
                    b'f' => out.push('\u{000c}'),
                    b'n' => out.push('\n'),
                    b'r' => out.push('\r'),
                    b't' => out.push('\t'),
                    b'u' if self.pos + 4 <= self.bytes.len() => {
                        let hx = std::str::from_utf8(&self.bytes[self.pos..self.pos + 4])
                            .map_err(|_| ())?;
                        let cp = u32::from_str_radix(hx, 16).map_err(|_| ())?;
                        self.pos += 4;
                        if (0xD800..=0xDBFF).contains(&cp) {
                            if self.pos + 6 > self.bytes.len()
                                || self.bytes[self.pos] != b'\\'
                                || self.bytes[self.pos + 1] != b'u'
                            {
                                return Err(());
                            }
                            let lhx = std::str::from_utf8(&self.bytes[self.pos + 2..self.pos + 6])
                                .map_err(|_| ())?;
                            let low = u32::from_str_radix(lhx, 16).map_err(|_| ())?;
                            if !(0xDC00..=0xDFFF).contains(&low) {
                                return Err(());
                            }
                            self.pos += 6;
                            let full = 0x10000 + (((cp - 0xD800) << 10) | (low - 0xDC00));
                            let ch = char::from_u32(full).ok_or(())?;
                            out.push(ch);
                        } else if (0xDC00..=0xDFFF).contains(&cp) {
                            return Err(());
                        } else {
                            let ch = char::from_u32(cp).ok_or(())?;
                            out.push(ch);
                        }
                    }
                    _ => return Err(()),
                }
                plain_start = self.pos;
            } else if b < 0x20 {
                return Err(());
            } else {
                self.pos += 1;
            }
        }
        Err(())
    }

    fn parse_root(&mut self) -> Result<(LineJsonVal, usize), ()> {
        self.skip_ws();
        let res = self.parse_value()?;
        self.skip_ws();
        if self.pos < self.bytes.len() {
            return Err(());
        }
        Ok(res)
    }

    fn parse_value(&mut self) -> Result<(LineJsonVal, usize), ()> {
        self.skip_ws();
        if self.pos >= self.bytes.len() {
            return Err(());
        }
        self.nodes += 1;
        if self.nodes > MAX_JSON_NODES {
            return Err(());
        }
        let ln = self.line;
        match self.bytes[self.pos] {
            b'{' => {
                if self.depth >= MAX_JSON_DEPTH {
                    return Err(());
                }
                self.depth += 1;
                self.pos += 1;
                let mut items = Vec::new();
                self.skip_ws();
                if self.pos < self.bytes.len() && self.bytes[self.pos] == b'}' {
                    self.pos += 1;
                    self.depth -= 1;
                    return Ok((LineJsonVal::Obj(items), ln));
                }
                loop {
                    self.skip_ws();
                    if self.pos >= self.bytes.len() || self.bytes[self.pos] != b'"' {
                        return Err(());
                    }
                    let kline = self.line;
                    let key = self.parse_str()?;
                    self.skip_ws();
                    if self.pos >= self.bytes.len() || self.bytes[self.pos] != b':' {
                        return Err(());
                    }
                    self.pos += 1;
                    let (val, vline) = self.parse_value()?;
                    items.push((key, kline, val, vline));
                    self.skip_ws();
                    if self.pos >= self.bytes.len() {
                        return Err(());
                    }
                    match self.bytes[self.pos] {
                        b',' => self.pos += 1,
                        b'}' => {
                            self.pos += 1;
                            self.depth -= 1;
                            return Ok((LineJsonVal::Obj(items), ln));
                        }
                        _ => return Err(()),
                    }
                }
            }
            b'[' => {
                if self.depth >= MAX_JSON_DEPTH {
                    return Err(());
                }
                self.depth += 1;
                self.pos += 1;
                let mut arr = Vec::new();
                self.skip_ws();
                if self.pos < self.bytes.len() && self.bytes[self.pos] == b']' {
                    self.pos += 1;
                    self.depth -= 1;
                    return Ok((LineJsonVal::Arr(arr), ln));
                }
                loop {
                    let item = self.parse_value()?;
                    arr.push(item);
                    self.skip_ws();
                    if self.pos >= self.bytes.len() {
                        return Err(());
                    }
                    match self.bytes[self.pos] {
                        b',' => self.pos += 1,
                        b']' => {
                            self.pos += 1;
                            self.depth -= 1;
                            return Ok((LineJsonVal::Arr(arr), ln));
                        }
                        _ => return Err(()),
                    }
                }
            }
            b'"' => Ok((LineJsonVal::Str(self.parse_str()?), ln)),
            b't' if self.bytes[self.pos..].starts_with(b"true") => {
                self.pos += 4;
                Ok((LineJsonVal::Other, ln))
            }
            b'f' if self.bytes[self.pos..].starts_with(b"false") => {
                self.pos += 5;
                Ok((LineJsonVal::Other, ln))
            }
            b'n' if self.bytes[self.pos..].starts_with(b"null") => {
                self.pos += 4;
                Ok((LineJsonVal::Other, ln))
            }
            b'-' | b'0'..=b'9' => {
                if self.bytes[self.pos] == b'-' {
                    self.pos += 1;
                    if self.pos >= self.bytes.len() {
                        return Err(());
                    }
                }
                match self.bytes[self.pos] {
                    b'0' => {
                        self.pos += 1;
                        if self.pos < self.bytes.len() && self.bytes[self.pos].is_ascii_digit() {
                            return Err(());
                        }
                    }
                    b'1'..=b'9' => {
                        while self.pos < self.bytes.len() && self.bytes[self.pos].is_ascii_digit() {
                            self.pos += 1;
                        }
                    }
                    _ => return Err(()),
                }
                if self.pos < self.bytes.len() && self.bytes[self.pos] == b'.' {
                    self.pos += 1;
                    let mut fdig = false;
                    while self.pos < self.bytes.len() && self.bytes[self.pos].is_ascii_digit() {
                        fdig = true;
                        self.pos += 1;
                    }
                    if !fdig {
                        return Err(());
                    }
                }
                if self.pos < self.bytes.len() && matches!(self.bytes[self.pos], b'e' | b'E') {
                    self.pos += 1;
                    if self.pos < self.bytes.len() && matches!(self.bytes[self.pos], b'+' | b'-') {
                        self.pos += 1;
                    }
                    let mut edig = false;
                    while self.pos < self.bytes.len() && self.bytes[self.pos].is_ascii_digit() {
                        edig = true;
                        self.pos += 1;
                    }
                    if !edig {
                        return Err(());
                    }
                }
                Ok((LineJsonVal::Other, ln))
            }
            _ => Err(()),
        }
    }
}

fn add_npm_dep(raw_pkg: &str, raw_spec: &str, line: usize, deps: &mut Vec<DepEntry>) -> io::Result<()> {
    if raw_pkg.trim().len() > MAX_MANIFEST_SPEC_BYTES || raw_spec.trim().len() > MAX_MANIFEST_SPEC_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("Manifest entry exceeds {MAX_MANIFEST_SPEC_BYTES} bytes"),
        ));
    }
    let mut pkg = raw_pkg;
    let mut spec = raw_spec.trim();
    if let Some(rest) = spec.strip_prefix("npm:") {
        if let Some(at) = rest.rfind('@') {
            if at > 0 {
                pkg = &rest[..at];
                spec = &rest[at + 1..];
            }
        }
    }
    if pkg.is_empty() || spec.is_empty() {
        return Ok(());
    }
    let norm_pkg = normalize_pkg_bounded(pkg)?;
    for alt in spec.split("||") {
        let (op, ver) = split_version_op(alt.trim());
        let ver_clean = ver
            .split_whitespace()
            .next()
            .unwrap_or("")
            .split(',')
            .next()
            .unwrap_or("")
            .trim();
        if !ver_clean.is_empty() {
            push_dep_bounded(deps, &norm_pkg, ver_clean, op, line)?;
        }
    }
    Ok(())
}

fn walk_json_dep_map(items: &[(String, usize, LineJsonVal, usize)], deps: &mut Vec<DepEntry>) -> io::Result<()> {
    for (k, kline, v, _) in items {
        match v {
            LineJsonVal::Str(s) => add_npm_dep(k, s, *kline, deps)?,
            LineJsonVal::Obj(nested) => walk_json_dep_map(nested, deps)?,
            _ => {}
        }
    }
    Ok(())
}

fn walk_lock_v1_deps(items: &[(String, usize, LineJsonVal, usize)], deps: &mut Vec<DepEntry>) -> io::Result<()> {
    for (k, _, v, _) in items {
        if let LineJsonVal::Obj(sub) = v {
            for (sk, sline, sv, _) in sub {
                if sk == "version" {
                    if let LineJsonVal::Str(s) = sv {
                        add_npm_dep(k, s, *sline, deps)?;
                    }
                } else if sk == "dependencies" {
                    if let LineJsonVal::Obj(nested) = sv {
                        walk_lock_v1_deps(nested, deps)?;
                    }
                }
            }
        }
    }
    Ok(())
}

fn is_json_dep_key(kl: &str) -> bool {
    matches!(
        kl,
        "dependencies"
            | "devdependencies"
            | "peerdependencies"
            | "optionaldependencies"
            | "overrides"
            | "resolutions"
            | "require"
            | "require-dev"
    )
}

fn extract_json_deps(fname_low: &str, text: &str) -> io::Result<Vec<DepEntry>> {
    let mut deps = Vec::new();
    let (root, _) = LineJsonParser::new(text).parse_root().map_err(|()| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("Malformed or overly complex JSON manifest: {}", sanitize_log_field(fname_low)),
        )
    })?;
    let root_items = match root {
        LineJsonVal::Obj(items) => items,
        _ => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("JSON manifest root must be an object: {}", sanitize_log_field(fname_low)),
            ));
        }
    };
    for (k, _, v, _) in &root_items {
        let kl = k.to_ascii_lowercase();
        if fname_low == "package-lock.json" && kl == "packages" {
            if let LineJsonVal::Obj(pkgs) = v {
                for (pk, _, pv, _) in pkgs {
                    if let LineJsonVal::Obj(pitems) = pv {
                        if pk.is_empty() {
                            for (rk, _, rv, _) in pitems {
                                if is_json_dep_key(&rk.to_ascii_lowercase()) {
                                    if let LineJsonVal::Obj(dm) = rv {
                                        walk_json_dep_map(dm, &mut deps)?;
                                    }
                                }
                            }
                        } else {
                            let pkg_name = pk.rsplit("node_modules/").next().unwrap_or(pk);
                            for (rk, rline, rv, _) in pitems {
                                if rk == "version" {
                                    if let LineJsonVal::Str(s) = rv {
                                        add_npm_dep(pkg_name, s, *rline, &mut deps)?;
                                    }
                                }
                            }
                        }
                    }
                }
            }
        } else if fname_low == "package-lock.json" && kl == "dependencies" {
            if let LineJsonVal::Obj(dm) = v {
                walk_lock_v1_deps(dm, &mut deps)?;
            }
        } else if fname_low == "pipfile.lock" && matches!(kl.as_str(), "default" | "develop") {
            if let LineJsonVal::Obj(pkgs) = v {
                for (pk, _, pv, _) in pkgs {
                    if let LineJsonVal::Obj(pitems) = pv {
                        for (rk, rline, rv, _) in pitems {
                            if rk == "version" {
                                if let LineJsonVal::Str(s) = rv {
                                    add_npm_dep(pk, s, *rline, &mut deps)?;
                                }
                            }
                        }
                    }
                }
            }
        } else if fname_low == "composer.lock"
            && matches!(kl.as_str(), "packages" | "packages-dev")
        {
            if let LineJsonVal::Arr(elems) = v {
                for (elem, _) in elems {
                    if let LineJsonVal::Obj(eitems) = elem {
                        let mut nm = "";
                        let mut vr = "";
                        let mut vline = 1usize;
                        for (ek, eline, ev, _) in eitems {
                            if ek == "name" {
                                if let LineJsonVal::Str(s) = ev {
                                    nm = s.as_str();
                                }
                            } else if ek == "version" {
                                if let LineJsonVal::Str(s) = ev {
                                    vr = s.as_str();
                                    vline = *eline;
                                }
                            }
                        }
                        if !nm.is_empty() && !vr.is_empty() {
                            add_npm_dep(nm, vr, vline, &mut deps)?;
                        }
                    }
                }
            }
        } else if is_json_dep_key(&kl) {
            if let LineJsonVal::Obj(dm) = v {
                walk_json_dep_map(dm, &mut deps)?;
            }
        }
    }
    if deps.len() > MAX_MANIFEST_DEPS {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("Manifest dependency count exceeds limit ({MAX_MANIFEST_DEPS})"),
        ));
    }
    Ok(deps)
}

fn match_toml_dep_subsection(section: &str) -> Option<&str> {
    let rest = section
        .strip_prefix("workspace.")
        .or_else(|| section.strip_prefix("tool.poetry."))
        .unwrap_or(section);
    let after = rest
        .strip_prefix("dev-dependencies.")
        .or_else(|| rest.strip_prefix("build-dependencies."))
        .or_else(|| rest.strip_prefix("dependencies."))?;
    if !after.is_empty()
        && after.len() <= MAX_PKG_NAME_BYTES
        && after
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'))
    {
        Some(after)
    } else {
        None
    }
}

fn unquoted_delim_delta(s: &str, open_ch: u8, close_ch: u8) -> isize {
    let b = s.as_bytes();
    let mut i = 0usize;
    let mut in_sq = false;
    let mut in_dq = false;
    let mut esc = false;
    let mut delta = 0isize;
    while i < b.len() {
        let c = b[i];
        if in_sq {
            if c == b'\'' {
                in_sq = false;
            }
        } else if in_dq {
            if esc {
                esc = false;
            } else if c == b'\\' {
                esc = true;
            } else if c == b'"' {
                in_dq = false;
            }
        } else if c == b'\'' {
            in_sq = true;
        } else if c == b'"' {
            in_dq = true;
        } else if c == open_ch {
            delta += 1;
        } else if c == close_ch {
            delta -= 1;
        }
        i += 1;
    }
    delta
}

fn strip_xml_comments_line(raw: &str, in_cmt: &mut bool) -> String {
    let mut s = raw;
    if *in_cmt {
        if let Some(end_c) = s.find("-->") {
            s = &s[end_c + 3..];
            *in_cmt = false;
        } else {
            return String::new();
        }
    }
    let mut cleaned = String::with_capacity(s.len());
    let mut rem = s;
    while let Some(st_c) = rem.find("<!--") {
        cleaned.push_str(&rem[..st_c]);
        let after = &rem[st_c + 4..];
        if let Some(end_c) = after.find("-->") {
            rem = &after[end_c + 3..];
        } else {
            *in_cmt = true;
            rem = "";
            break;
        }
    }
    cleaned.push_str(rem);
    cleaned
}

fn extract_toml_deps(fname_low: &str, text: &str) -> io::Result<Vec<DepEntry>> {
    let mut deps = Vec::new();
    let mut section = String::new();
    let mut lock_pkg = String::new();
    let mut in_pep621_list = false;
    let mut pep_depth = 0isize;
    let mut in_inline_key = String::new();
    let mut in_inline_pkg = String::new();
    let mut in_inline_line = 1usize;
    let mut in_inline_buf = String::new();
    let mut inline_depth = 0isize;

    let flush_inline = |key: &mut String,
                        pkg: &mut String,
                        buf: &mut String,
                        line: usize,
                        out: &mut Vec<DepEntry>| -> io::Result<()> {
        if key.is_empty() {
            return Ok(());
        }
        if let Some(ver_raw) = extract_inline_toml_field(buf, "version") {
            let pkg_name = extract_inline_toml_field(buf, "package")
                .unwrap_or_else(|| pkg.clone());
            let (op, ver) = split_version_op(&ver_raw);
            if !ver.is_empty() && !matches!(op, "!=" | ">" | "<" | ">=") {
                let norm_pn = normalize_pkg_bounded(&pkg_name)?;
                push_dep_bounded(out, &norm_pn, &ver, op, line)?;
            }
        }
        key.clear();
        pkg.clear();
        buf.clear();
        Ok(())
    };

    for (i, raw_line) in split_universal_lines_bounded(text, MAX_FILE_LINES)?.iter().enumerate() {
        let idx = i + 1;
        let code = strip_hash_comment_outside_quotes(raw_line).trim();
        if code.is_empty() {
            continue;
        }
        if !in_inline_key.is_empty() {
            if in_inline_buf.len() + 1 + code.len() > MAX_XML_BUF_BYTES {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("TOML inline table exceeds {MAX_XML_BUF_BYTES} bytes in {}", sanitize_log_field(fname_low)),
                ));
            }
            in_inline_buf.push(' ');
            in_inline_buf.push_str(code);
            inline_depth += unquoted_delim_delta(code, b'{', b'}');
            if inline_depth <= 0 {
                flush_inline(
                    &mut in_inline_key,
                    &mut in_inline_pkg,
                    &mut in_inline_buf,
                    in_inline_line,
                    &mut deps,
                )?;
                inline_depth = 0;
            }
            continue;
        }
        if in_pep621_list {
            for item in extract_quoted_strings(code) {
                parse_pep508_spec(&item, idx, &mut deps)?;
            }
            pep_depth += unquoted_delim_delta(code, b'[', b']');
            if pep_depth <= 0 {
                in_pep621_list = false;
                pep_depth = 0;
            }
            continue;
        }
        if code.starts_with('[') && code.ends_with(']') {
            if matches!(fname_low, "cargo.lock" | "poetry.lock" | "uv.lock")
                && code == "[[package]]"
            {
                section = "[[package]]".to_string();
                lock_pkg.clear();
            } else {
                section = code.trim_matches(['[', ']']).trim().to_ascii_lowercase();
            }
            continue;
        }
        if section == "[[package]]" {
            if let Some(nm) = extract_key_quoted_eq(code, "name") {
                if nm.trim().len() > MAX_PKG_NAME_BYTES {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!("Manifest package name exceeds limit ({MAX_PKG_NAME_BYTES} bytes)"),
                    ));
                }
                lock_pkg = nm;
            }
            if let Some(vm) = extract_key_quoted_eq(code, "version") {
                if !lock_pkg.is_empty() {
                    let norm_lp = normalize_pkg_bounded(&lock_pkg)?;
                    push_dep_bounded(&mut deps, &norm_lp, vm.trim_start_matches(['v', 'V']), "==", idx)?;
                    lock_pkg.clear();
                }
            }
            continue;
        }
        if let Some(sec_pkg) = match_toml_dep_subsection(&section) {
            if let Some(vm) = extract_key_quoted_eq(code, "version") {
                let (op, ver) = split_version_op(&vm);
                if !ver.is_empty() && !matches!(op, "!=" | ">" | "<" | ">=") {
                    let norm_sp = normalize_pkg_bounded(sec_pkg)?;
                    push_dep_bounded(&mut deps, &norm_sp, &ver, op, idx)?;
                }
            }
            continue;
        }
        if section == "project"
            || section == "project.optional-dependencies"
            || section == "dependency-groups"
        {
            if let Some((lhs, rhs)) = code.split_once('=') {
                if rhs.contains('[') {
                    if section != "project" || lhs.trim().eq_ignore_ascii_case("dependencies") {
                        for item in extract_quoted_strings(rhs) {
                            parse_pep508_spec(&item, idx, &mut deps)?;
                        }
                        let dlt = unquoted_delim_delta(rhs, b'[', b']');
                        if dlt > 0 {
                            in_pep621_list = true;
                            pep_depth = dlt;
                        }
                    }
                    continue;
                }
            }
        }
        let is_dep_sec = matches!(
            section.as_str(),
            "dependencies"
                | "dev-dependencies"
                | "build-dependencies"
                | "workspace.dependencies"
                | "packages"
                | "dev-packages"
                | "project.optional-dependencies"
                | "dependency-groups"
        ) || section.ends_with(".dependencies")
            || section.ends_with(".dev-dependencies")
            || section.ends_with(".build-dependencies");
        if is_dep_sec {
            if let Some((lhs, rhs)) = code.split_once('=') {
                let lhs_clean = lhs.trim().trim_matches(['"', '\'']);
                let pkg = lhs_clean.strip_suffix(".version").unwrap_or(lhs_clean);
                let rhs_s = rhs.trim();
                if rhs_s.starts_with('{') {
                    if pkg.len() > MAX_PKG_NAME_BYTES || rhs_s.len() > MAX_XML_BUF_BYTES {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            format!("TOML inline dependency entry exceeds limit in {}", sanitize_log_field(fname_low)),
                        ));
                    }
                    in_inline_key = pkg.to_string();
                    in_inline_pkg = pkg.to_string();
                    in_inline_line = idx;
                    in_inline_buf = rhs_s.to_string();
                    inline_depth = unquoted_delim_delta(rhs_s, b'{', b'}');
                    if inline_depth <= 0 {
                        flush_inline(
                            &mut in_inline_key,
                            &mut in_inline_pkg,
                            &mut in_inline_buf,
                            in_inline_line,
                            &mut deps,
                        )?;
                        inline_depth = 0;
                    }
                } else if let Some(val) = extract_first_quoted_value(rhs_s) {
                    if val.len() > MAX_MANIFEST_SPEC_BYTES {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            format!("Manifest dependency spec exceeds {MAX_MANIFEST_SPEC_BYTES} bytes"),
                        ));
                    }
                    let (op, ver) = split_version_op(&val);
                    if !ver.is_empty() && !matches!(op, "!=" | ">" | "<" | ">=") {
                        let norm_p = normalize_pkg_bounded(pkg)?;
                        push_dep_bounded(&mut deps, &norm_p, &ver, op, idx)?;
                    }
                }
            }
        }
    }
    if in_pep621_list || !in_inline_key.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("Unclosed TOML delimiter at EOF in {}", sanitize_log_field(fname_low)),
        ));
    }
    if deps.len() > MAX_MANIFEST_DEPS {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("Manifest dependency count exceeds limit ({MAX_MANIFEST_DEPS})"),
        ));
    }
    Ok(deps)
}

fn match_gem_line(code: &str) -> Option<(String, String)> {
    let rest = code.strip_prefix("gem")?;
    if !rest.starts_with(char::is_whitespace) {
        return None;
    }
    let q1 = rest.trim_start();
    let pkg = extract_first_quoted_value(q1)?;
    let q1_byte = q1.as_bytes()[0] as char;
    let after_q1 = q1[1..].find(q1_byte)?;
    let after_comma = q1[1 + after_q1 + 1..].trim_start().strip_prefix(',')?;
    let ver = extract_first_quoted_value(after_comma)?;
    Some((pkg, ver))
}

fn match_gemlock_line(raw: &str) -> Option<(String, String)> {
    let rest = raw.strip_prefix("    ")?;
    if rest.starts_with(' ') || rest.starts_with('\t') {
        return None;
    }
    let bytes = rest.as_bytes();
    let mut i = 0usize;
    while i < bytes.len()
        && (bytes[i].is_ascii_alphanumeric() || matches!(bytes[i], b'_' | b'.' | b'-'))
    {
        i += 1;
    }
    if i == 0 {
        return None;
    }
    let pkg = &rest[..i];
    let after = rest[i..].trim_start();
    let inner = after.strip_prefix('(')?;
    let end = inner.find(')')?;
    let ver = inner[..end].trim();
    if ver.is_empty() {
        return None;
    }
    Some((pkg.to_string(), ver.to_string()))
}

fn match_lock_version_line(s: &str) -> Option<String> {
    let rest = s.strip_prefix("version")?;
    let first = rest.as_bytes().first().copied()?;
    if !matches!(first, b':' | b' ' | b'\t') {
        return None;
    }
    let mut v = rest.trim_start_matches([':', ' ', '\t']);
    if let Some(stripped) = v.strip_prefix(['"', '\'']) {
        v = stripped;
    }
    let vb = v.as_bytes();
    if vb.is_empty() || !vb[0].is_ascii_digit() {
        return None;
    }
    let mut i = 0usize;
    while i < vb.len() && (vb[i].is_ascii_alphanumeric() || matches!(vb[i], b'.' | b'+' | b'-')) {
        i += 1;
    }
    if i == 0 {
        None
    } else {
        Some(v[..i].to_ascii_lowercase())
    }
}

fn strip_slash_comment_outside_quotes(line: &str) -> &str {
    let bytes = line.as_bytes();
    let mut in_q: Option<u8> = None;
    let mut esc = false;
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if let Some(q) = in_q {
            if esc {
                esc = false;
            } else if b == b'\\' {
                esc = true;
            } else if b == q {
                in_q = None;
            }
        } else if b == b'\'' || b == b'"' {
            in_q = Some(b);
        } else if b == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'/' {
            return &line[..i];
        }
        i += 1;
    }
    line
}

fn find_ci_ascii(hay: &str, needle_low: &str) -> Option<usize> {
    let nb = needle_low.as_bytes();
    if nb.is_empty() {
        return Some(0);
    }
    hay.as_bytes()
        .windows(nb.len())
        .position(|w| w.eq_ignore_ascii_case(nb))
}

fn extract_xml_element_text(s: &str, tag_low: &str) -> Option<String> {
    let open = format!("<{tag_low}>");
    let close = format!("</{tag_low}>");
    let st = find_ci_ascii(s, &open)? + open.len();
    let end = find_ci_ascii(&s[st..], &close)? + st;
    let val = s[st..end].trim();
    if val.is_empty() || val.contains('<') || val.chars().any(char::is_whitespace) {
        None
    } else {
        Some(val.to_string())
    }
}

fn extract_xml_attr(tag_txt: &str, attr_low: &str) -> Option<String> {
    let bytes = tag_txt.as_bytes();
    let ab = attr_low.as_bytes();
    let mut pos = 0usize;
    while pos + ab.len() <= bytes.len() {
        let rel = find_ci_ascii(&tag_txt[pos..], attr_low)?;
        let st = pos + rel;
        let prev_ok =
            st == 0 || !(bytes[st - 1].is_ascii_alphanumeric() || bytes[st - 1] == b'_');
        let after = st + ab.len();
        if prev_ok {
            let rest = tag_txt[after..].trim_start();
            if let Some(after_eq) = rest.strip_prefix('=') {
                if let Some(val) = extract_first_quoted_value(after_eq) {
                    return Some(val);
                }
            }
        }
        pos = st + ab.len();
    }
    None
}

fn extract_gradle_map_field(code: &str, field_low: &str) -> Option<String> {
    let bytes = code.as_bytes();
    let fb = field_low.as_bytes();
    let mut pos = 0usize;
    while pos + fb.len() <= bytes.len() {
        let rel = find_ci_ascii(&code[pos..], field_low)?;
        let st = pos + rel;
        let prev_ok =
            st == 0 || !(bytes[st - 1].is_ascii_alphanumeric() || bytes[st - 1] == b'_');
        let after = st + fb.len();
        if prev_ok {
            let rest = code[after..].trim_start();
            if let Some(after_sep) = rest.strip_prefix(':').or_else(|| rest.strip_prefix('=')) {
                if let Some(val) = extract_first_quoted_value(after_sep) {
                    return Some(val);
                }
            }
        }
        pos = st + fb.len();
    }
    None
}

fn extract_manifest_dependencies(fname_low: &str, ext_low: &str, text: &str) -> io::Result<Vec<DepEntry>> {
    if ext_low == "json"
        || matches!(
            fname_low,
            "package.json" | "package-lock.json" | "composer.json" | "composer.lock" | "pipfile.lock"
        )
    {
        return extract_json_deps(fname_low, text);
    }
    if ext_low == "toml"
        || matches!(
            fname_low,
            "pyproject.toml" | "cargo.toml" | "cargo.lock" | "poetry.lock" | "uv.lock" | "pipfile"
        )
    {
        return extract_toml_deps(fname_low, text);
    }
    let mut deps = Vec::new();
    let lines = split_universal_lines_bounded(text, MAX_FILE_LINES)?;
    if (fname_low.starts_with("requirements") && fname_low.ends_with(".txt"))
        || fname_low == "setup.cfg"
    {
        let mut buf = String::new();
        let mut buf_line = 1usize;
        let mut open_parens: i64 = 0;
        for (i, raw) in lines.iter().enumerate() {
            let idx = i + 1;
            let stripped = strip_hash_comment_outside_quotes(raw).trim();
            if stripped.is_empty() {
                if !buf.is_empty() {
                    parse_pep508_spec(&buf, buf_line, &mut deps)?;
                    buf.clear();
                    open_parens = 0;
                }
                continue;
            }
            if buf.is_empty() {
                buf_line = idx;
            }
            if buf.len() + stripped.len() + 1 > MAX_MANIFEST_SPEC_BYTES {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("Manifest dependency spec exceeds {MAX_MANIFEST_SPEC_BYTES} bytes in {}", sanitize_log_field(fname_low)),
                ));
            }
            if let Some(without_bs) = stripped.strip_suffix('\\') {
                for b in without_bs.bytes() {
                    if b == b'(' {
                        open_parens += 1;
                    } else if b == b')' {
                        open_parens -= 1;
                    }
                }
                buf.push_str(without_bs);
                buf.push(' ');
                continue;
            }
            for b in stripped.bytes() {
                if b == b'(' {
                    open_parens += 1;
                } else if b == b')' {
                    open_parens -= 1;
                }
            }
            buf.push_str(stripped);
            if open_parens > 0 {
                buf.push(' ');
                continue;
            }
            parse_pep508_spec(&buf, buf_line, &mut deps)?;
            buf.clear();
            open_parens = 0;
        }
        if !buf.is_empty() {
            parse_pep508_spec(&buf, buf_line, &mut deps)?;
        }
        return if deps.len() > MAX_MANIFEST_DEPS { Err(io::Error::new(io::ErrorKind::InvalidData, format!("Manifest dependency count exceeds limit ({MAX_MANIFEST_DEPS})"))) } else { Ok(deps) };
    }
    if fname_low == "setup.py" {
        for (i, raw) in lines.iter().enumerate() {
            let code = strip_hash_comment_outside_quotes(raw);
            for q in extract_quoted_strings(code) {
                let qs = q.trim();
                let first = qs.as_bytes().first().copied().unwrap_or(0);
                if !first.is_ascii_alphanumeric() {
                    continue;
                }
                if qs.contains("==") || qs.contains("~=") || qs.contains("<=") {
                    parse_pep508_spec(qs, i + 1, &mut deps)?;
                }
            }
        }
        return if deps.len() > MAX_MANIFEST_DEPS { Err(io::Error::new(io::ErrorKind::InvalidData, format!("Manifest dependency count exceeds limit ({MAX_MANIFEST_DEPS})"))) } else { Ok(deps) };
    }
    if fname_low == "pom.xml" {
        let mut in_dep = false;
        let mut artifact = String::new();
        let mut version = String::new();
        let mut vline = 1usize;
        let mut in_cmt = false;
        for (i, raw) in lines.iter().enumerate() {
            let idx = i + 1;
            let mut s = *raw;
            if in_cmt {
                if let Some(end_c) = s.find("-->") {
                    s = &s[end_c + 3..];
                    in_cmt = false;
                } else {
                    continue;
                }
            }
            let mut cleaned = String::with_capacity(s.len());
            let mut rem = s;
            while let Some(st_c) = rem.find("<!--") {
                cleaned.push_str(&rem[..st_c]);
                let after = &rem[st_c + 4..];
                if let Some(end_c) = after.find("-->") {
                    rem = &after[end_c + 3..];
                } else {
                    in_cmt = true;
                    rem = "";
                    break;
                }
            }
            cleaned.push_str(rem);
            let sl = cleaned.to_ascii_lowercase();
            if sl.contains("<dependency>") || sl.contains("<dependency ") {
                in_dep = true;
                artifact.clear();
                version.clear();
                vline = idx;
            }
            if in_dep {
                if let Some(a) = extract_xml_element_text(&cleaned, "artifactid") {
                    artifact = a;
                }
                if let Some(v) = extract_xml_element_text(&cleaned, "version") {
                    version = v;
                    vline = idx;
                }
                if sl.contains("</dependency>") {
                    if !artifact.is_empty() && !version.is_empty() && !version.starts_with('$') {
                        push_dep_bounded(&mut deps, &normalize_pkg_bounded(&artifact)?, version.trim_start_matches(['v', 'V']), "==", vline)?;
                    }
                    in_dep = false;
                    artifact.clear();
                    version.clear();
                }
            }
        }
        if in_cmt {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("Unclosed XML comment at EOF in {}", sanitize_log_field(fname_low)),
            ));
        }
        return Ok(deps);
    }
    if matches!(fname_low, "build.gradle" | "build.gradle.kts") {
        for (i, raw) in lines.iter().enumerate() {
            let idx = i + 1;
            let code = strip_slash_comment_outside_quotes(raw);
            for q in extract_quoted_strings(code) {
                let qs = q.trim();
                if qs.contains(' ') || qs.len() > MAX_MANIFEST_SPEC_BYTES {
                    continue;
                }
                let ql = qs.to_ascii_lowercase();
                if ql.starts_with("http:") || ql.starts_with("https:") {
                    continue;
                }
                let parts: Vec<&str> = qs.splitn(5, ':').collect();
                if (parts.len() == 3 || parts.len() == 4)
                    && !parts[1].is_empty()
                    && !parts[2].is_empty()
                {
                    let ver = parts[2]
                        .split('@')
                        .next()
                        .unwrap_or("")
                        .trim_start_matches(['v', 'V'])
                        .trim();
                    if ver.as_bytes().first().is_some_and(u8::is_ascii_digit) {
                        push_dep_bounded(&mut deps, &normalize_pkg_bounded(parts[1])?, ver, "==", idx)?;
                    }
                }
            }
            if let (Some(nm), Some(vr)) = (
                extract_gradle_map_field(code, "name"),
                extract_gradle_map_field(code, "version"),
            ) {
                let ver = vr.trim_start_matches(['v', 'V']).trim();
                if ver.as_bytes().first().is_some_and(u8::is_ascii_digit) {
                    push_dep_bounded(&mut deps, &normalize_pkg_bounded(&nm)?, ver, "==", idx)?;
                }
            }
        }
        return if deps.len() > MAX_MANIFEST_DEPS { Err(io::Error::new(io::ErrorKind::InvalidData, format!("Manifest dependency count exceeds limit ({MAX_MANIFEST_DEPS})"))) } else { Ok(deps) };
    }
    if matches!(ext_low, "csproj" | "fsproj" | "vbproj") || matches!(fname_low, "directory.packages.props" | "packages.config") {
        let mut tag_buf = String::new();
        let mut tag_line = 1usize;
        let mut cur_pkg = String::new();
        let mut in_cmt = false;
        for (i, raw) in lines.iter().enumerate() {
            let idx = i + 1;
            let cleaned_cs = strip_xml_comments_line(raw, &mut in_cmt);
            let s = cleaned_cs.trim();
            if s.is_empty() {
                continue;
            }
            let sl = s.to_ascii_lowercase();
            if !cur_pkg.is_empty() {
                if let Some(vr) = extract_xml_element_text(s, "version") {
                    let ver = vr.trim_start_matches(['v', 'V']).trim();
                    if !ver.is_empty() && !ver.starts_with('$') {
                        push_dep_bounded(&mut deps, &normalize_pkg_bounded(&cur_pkg)?, ver, "==", idx)?;
                    }
                    cur_pkg.clear();
                }
                if sl.contains("</packagereference>") || sl.contains("</packageversion>") {
                    cur_pkg.clear();
                }
            }
            if !tag_buf.is_empty() {
                if tag_buf.len() + 1 + s.len() > MAX_XML_BUF_BYTES {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!("XML tag exceeds {MAX_XML_BUF_BYTES} bytes in {}", sanitize_log_field(fname_low)),
                    ));
                } else {
                    tag_buf.push(' ');
                    tag_buf.push_str(s);
                    if s.contains('>') {
                        let inc = extract_xml_attr(&tag_buf, "include")
                            .or_else(|| extract_xml_attr(&tag_buf, "id"));
                        let ver_attr = extract_xml_attr(&tag_buf, "version");
                        if let (Some(im), Some(vm)) = (&inc, &ver_attr) {
                            let ver = vm.trim_start_matches(['v', 'V']).trim();
                            if !ver.is_empty() && !ver.starts_with('$') {
                                push_dep_bounded(&mut deps, &normalize_pkg_bounded(im)?, ver, "==", tag_line)?;
                            }
                        } else if let Some(im) = inc {
                            if !tag_buf.contains("/>") {
                                cur_pkg = im;
                            }
                        }
                        tag_buf.clear();
                    }
                }
                continue;
            }
            for tag in ["<packagereference", "<packageversion", "<package "] {
                if let Some(pos) = find_ci_ascii(s, tag) {
                    let seg = &s[pos..];
                    if let Some(end_rel) = seg.find('>') {
                        let tag_txt = &seg[..=end_rel];
                        let inc = extract_xml_attr(tag_txt, "include")
                            .or_else(|| extract_xml_attr(tag_txt, "id"));
                        let ver_attr = extract_xml_attr(tag_txt, "version");
                        if let (Some(im), Some(vm)) = (&inc, &ver_attr) {
                            let ver = vm.trim_start_matches(['v', 'V']).trim();
                            if !ver.is_empty() && !ver.starts_with('$') {
                                push_dep_bounded(&mut deps, &normalize_pkg_bounded(im)?, ver, "==", idx)?;
                            }
                        } else if let Some(im) = inc {
                            if !tag_txt.contains("/>") {
                                cur_pkg = im;
                            }
                        }
                    } else {
                        if seg.len() > MAX_XML_BUF_BYTES {
                            return Err(io::Error::new(
                                io::ErrorKind::InvalidData,
                                format!("XML tag exceeds {MAX_XML_BUF_BYTES} bytes in {}", sanitize_log_field(fname_low)),
                            ));
                        }
                        tag_buf = seg.to_string();
                        tag_line = idx;
                    }
                    break;
                }
            }
        }
        if in_cmt || !tag_buf.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("Unclosed XML comment or tag at EOF in {}", sanitize_log_field(fname_low)),
            ));
        }
        return Ok(deps);
    }
    if fname_low == "go.mod" {
        let mut in_req = false;
        for (i, raw) in lines.iter().enumerate() {
            let idx = i + 1;
            let code = raw.split("//").next().unwrap_or("").trim();
            if code.starts_with("require (") {
                in_req = true;
                continue;
            }
            if in_req && code == ")" {
                in_req = false;
                continue;
            }
            if let Some(rest) = code.strip_prefix("require ") {
                if !code.starts_with("require (") {
                    let mut parts = rest.split_whitespace();
                    if let (Some(p), Some(v)) = (parts.next(), parts.next()) {
                        let ver = v
                            .trim_start_matches(['v', 'V'])
                            .split('+')
                            .next()
                            .unwrap_or("")
                            .to_ascii_lowercase();
                        push_dep_bounded(&mut deps, p.to_ascii_lowercase().as_str(), &ver, "==", idx)?;
                    }
                }
            } else if in_req && !code.is_empty() {
                let mut parts = code.split_whitespace();
                if let (Some(p), Some(v)) = (parts.next(), parts.next()) {
                    let ver = v
                        .trim_start_matches(['v', 'V'])
                        .split('+')
                        .next()
                        .unwrap_or("")
                        .to_ascii_lowercase();
                    push_dep_bounded(&mut deps, p.to_ascii_lowercase().as_str(), &ver, "==", idx)?;
                }
            }
        }
        return if deps.len() > MAX_MANIFEST_DEPS { Err(io::Error::new(io::ErrorKind::InvalidData, format!("Manifest dependency count exceeds limit ({MAX_MANIFEST_DEPS})"))) } else { Ok(deps) };
    }
    if fname_low == "go.sum" {
        for (i, raw) in lines.iter().enumerate() {
            let mut parts = raw.split_whitespace();
            if let (Some(p), Some(v)) = (parts.next(), parts.next()) {
                let ver = v
                    .split('/')
                    .next()
                    .unwrap_or("")
                    .split('+')
                    .next()
                    .unwrap_or("")
                    .trim_start_matches(['v', 'V'])
                    .to_ascii_lowercase();
                push_dep_bounded(&mut deps, p.to_ascii_lowercase().as_str(), &ver, "==", i + 1)?;
            }
        }
        return if deps.len() > MAX_MANIFEST_DEPS { Err(io::Error::new(io::ErrorKind::InvalidData, format!("Manifest dependency count exceeds limit ({MAX_MANIFEST_DEPS})"))) } else { Ok(deps) };
    }
    if fname_low == "gemfile" {
        for (i, raw) in lines.iter().enumerate() {
            let code = strip_hash_comment_outside_quotes(raw).trim();
            if let Some((p, v)) = match_gem_line(code) {
                let (op, ver) = split_version_op(&v);
                if !ver.is_empty() && !matches!(op, "!=" | ">" | "<" | ">=") {
                    push_dep_bounded(&mut deps, &normalize_pkg_bounded(&p)?, &ver, op, i + 1)?;
                }
            }
        }
        return if deps.len() > MAX_MANIFEST_DEPS { Err(io::Error::new(io::ErrorKind::InvalidData, format!("Manifest dependency count exceeds limit ({MAX_MANIFEST_DEPS})"))) } else { Ok(deps) };
    }
    if fname_low == "gemfile.lock" {
        for (i, raw) in lines.iter().enumerate() {
            if let Some((p, v)) = match_gemlock_line(raw) {
                push_dep_bounded(&mut deps, &normalize_pkg_bounded(&p)?, v.trim_start_matches(['v', 'V']), "==", i + 1)?;
            }
        }
        return if deps.len() > MAX_MANIFEST_DEPS { Err(io::Error::new(io::ErrorKind::InvalidData, format!("Manifest dependency count exceeds limit ({MAX_MANIFEST_DEPS})"))) } else { Ok(deps) };
    }
    if fname_low == "yarn.lock" {
        let mut cur_pkg = String::new();
        for (i, raw) in lines.iter().enumerate() {
            let s = raw.trim();
            if s.is_empty() || s.starts_with('#') {
                continue;
            }
            if !raw.starts_with([' ', '\t']) {
                let hdr = s.trim_matches(['"', '\'']).trim_end_matches(':');
                if hdr.contains('@') {
                    let part0 = hdr
                        .split(',')
                        .next()
                        .unwrap_or("")
                        .trim()
                        .trim_matches(['"', '\'']);
                    if let Some(at) = part0.rfind('@') {
                        if at > 0 {
                            cur_pkg = part0[..at].to_string();
                        }
                    }
                }
            } else if !cur_pkg.is_empty() && s.starts_with("version") {
                if let Some(ver) = match_lock_version_line(s) {
                    push_dep_bounded(&mut deps, &normalize_pkg_bounded(&cur_pkg)?, &ver, "==", i + 1)?;
                    cur_pkg.clear();
                }
            }
        }
        return if deps.len() > MAX_MANIFEST_DEPS { Err(io::Error::new(io::ErrorKind::InvalidData, format!("Manifest dependency count exceeds limit ({MAX_MANIFEST_DEPS})"))) } else { Ok(deps) };
    }
    if fname_low == "pnpm-lock.yaml" {
        let mut in_pkg_sec = false;
        for (i, raw) in lines.iter().enumerate() {
            let s = raw.trim();
            if s.is_empty() || s.starts_with('#') {
                continue;
            }
            if !raw.starts_with([' ', '\t']) {
                let top = s.split(':').next().unwrap_or("").trim().to_ascii_lowercase();
                in_pkg_sec = matches!(top.as_str(), "packages" | "snapshots");
                continue;
            }
            if !in_pkg_sec || !s.ends_with(':') {
                continue;
            }
            let lead = raw.bytes().take_while(|b| *b == b' ').count();
            if lead != 2 && lead != 4 {
                continue;
            }
            let mut key = s
                .trim_end_matches(':')
                .trim()
                .trim_matches(['\'', '"']);
            if key.is_empty() {
                continue;
            }
            if let Some(ws_rest) = key.strip_prefix("workspace:") {
                key = ws_rest.trim();
            }
            key = key.split('(').next().unwrap_or(key);
            if let Some(stripped) = key.strip_prefix('/') {
                key = stripped;
            }
            let (pkg, raw_ver) = if let Some(at) = key.rfind('@') {
                if at > 0 {
                    (&key[..at], key[at + 1..].split('_').next().unwrap_or(""))
                } else {
                    ("", "")
                }
            } else if let Some(slash) = key.rfind('/') {
                if slash > 0 {
                    (&key[..slash], key[slash + 1..].split('_').next().unwrap_or(""))
                } else {
                    ("", "")
                }
            } else {
                ("", "")
            };
            let ver = raw_ver.trim().trim_start_matches(['v', 'V']);
            if !pkg.is_empty() && ver.as_bytes().first().is_some_and(u8::is_ascii_digit) {
                push_dep_bounded(&mut deps, &normalize_pkg_bounded(pkg)?, ver, "==", i + 1)?;
            }
        }
        return if deps.len() > MAX_MANIFEST_DEPS { Err(io::Error::new(io::ErrorKind::InvalidData, format!("Manifest dependency count exceeds limit ({MAX_MANIFEST_DEPS})"))) } else { Ok(deps) };
    }
    if deps.len() > MAX_MANIFEST_DEPS {
        return Err(io::Error::new(io::ErrorKind::InvalidData, format!("Manifest dependency count exceeds limit ({MAX_MANIFEST_DEPS})")));
    }
    Ok(deps)
}

fn has_secret_prefix_match(line: &str, needle: &str, min_tail: usize) -> bool {
    if min_tail == 0 {
        return line.contains(needle);
    }
    let bytes = line.as_bytes();
    let n_len = needle.len();
    if bytes.len() < n_len + min_tail {
        return false;
    }
    let uri_mode = needle.contains("://") || needle.ends_with(':');
    let dot_mode = needle.ends_with('.');
    let mut start = 0usize;
    while let Some(rel) = line[start..].find(needle) {
        let idx = start + rel;
        let prev_ok =
            idx == 0 || !(bytes[idx - 1].is_ascii_alphanumeric() || bytes[idx - 1] == b'_');
        if prev_ok {
            let mut t = idx + n_len;
            let mut tail = 0usize;
            while t < bytes.len() {
                let b = bytes[t];
                let allowed = b.is_ascii_alphanumeric()
                    || b == b'_'
                    || b == b'-'
                    || b == b'/'
                    || (uri_mode && matches!(b, b':' | b'@' | b'.'))
                    || (dot_mode && b == b'.');
                if !allowed {
                    break;
                }
                tail += 1;
                t += 1;
            }
            if tail >= min_tail {
                return true;
            }
        }
        start = idx + needle.chars().next().map_or(1, char::len_utf8);
        if start + n_len > bytes.len() {
            break;
        }
    }
    false
}

fn run_compiled_rules_on_file(
    path: &Path,
    rel: &str,
    text: &str,
    is_workflow_target: bool,
    sink: &mut FindingSink<'_>,
    manifest_deps: Option<&[DepEntry]>,
    live_rules: &[LiveOverlayRule],
) -> io::Result<()> {
    if GENERATED_RULES.is_empty() && live_rules.is_empty() {
        return Ok(());
    }
    let live_refs: Vec<&LiveOverlayRule> = live_rules
        .iter()
        .filter(|lr| rule_matches_file_scope(path, is_workflow_target, lr.scope.as_str()))
        .collect();
    type ActiveRuleRow<'a> = (&'a str, &'a str, &'a str, &'a str, usize, &'a str, &'a str, &'a str, i64);
    let active_owned: Vec<ActiveRuleRow<'_>> = GENERATED_RULES
        .iter()
        .filter(|r| rule_matches_file_scope(path, is_workflow_target, r.scope))
        .map(|r| (r.id, r.scope, r.match_kind, r.needle, r.min_tail, r.level, r.message, r.remediation, r.monthly_savings_usd))
        .chain(live_refs.iter().map(|lr| (lr.id.as_str(), lr.scope.as_str(), lr.match_kind.as_str(), lr.needle.as_str(), lr.min_tail, lr.level.as_str(), lr.message.as_str(), lr.remediation.as_str(), lr.monthly_savings_usd)))
        .collect();
    if active_owned.is_empty() {
        return Ok(());
    }
    let fname_cow = path
        .file_name()
        .map(|s| s.to_string_lossy())
        .unwrap_or_default();
    let fname = fname_cow.as_ref();
    let ext_low = path
        .extension()
        .map(|s| s.to_string_lossy().to_ascii_lowercase())
        .unwrap_or_default();
    let is_manifest_file = is_manifest_filename(fname, &ext_low);
    let owned_deps;
    let deps: &[DepEntry] = if let Some(d) = manifest_deps {
        d
    } else if is_manifest_file {
        owned_deps = extract_manifest_dependencies(&fname.to_ascii_lowercase(), &ext_low, text)?;
        &owned_deps
    } else {
        &[]
    };

    let mut live_line_rules: Vec<ActiveRuleRow<'_>> = Vec::new();
    for &entry in &active_owned {
        let (r_id, r_scope, r_mkind, r_needle, _r_min_tail, r_level, r_msg, r_rem, r_save) = entry;
        if is_manifest_file && r_scope == "manifest" && r_mkind != "secret_prefix" {
            if let Some(parsed_n) = parse_manifest_rule_needle(r_id, r_needle) {
                let mut hit_any = false;
                for dep in deps {
                    if dep_matches_pin(dep, &parsed_n) {
                        sink.push_raw(r_id, r_level, rel, dep.line, r_msg, r_rem, if r_save > 0 { Some(r_save) } else { None })?;
                        hit_any = true;
                    }
                }
                if !hit_any && parsed_n.is_colon_fb {
                    live_line_rules.push(entry);
                }
                continue;
            }
        }
        live_line_rules.push(entry);
    }
    if live_line_rules.is_empty() {
        return Ok(());
    }
    let bounded_lines = split_universal_lines_bounded(text, MAX_FILE_LINES)?;
    let lower_text = text.to_ascii_lowercase();
    let prefiltered: Vec<_> = live_line_rules
        .into_iter()
        .filter_map(|entry| {
            if entry.2 == "secret_prefix" {
                if text.contains(entry.3) {
                    Some((entry, String::new()))
                } else {
                    None
                }
            } else {
                let nl = entry.3.to_ascii_lowercase();
                if lower_text.contains(&nl) {
                    Some((entry, nl))
                } else {
                    None
                }
            }
        })
        .collect();
    if prefiltered.is_empty() {
        return Ok(());
    }
    let mut block_indent: Option<usize> = None;
    for (idx, raw_line) in bounded_lines.iter().enumerate() {
        let (code_line, is_comment_only) = if is_workflow_target {
            let (c, next_b) = strip_workflow_yaml_comment(raw_line, block_indent);
            block_indent = next_b;
            (c, c.trim().is_empty())
        } else {
            (
                *raw_line,
                line_is_non_code_comment(raw_line.trim_start(), fname, &ext_low),
            )
        };
        let line_low = code_line.to_ascii_lowercase();
        let line_num = idx + 1;
        for (entry, needle_low) in &prefiltered {
            let (r_id, _r_scope, r_mkind, r_needle, r_min_tail, r_level, r_msg, r_rem, r_save) = *entry;
            let matched = if r_mkind == "secret_prefix" {
                has_secret_prefix_match(raw_line, r_needle, r_min_tail)
            } else if r_mkind == "contains_ci_no_hash" {
                !is_comment_only && line_low.contains(needle_low.as_str()) && !code_line.contains('#')
            } else if r_mkind == "token_ci" {
                !is_comment_only && has_token_ci(&line_low, needle_low.as_str())
            } else {
                !is_comment_only && line_low.contains(needle_low.as_str())
            };
            if matched {
                sink.push_raw(
                    r_id,
                    r_level,
                    rel,
                    line_num,
                    r_msg,
                    r_rem,
                    if r_save > 0 { Some(r_save) } else { None },
                )?;
            }
        }
    }
    Ok(())
}

#[derive(Debug, Clone, PartialEq)]
enum JsonVal {
    Null,
    Bool(bool),
    Num(f64, bool),
    Str(String),
    Arr(Vec<JsonVal>),
    Obj(BTreeMap<String, JsonVal>),
}

#[derive(Debug)]
struct JsonErr {
    line: usize,
    msg: String,
}

impl fmt::Display for JsonErr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} (line {})", self.msg, self.line)
    }
}

/// Remove `//`, `/* */` comments and trailing commas outside string literals while preserving newlines.
pub fn strip_jsonc_comments(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut no_comments = Vec::with_capacity(bytes.len());
    let mut i = 0;
    let n = bytes.len();
    let mut in_str = false;
    let mut escaped = false;

    while i < n {
        let ch = bytes[i];
        if in_str {
            no_comments.push(ch);
            if escaped {
                escaped = false;
            } else if ch == b'\\' {
                escaped = true;
            } else if ch == b'"' {
                in_str = false;
            }
            i += 1;
            continue;
        }
        if ch == b'"' {
            in_str = true;
            no_comments.push(ch);
            i += 1;
        } else if ch == b'/' && i + 1 < n && bytes[i + 1] == b'/' {
            i += 2;
            while i < n && bytes[i] != b'\n' && bytes[i] != b'\r' {
                i += 1;
            }
        } else if ch == b'/' && i + 1 < n && bytes[i + 1] == b'*' {
            i += 2;
            let mut closed = false;
            let mut saw_nl = false;
            while i < n {
                if i + 1 < n && bytes[i] == b'*' && bytes[i + 1] == b'/' {
                    i += 2;
                    closed = true;
                    break;
                }
                if bytes[i] == b'\n' {
                    no_comments.push(b'\n');
                    saw_nl = true;
                }
                i += 1;
            }
            if !closed {
                no_comments.extend_from_slice(b"/*");
            } else if !saw_nl {
                no_comments.push(b' ');
            }
        } else {
            no_comments.push(ch);
            i += 1;
        }
    }

    let mut out = Vec::with_capacity(no_comments.len());
    let len = no_comments.len();
    let mut k = 0;
    in_str = false;
    escaped = false;
    while k < len {
        let ch = no_comments[k];
        if in_str {
            out.push(ch);
            if escaped {
                escaped = false;
            } else if ch == b'\\' {
                escaped = true;
            } else if ch == b'"' {
                in_str = false;
            }
            k += 1;
            continue;
        }
        if ch == b'"' {
            in_str = true;
            out.push(ch);
            k += 1;
            continue;
        }
        if ch == b',' {
            let mut j = k + 1;
            while j < len && matches!(no_comments[j], b' ' | b'\t' | b'\r' | b'\n') {
                j += 1;
            }
            if j < len && matches!(no_comments[j], b'}' | b']') {
                k += 1;
                continue;
            }
        }
        out.push(ch);
        k += 1;
    }

    String::from_utf8_lossy(&out).into_owned()
}

struct JsonParser<'a> {
    bytes: &'a [u8],
    pos: usize,
    line: usize,
    depth: usize,
    nodes: usize,
}

impl<'a> JsonParser<'a> {
    fn new(src: &'a str) -> Self {
        Self {
            bytes: src.as_bytes(),
            pos: 0,
            line: 1,
            depth: 0,
            nodes: 0,
        }
    }

    fn skip_ws(&mut self) {
        while self.pos < self.bytes.len() {
            match self.bytes[self.pos] {
                b' ' | b'\t' => self.pos += 1,
                b'\r' => {
                    self.line += 1;
                    if self.pos + 1 < self.bytes.len() && self.bytes[self.pos + 1] == b'\n' {
                        self.pos += 2;
                    } else {
                        self.pos += 1;
                    }
                }
                b'\n' => {
                    self.line += 1;
                    self.pos += 1;
                }
                _ => break,
            }
        }
    }

    fn parse_root(&mut self) -> Result<JsonVal, JsonErr> {
        self.skip_ws();
        let val = self.parse_value()?;
        self.skip_ws();
        if self.pos < self.bytes.len() {
            return Err(JsonErr {
                line: self.line,
                msg: "Unexpected trailing characters after JSON value".to_string(),
            });
        }
        Ok(val)
    }

    fn parse_value(&mut self) -> Result<JsonVal, JsonErr> {
        self.skip_ws();
        if self.pos >= self.bytes.len() {
            return Err(JsonErr {
                line: self.line,
                msg: "Unexpected end of JSON input".to_string(),
            });
        }
        self.nodes += 1;
        if self.nodes > MAX_JSON_NODES {
            return Err(JsonErr {
                line: self.line,
                msg: format!("JSON node count exceeds limit ({MAX_JSON_NODES})"),
            });
        }
        match self.bytes[self.pos] {
            b'{' => self.parse_obj(),
            b'[' => self.parse_arr(),
            b'"' => self.parse_string().map(JsonVal::Str),
            b't' => self.expect_lit(b"true", JsonVal::Bool(true)),
            b'f' => self.expect_lit(b"false", JsonVal::Bool(false)),
            b'n' => self.expect_lit(b"null", JsonVal::Null),
            b'-' | b'0'..=b'9' => self.parse_number(),
            other => {
                let safe = sanitize_log_field(&(other as char).to_string());
                Err(JsonErr {
                    line: self.line,
                    msg: format!("Unexpected character '{safe}'"),
                })
            }
        }
    }

    fn expect_lit(&mut self, lit: &[u8], val: JsonVal) -> Result<JsonVal, JsonErr> {
        if self.bytes[self.pos..].starts_with(lit) {
            self.pos += lit.len();
            Ok(val)
        } else {
            Err(JsonErr {
                line: self.line,
                msg: "Invalid JSON literal".to_string(),
            })
        }
    }

    fn parse_string(&mut self) -> Result<String, JsonErr> {
        self.pos += 1;
        let start = self.pos;
        let mut out = String::new();
        let mut plain_start = start;
        while self.pos < self.bytes.len() {
            let b = self.bytes[self.pos];
            if b == b'"' {
                out.push_str(&String::from_utf8_lossy(&self.bytes[plain_start..self.pos]));
                self.pos += 1;
                return Ok(out);
            }
            if b == b'\n' {
                return Err(JsonErr {
                    line: self.line,
                    msg: "Unterminated string literal".to_string(),
                });
            }
            if b < 0x20 {
                return Err(JsonErr {
                    line: self.line,
                    msg: "Unescaped control character in JSON string".to_string(),
                });
            }
            if b == b'\\' {
                out.push_str(&String::from_utf8_lossy(&self.bytes[plain_start..self.pos]));
                self.pos += 1;
                if self.pos >= self.bytes.len() {
                    return Err(JsonErr {
                        line: self.line,
                        msg: "Unterminated escape sequence".to_string(),
                    });
                }
                let esc = self.bytes[self.pos];
                match esc {
                    b'"' => out.push('"'),
                    b'\\' => out.push('\\'),
                    b'/' => out.push('/'),
                    b'b' => out.push('\u{0008}'),
                    b'f' => out.push('\u{000c}'),
                    b'n' => out.push('\n'),
                    b'r' => out.push('\r'),
                    b't' => out.push('\t'),
                    b'u' => {
                        if self.pos + 4 >= self.bytes.len() {
                            return Err(JsonErr {
                                line: self.line,
                                msg: "Invalid unicode escape".to_string(),
                            });
                        }
                        let hex = std::str::from_utf8(&self.bytes[self.pos + 1..self.pos + 5])
                            .map_err(|_| JsonErr {
                                line: self.line,
                                msg: "Invalid UTF-8 in escape".to_string(),
                            })?;
                        let cp = u32::from_str_radix(hex, 16).map_err(|_| JsonErr {
                            line: self.line,
                            msg: "Invalid hex in unicode escape".to_string(),
                        })?;
                        self.pos += 4;
                        if (0xD800..=0xDBFF).contains(&cp) {
                            if self.pos + 6 >= self.bytes.len()
                                || self.bytes[self.pos + 1] != b'\\'
                                || self.bytes[self.pos + 2] != b'u'
                            {
                                return Err(JsonErr {
                                    line: self.line,
                                    msg: "Unpaired UTF-16 high surrogate".to_string(),
                                });
                            }
                            let low_hex =
                                std::str::from_utf8(&self.bytes[self.pos + 3..self.pos + 7])
                                    .map_err(|_| JsonErr {
                                        line: self.line,
                                        msg: "Invalid UTF-8 in surrogate escape".to_string(),
                                    })?;
                            let low = u32::from_str_radix(low_hex, 16).map_err(|_| JsonErr {
                                line: self.line,
                                msg: "Invalid hex in surrogate escape".to_string(),
                            })?;
                            if !(0xDC00..=0xDFFF).contains(&low) {
                                return Err(JsonErr {
                                    line: self.line,
                                    msg: "Invalid UTF-16 low surrogate".to_string(),
                                });
                            }
                            let combined = 0x10000 + (((cp - 0xD800) << 10) | (low - 0xDC00));
                            let ch = char::from_u32(combined).ok_or_else(|| JsonErr {
                                line: self.line,
                                msg: "Invalid surrogate scalar value".to_string(),
                            })?;
                            out.push(ch);
                            self.pos += 6;
                        } else if (0xDC00..=0xDFFF).contains(&cp) {
                            return Err(JsonErr {
                                line: self.line,
                                msg: "Unpaired UTF-16 low surrogate".to_string(),
                            });
                        } else if let Some(ch) = char::from_u32(cp) {
                            out.push(ch);
                        } else {
                            return Err(JsonErr {
                                line: self.line,
                                msg: "Invalid unicode scalar value".to_string(),
                            });
                        }
                    }
                    _ => {
                        return Err(JsonErr {
                            line: self.line,
                            msg: "Invalid string escape".to_string(),
                        });
                    }
                }
                self.pos += 1;
                plain_start = self.pos;
            } else {
                self.pos += 1;
            }
        }
        Err(JsonErr {
            line: self.line,
            msg: "Unterminated string".to_string(),
        })
    }

    fn parse_number(&mut self) -> Result<JsonVal, JsonErr> {
        let start = self.pos;
        if self.bytes[self.pos] == b'-' {
            self.pos += 1;
        }
        let mut has_digits = false;
        let first_digit_pos = self.pos;
        while self.pos < self.bytes.len() && self.bytes[self.pos].is_ascii_digit() {
            has_digits = true;
            self.pos += 1;
        }
        if !has_digits {
            return Err(JsonErr {
                line: self.line,
                msg: "Invalid JSON number".to_string(),
            });
        }
        if self.bytes[first_digit_pos] == b'0' && self.pos - first_digit_pos > 1 {
            return Err(JsonErr {
                line: self.line,
                msg: "Leading zeros are not allowed in JSON numbers".to_string(),
            });
        }
        let mut is_int = true;
        if self.pos < self.bytes.len() && self.bytes[self.pos] == b'.' {
            is_int = false;
            self.pos += 1;
            let mut frac_digits = false;
            while self.pos < self.bytes.len() && self.bytes[self.pos].is_ascii_digit() {
                frac_digits = true;
                self.pos += 1;
            }
            if !frac_digits {
                return Err(JsonErr {
                    line: self.line,
                    msg: "Invalid decimal fraction".to_string(),
                });
            }
        }
        if self.pos < self.bytes.len() && matches!(self.bytes[self.pos], b'e' | b'E') {
            is_int = false;
            self.pos += 1;
            if self.pos < self.bytes.len() && matches!(self.bytes[self.pos], b'+' | b'-') {
                self.pos += 1;
            }
            let mut exp_digits = false;
            while self.pos < self.bytes.len() && self.bytes[self.pos].is_ascii_digit() {
                exp_digits = true;
                self.pos += 1;
            }
            if !exp_digits {
                return Err(JsonErr {
                    line: self.line,
                    msg: "Invalid exponent".to_string(),
                });
            }
        }
        let slice = std::str::from_utf8(&self.bytes[start..self.pos]).map_err(|_| JsonErr {
            line: self.line,
            msg: "Non-UTF8 number".to_string(),
        })?;
        let val: f64 = slice.parse().map_err(|_| JsonErr {
            line: self.line,
            msg: "Malformed number".to_string(),
        })?;
        Ok(JsonVal::Num(val, is_int))
    }

    fn parse_arr(&mut self) -> Result<JsonVal, JsonErr> {
        if self.depth >= MAX_JSON_DEPTH {
            return Err(JsonErr {
                line: self.line,
                msg: "JSON nesting depth exceeds limit".to_string(),
            });
        }
        self.depth += 1;
        self.pos += 1;
        let mut items = Vec::new();
        self.skip_ws();
        if self.pos < self.bytes.len() && self.bytes[self.pos] == b']' {
            self.pos += 1;
            self.depth -= 1;
            return Ok(JsonVal::Arr(items));
        }
        loop {
            items.push(self.parse_value()?);
            self.skip_ws();
            if self.pos >= self.bytes.len() {
                return Err(JsonErr {
                    line: self.line,
                    msg: "Unterminated array".to_string(),
                });
            }
            match self.bytes[self.pos] {
                b',' => self.pos += 1,
                b']' => {
                    self.pos += 1;
                    self.depth -= 1;
                    return Ok(JsonVal::Arr(items));
                }
                _ => {
                    return Err(JsonErr {
                        line: self.line,
                        msg: "Expected ',' or ']' in array".to_string(),
                    });
                }
            }
        }
    }

    fn parse_obj(&mut self) -> Result<JsonVal, JsonErr> {
        if self.depth >= MAX_JSON_DEPTH {
            return Err(JsonErr {
                line: self.line,
                msg: "JSON nesting depth exceeds limit".to_string(),
            });
        }
        self.depth += 1;
        self.pos += 1;
        let mut map = BTreeMap::new();
        self.skip_ws();
        if self.pos < self.bytes.len() && self.bytes[self.pos] == b'}' {
            self.pos += 1;
            self.depth -= 1;
            return Ok(JsonVal::Obj(map));
        }
        loop {
            self.skip_ws();
            if self.pos >= self.bytes.len() || self.bytes[self.pos] != b'"' {
                return Err(JsonErr {
                    line: self.line,
                    msg: "Expected string key in object".to_string(),
                });
            }
            let key = self.parse_string()?;
            self.skip_ws();
            if self.pos >= self.bytes.len() || self.bytes[self.pos] != b':' {
                return Err(JsonErr {
                    line: self.line,
                    msg: "Expected ':' after object key".to_string(),
                });
            }
            self.pos += 1;
            let val = self.parse_value()?;
            map.insert(key, val);
            self.skip_ws();
            if self.pos >= self.bytes.len() {
                return Err(JsonErr {
                    line: self.line,
                    msg: "Unterminated object".to_string(),
                });
            }
            match self.bytes[self.pos] {
                b',' => self.pos += 1,
                b'}' => {
                    self.pos += 1;
                    self.depth -= 1;
                    return Ok(JsonVal::Obj(map));
                }
                _ => {
                    return Err(JsonErr {
                        line: self.line,
                        msg: "Expected ',' or '}' in object".to_string(),
                    });
                }
            }
        }
    }
}

fn check_wrangler_file(
    path: &Path,
    rel: &str,
    raw_bytes: &[u8],
    sink: &mut FindingSink<'_>,
) -> io::Result<()> {
    let fname_cow = path
        .file_name()
        .map(|s| s.to_string_lossy())
        .unwrap_or_default();
    let fname = fname_cow.as_ref();
    let fname_safe = sanitize_log_field(fname);
    let fname_low = fname.to_ascii_lowercase();
    let lossy_raw = decode_scannable_bytes(raw_bytes);
    for (s_idx, s_line) in split_universal_lines_bounded(&lossy_raw, MAX_FILE_LINES)?.iter().enumerate() {
        if has_live_secret_pattern(s_line) {
            sink.push_raw("SC-SEC-001", "error", rel, s_idx + 1, "Hardcoded credential pattern detected in wrangler config.", "Move secrets to encrypted Worker secret bindings and rotate immediately.", None)?;
        }
    }
    if fname_low == "wrangler.toml" {
        sink.push_raw("SC-CF-001", "warning", rel, 1, "Legacy wrangler.toml configuration detected; Worker schemas target wrangler.jsonc.", "Migrate wrangler.toml to wrangler.jsonc with observability.traces.enabled=true and limits.cpu_ms.", None)?;
        return Ok(());
    }
    if fname_low != "wrangler.jsonc" && fname_low != "wrangler.json" {
        return Ok(());
    }
    let no_bom = raw_bytes
        .strip_prefix(&[0xEF, 0xBB, 0xBF])
        .unwrap_or(raw_bytes);
    let raw = match std::str::from_utf8(no_bom) {
        Ok(s) => s.to_string(),
        Err(_) => {
            sink.ensure_slot()?;
sink.push_raw("SC-CF-002", "error", rel, 1, &format!("Invalid UTF-8 encoding in wrangler config {fname_safe}."), "Re-encode wrangler configuration as valid UTF-8 JSON/JSONC.", None)?;
            return Ok(());
        }
    };
    let clean = if fname_low.ends_with(".jsonc") {
        strip_jsonc_comments(&raw)
    } else {
        raw
    };
    let parsed = match JsonParser::new(&clean).parse_root() {
        Ok(v) => v,
        Err(err) => {
            sink.ensure_slot()?;
sink.push_raw("SC-CF-002", "error", rel, err.line.max(1), &format!("Invalid JSON/JSONC syntax in {fname_safe}: {}", sanitize_log_field(&err.msg)), "Fix malformed JSONC syntax and validate against Wrangler configuration schema.", None)?;
            return Ok(());
        }
    };

    let obj = match parsed {
        JsonVal::Obj(m) => m,
        _ => {
            sink.ensure_slot()?;
sink.push_raw("SC-CF-002", "error", rel, 1, &format!("{fname_safe} root must be a JSON object."), "Replace top-level config with a JSON object.", None)?;
            return Ok(());
        }
    };

    let obs_ok = match obj.get("observability") {
        Some(JsonVal::Obj(obs)) => {
            let enabled = matches!(obs.get("enabled"), Some(JsonVal::Bool(true)));
            let traces_enabled = match obs.get("traces") {
                Some(JsonVal::Obj(tr)) => matches!(tr.get("enabled"), Some(JsonVal::Bool(true))),
                _ => false,
            };
            enabled && traces_enabled
        }
        _ => false,
    };
    if !obs_ok {
        sink.push_raw("SC-CF-002", "warning", rel, 1, "Workers observability.enabled and observability.traces.enabled must both be true.", "Set observability.enabled=true and observability.traces.enabled=true in wrangler.jsonc.", None)?;
    }

    let cpu_ok = match obj.get("limits") {
        Some(JsonVal::Obj(lim)) => match lim.get("cpu_ms") {
            Some(JsonVal::Num(val, true)) => {
                let iv = *val as i64;
                (1..=30_000).contains(&iv)
            }
            _ => false,
        },
        _ => false,
    };
    if !cpu_ok {
        sink.push_raw("SC-CF-002", "warning", rel, 1, "Missing or invalid limits.cpu_ms integer cap (1-30000) exposes Worker to runaway CPU billing loops.", "Set limits.cpu_ms (for example 500) in wrangler.jsonc.", None)?;
    }
    Ok(())
}

fn contains_uses_key(code_low: &str) -> bool {
    let bytes = code_low.as_bytes();
    let key = b"uses";
    let mut pos = 0usize;
    while let Some(rel) = code_low[pos..].find("uses") {
        let st = pos + rel;
        let prev_ok =
            st == 0 || !(bytes[st - 1].is_ascii_alphanumeric() || bytes[st - 1] == b'_');
        let mut j = st + key.len();
        while j < bytes.len() && bytes[j].is_ascii_whitespace() {
            j += 1;
        }
        if prev_ok && j < bytes.len() && bytes[j] == b':' {
            return true;
        }
        pos = st + key.len();
    }
    false
}

fn has_workflow_eol_python(code_part: &str) -> bool {
    let lower = code_part.to_ascii_lowercase();
    let bytes = lower.as_bytes();
    let key = "python-version";
    let mut pos = 0usize;
    while let Some(rel) = lower[pos..].find(key) {
        let start = pos + rel;
        let prev_ok = start == 0 || bytes[start - 1].is_ascii_whitespace();
        if prev_ok {
            let after_key = code_part[start + key.len()..].trim_start();
            if let Some(val) = after_key.strip_prefix(':') {
                if contains_eol_python_ver(val) {
                    return true;
                }
            }
        }
        pos = start + key.len();
    }
    false
}

fn using_node_runtime(code_part: &str) -> Option<&'static str> {
    let trimmed = code_part.trim().to_ascii_lowercase();
    let rest = trimmed.strip_prefix("using")?;
    let after_colon = rest.trim_start().strip_prefix(':')?;
    let val = after_colon.trim().trim_matches(['\'', '"']);
    match val {
        "node12" => Some("node12"),
        "node16" => Some("node16"),
        "node20" => Some("node20"),
        _ => None,
    }
}

fn contains_eol_python_ver(line: &str) -> bool {
    let bytes = line.as_bytes();
    let needle = b"3.";
    let mut i = 0;
    while i + 3 <= bytes.len() {
        if &bytes[i..i + 2] == needle {
            let prev_ok = i == 0 || !bytes[i - 1].is_ascii_digit();
            let next = bytes[i + 2];
            let after = bytes.get(i + 3).copied();
            let after_not_digit = !matches!(after, Some(b'0'..=b'9'));
            if prev_ok && next.is_ascii_digit() && after_not_digit {
                return true;
            }
        }
        i += 1;
    }
    false
}

fn contains_eol_node_ver(line: &str) -> bool {
    let lower = line.to_ascii_lowercase();
    let bytes = lower.as_bytes();
    for ver in ["14", "16", "18", "21"] {
        let needle = format!("node:{ver}");
        let nb = needle.as_bytes();
        let mut i = 0;
        while i + nb.len() <= bytes.len() {
            if &bytes[i..i + nb.len()] == nb {
                let prev_ok =
                    i == 0 || !(bytes[i - 1].is_ascii_alphanumeric() || bytes[i - 1] == b'_');
                let next_ok =
                    i + nb.len() == bytes.len() || !bytes[i + nb.len()].is_ascii_digit();
                if prev_ok && next_ok {
                    return true;
                }
            }
            i += 1;
        }
        let mut pos = 0;
        while let Some(rel_idx) = lower[pos..].find("node-version") {
            let start = pos + rel_idx;
            let prev_ok = start == 0
                || !(bytes[start - 1].is_ascii_alphanumeric() || bytes[start - 1] == b'_');
            let mut j = start + "node-version".len();
            while j < bytes.len() && bytes[j].is_ascii_whitespace() {
                j += 1;
            }
            if prev_ok && j < bytes.len() && bytes[j] == b':' {
                j += 1;
                while j < bytes.len() && bytes[j].is_ascii_whitespace() {
                    j += 1;
                }
                if j < bytes.len() && (bytes[j] == b'\'' || bytes[j] == b'"') {
                    j += 1;
                }
                let vb = ver.as_bytes();
                if j + vb.len() <= bytes.len() && &bytes[j..j + vb.len()] == vb {
                    let next_ok =
                        j + vb.len() == bytes.len() || !bytes[j + vb.len()].is_ascii_digit();
                    if next_ok {
                        return true;
                    }
                }
            }
            pos = start + "node-version".len();
        }
    }
    false
}

fn is_eol_node_file_line(line: &str) -> bool {
    let mut s = line.trim().to_ascii_lowercase();
    if let Some(rest) = s.strip_prefix('v') {
        s = rest.to_string();
    }
    let parts: Vec<&str> = s.split('.').collect();
    if parts.is_empty() || !matches!(parts[0], "14" | "16" | "18" | "21") {
        return false;
    }
    parts[1..]
        .iter()
        .all(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()))
}

fn contains_eol_python_prefix(lower: &str, prefix: &str) -> bool {
    let bytes = lower.as_bytes();
    let pb = prefix.as_bytes();
    let mut i = 0;
    while i + pb.len() + 2 <= bytes.len() {
        if &bytes[i..i + pb.len()] == pb {
            let prev_ok =
                i == 0 || !(bytes[i - 1].is_ascii_alphanumeric() || bytes[i - 1] == b'_');
            let d = bytes[i + pb.len() + 1];
            let sep = bytes[i + pb.len()];
            let after = bytes.get(i + pb.len() + 2).copied();
            if prev_ok && sep == b'.' && d.is_ascii_digit() && !matches!(after, Some(b'0'..=b'9')) {
                return true;
            }
        }
        i += 1;
    }
    false
}

fn is_eol_python_requirements_line(lower: &str) -> bool {
    let s = lower.trim_start();
    let rest = if let Some(r) = s.strip_prefix("python_version") {
        r
    } else if let Some(r) = s.strip_prefix("python") {
        r
    } else {
        return false;
    };
    let rest = rest.trim_start();
    let after_op = if let Some(r) = rest.strip_prefix("==") {
        r
    } else if let Some(r) = rest.strip_prefix("~=") {
        r
    } else if let Some(r) = rest.strip_prefix("<=") {
        r
    } else {
        return false;
    };
    let ver = after_op.trim_start();
    let vb = ver.as_bytes();
    if vb.len() >= 3 && vb[0] == b'3' && vb[1] == b'.' && vb[2].is_ascii_digit() {
        let after = vb.get(3).copied();
        return !matches!(after, Some(b'0'..=b'9'));
    }
    false
}

fn is_eol_python_version_file_line(line: &str) -> bool {
    let s = line.trim();
    let sb = s.as_bytes();
    if sb.len() < 3 || sb[0] != b'3' || sb[1] != b'.' || !sb[2].is_ascii_digit() {
        return false;
    }
    if sb.len() == 3 {
        return true;
    }
    if sb[3] != b'.' || sb.len() == 4 {
        return false;
    }
    sb[4..].iter().all(|b| b.is_ascii_digit())
}

fn has_live_secret_pattern(line: &str) -> bool {
    let bytes = line.as_bytes();
    let aws_prefix = *b"AKIA";
    for win in bytes.windows(20) {
        if win[..4] == aws_prefix
            && win[4..]
                .iter()
                .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit())
        {
            return true;
        }
    }
    let gh_prefix = *b"ghp_";
    for win in bytes.windows(40) {
        if win[..4] == gh_prefix && win[4..].iter().all(|b| b.is_ascii_alphanumeric()) {
            return true;
        }
    }
    let oai_prefix = *b"sk-proj-";
    for win in bytes.windows(28) {
        if win[..8] == oai_prefix
            && win[8..]
                .iter()
                .all(|b| b.is_ascii_alphanumeric() || *b == b'-' || *b == b'_')
        {
            return true;
        }
    }
    const PEM_A: &[u8] = b"BEGIN RSA ";
    const PEM_B: &[u8] = b"PRIVATE";
    bytes
        .windows(PEM_A.len() + PEM_B.len())
        .any(|w| &w[..PEM_A.len()] == PEM_A && &w[PEM_A.len()..] == PEM_B)
}

fn has_token_ci(lower_line: &str, needle_low: &str) -> bool {
    if needle_low.is_empty() {
        return false;
    }
    let bytes = lower_line.as_bytes();
    let mut start = 0usize;
    while let Some(rel_idx) = lower_line[start..].find(needle_low) {
        let idx = start + rel_idx;
        if idx == 0 {
            return true;
        }
        let prev = lower_line[..idx].chars().next_back().unwrap_or('\0');
        if !(prev.is_alphanumeric() || prev == '_' || prev == '.') {
            return true;
        }
        start = idx.saturating_add(1).min(bytes.len());
    }
    false
}

const UNTRUSTED_GHA_CONTEXTS: &[&str] = &[
    "github.head_ref",
    "github.event.issue.",
    "github.event.pull_request.title",
    "github.event.pull_request.body",
    "github.event.pull_request.head.ref",
    "github.event.pull_request.head.label",
    "github.event.comment.",
    "github.event.review.",
    "github.event.review_comment.",
    "github.event.discussion.",
    "github.event.pages.",
    "github.event.commits",
    "github.event.head_commit.message",
    "github.event.head_commit.author.",
];

fn has_untrusted_gha_expr(text: &str) -> bool {
    let low = text.to_ascii_lowercase();
    let mut pos = 0usize;
    while let Some(rel_st) = low[pos..].find("${{") {
        let st = pos + rel_st;
        let after = st + 3;
        let Some(rel_en) = low[after..].find("}}") else {
            return false;
        };
        let en = after + rel_en;
        let expr = &low[after..en];
        if UNTRUSTED_GHA_CONTEXTS.iter().any(|ctx| expr.contains(ctx)) {
            return true;
        }
        pos = en + 2;
    }
    false
}

fn extract_workflow_run_rhs(stripped: &str) -> Option<&str> {
    let rest = if let Some(after_dash) = stripped.strip_prefix('-') {
        let first = after_dash.as_bytes().first()?;
        if !matches!(first, b' ' | b'\t') {
            return None;
        }
        after_dash.trim_start()
    } else {
        stripped
    };
    if !rest.get(..3).is_some_and(|p| p.eq_ignore_ascii_case("run")) {
        return None;
    }
    let after_key = rest[3..].trim_start();
    after_key.strip_prefix(':').map(|v| v.trim())
}

fn check_workflow_file(rel: &str, text: &str, sink: &mut FindingSink<'_>) -> io::Result<()> {
    let legacy_runners = ["ubuntu-18.04", "ubuntu-20.04", "macos-12"];
    let legacy_actions = [
        ["actions/checkout", "@v1"].concat(),
        ["actions/checkout", "@v2"].concat(),
        ["actions/setup-python", "@v1"].concat(),
        ["actions/setup-python", "@v2"].concat(),
        ["actions/setup-node", "@v1"].concat(),
        ["actions/setup-node", "@v2"].concat(),
    ];
    let node20_actions = [
        ["actions/checkout", "@v3"].concat(),
        ["actions/checkout", "@v4"].concat(),
        ["actions/setup-python", "@v3"].concat(),
        ["actions/setup-python", "@v4"].concat(),
        ["actions/setup-python", "@v5"].concat(),
        ["actions/setup-node", "@v3"].concat(),
        ["actions/setup-node", "@v4"].concat(),
        ["actions/upload-artifact", "@v3"].concat(),
        ["actions/upload-artifact", "@v4"].concat(),
        ["actions/download-artifact", "@v3"].concat(),
        ["actions/download-artifact", "@v4"].concat(),
        ["actions/cache", "@v3"].concat(),
        ["actions/cache", "@v4"].concat(),
        ["github/codeql-action/init", "@v3"].concat(),
        ["github/codeql-action/analyze", "@v3"].concat(),
        ["github/codeql-action/upload-sarif", "@v3"].concat(),
        ["cloudflare/wrangler-action", "@v3"].concat(),
        ["11bd7190", "1bbe5b1630ceea73d27597364c9af683"].concat(),
        ["a26af69b", "e951a213d495a4c3e4e4022e16d87065"].concat(),
        ["49933ea5", "288caeca8642d1e84afbd3f7d6820020"].concat(),
        ["ea165f8d", "65b6e75b540449e92b4886f43607fa02"].concat(),
        ["d3f86a10", "6a0bac45b974a628896c90dbdf5c8093"].concat(),
        ["5a3ec84e", "ff668545956fd18022155c47e93e2684"].concat(),
    ];

    let mut block_indent: Option<usize> = None;
    let mut in_run = false;
    let mut run_indent = 0usize;
    for (idx, line) in split_universal_lines_bounded(text, MAX_FILE_LINES)?.iter().enumerate() {
        let lineno = idx + 1;
        let (code_part, next_block) = strip_workflow_yaml_comment(line, block_indent);
        block_indent = next_block;
        if has_live_secret_pattern(line) {
            sink.push_raw("SC-SEC-001", "error", rel, lineno, "Hardcoded credential pattern detected in workflow file.", "Move secrets into GitHub Repository Secrets and reference via ${{ secrets.* }}.", None)?;
        }
        if code_part.trim().is_empty() {
            continue;
        }
        let indent = code_part.len() - code_part.trim_start_matches(' ').len();
        let stripped = code_part.trim();
        if let Some(rhs) = extract_workflow_run_rhs(stripped) {
            if rhs.starts_with('|') || rhs.starts_with('>') {
                in_run = true;
                run_indent = indent;
            } else {
                in_run = false;
                if has_untrusted_gha_expr(rhs) {
                    sink.push_raw("SC-CI-003", "error", rel, lineno, "Untrusted GitHub event expression interpolated directly inside run: command.", "Bind untrusted event fields inside env: and read quoted shell variables in run:.", None)?;
                }
            }
        } else if in_run {
            if indent <= run_indent {
                in_run = false;
            } else if has_untrusted_gha_expr(code_part) {
                sink.push_raw("SC-CI-003", "error", rel, lineno, "Untrusted GitHub event expression interpolated directly inside multiline run: block.", "Bind untrusted event fields inside env: and read quoted shell variables in run:.", None)?;
            }
        }
        let code_low = code_part.to_ascii_lowercase();
        if legacy_runners.iter().any(|r| code_low.contains(r)) {
            sink.push_raw("SC-CI-001", "error", rel, lineno, "Retired GitHub runner image detected (ubuntu-18.04, ubuntu-20.04, or macos-12).", "Upgrade runs-on to ubuntu-24.04.", None)?;
        }
        if let Some(rt) = using_node_runtime(code_part) {
            if matches!(rt, "node12" | "node16") {
                sink.push_raw("SC-CI-001", "warning", rel, lineno, "Deprecated legacy GitHub Action runtime detected (using: node12/node16).", "Upgrade action runtime to using: node24 or composite.", None)?;
            } else {
                sink.push_raw("SC-CI-002", "warning", rel, lineno, "Deprecated Node-20 GitHub Action runtime detected (using: node20).", "Upgrade action runtime to using: node24 or composite ahead of runner sunset.", None)?;
            }
        }
        if legacy_actions.iter().any(|a| code_low.contains(a.as_str())) {
            sink.push_raw("SC-CI-001", "warning", rel, lineno, "Deprecated legacy GitHub Action pin detected (Node 12/16 runtime sunset).", "Upgrade to v4+ action tags or pinned commit SHAs.", None)?;
        } else if contains_uses_key(&code_low)
            && node20_actions.iter().any(|a| code_low.contains(a.as_str()))
        {
            sink.push_raw("SC-CI-002", "warning", rel, lineno, "Deprecated Node-20 GitHub Action pin detected ahead of runner sunset.", "Pin Node-24 compatible v7 action commit SHAs ahead of the Node-20 runner sunset.", None)?;
        }
        if has_workflow_eol_python(code_part) {
            sink.push_raw("SC-PY-001", "warning", rel, lineno, "End-of-life Python version (<3.10) configured in GitHub workflow.", "Upgrade python-version to '3.14' or '3.13'.", None)?;
        }
        if contains_eol_node_ver(code_part) {
            sink.push_raw("SC-NODE-001", "warning", rel, lineno, "End-of-life Node.js version configured in GitHub workflow.", "Upgrade node-version to '22' or '24'.", None)?;
        }
    }
    Ok(())
}

fn check_manifest_or_code_file(
    path: &Path,
    rel: &str,
    text: &str,
    sink: &mut FindingSink<'_>,
    manifest_deps: Option<&[DepEntry]>,
) -> io::Result<()> {
    let fname_cow = path
        .file_name()
        .map(|s| s.to_string_lossy())
        .unwrap_or_default();
    let fname = fname_cow.as_ref();
    let fname_low = fname.to_ascii_lowercase();
    let ext_low = path
        .extension()
        .map(|s| s.to_string_lossy().to_ascii_lowercase())
        .unwrap_or_default();

    let legacy_mor_pkg = ["lemon", "squeezy"].concat();
    let legacy_mor_host = ["api.", "lemonsqueezy.com"].concat();
    let retired_models = [
        ["gpt-", "3.5-turbo"].concat(),
        ["text-davinci-", "003"].concat(),
        ["claude-", "2.0"].concat(),
        ["claude-", "2.1"].concat(),
        ["claude-instant-", "1.2"].concat(),
    ];

    let is_dockerfile = fname_low == "dockerfile"
        || fname_low.starts_with("dockerfile.")
        || ext_low == "dockerfile";
    let is_env_ver_file =
        matches!(fname_low.as_str(), ".python-version" | ".nvmrc" | ".node-version")
            || is_dockerfile;
    let is_manifest = is_manifest_filename(fname, &ext_low) || is_env_ver_file;
    let is_cve_manifest = is_cve_manifest_filename(fname, &ext_low);
    let is_config_sec_target = is_dot_env_or_vars_file(fname)
        || matches!(fname_low.as_str(), ".ruby-version" | ".tool-versions" | "netlify.toml" | "fly.toml" | "samconfig.toml")
        || matches!(ext_low.as_str(), "tf" | "tfvars" | "hcl" | "bicep" | "yml" | "yaml" | "svg" | "html" | "htm" | "xml");
    let is_shell_sec_target = matches!(ext_low.as_str(), "sh" | "bash" | "zsh");
    let is_code_target = is_code_ext(&ext_low);

    if !is_manifest && !is_config_sec_target && !is_code_target {
        return Ok(());
    }

    let lines = split_universal_lines_bounded(text, MAX_FILE_LINES)?;

    if is_manifest {
        if is_cve_manifest {
            let exploited_cve_pins = [
                ("urllib3", "1.26.4", ["urllib3==", "1.26.4"].concat(), "Upgrade urllib3 to >=2.2.2 immediately (active CVE proxy header exposure)."),
                ("urllib3", "2.0.2", ["urllib3==", "2.0.2"].concat(), "Upgrade urllib3 to >=2.2.2 immediately (active CVE exposure)."),
                ("aiohttp", "3.8.4", ["aiohttp==", "3.8.4"].concat(), "Upgrade aiohttp to >=3.10.11 (active request smuggling / path traversal CVEs)."),
                ("cryptography", "41.0.1", ["cryptography==", "41.0.1"].concat(), "Upgrade cryptography to >=43.0.1 (active OpenSSL / memory advisories)."),
                ("next", "14.1.0", ["\"next\": \"", "14.1.0\""].concat(), "Upgrade next to >=14.2.35 immediately (active middleware auth bypass CVE-2025-29927)."),
                ("next", "15.0.0", ["\"next\": \"", "15.0.0\""].concat(), "Upgrade next to >=15.2.3 immediately (active middleware auth bypass CVE-2025-29927)."),
                ("react-server-dom-webpack", "19.0.0", ["\"react-server-dom-webpack\": \"", "19.0.0\""].concat(), "Upgrade react-server-dom-webpack to >=19.0.1 immediately (CISA KEV RCE)."),
                ("langchain", "0.0.200", ["langchain==", "0.0.200"].concat(), "Upgrade langchain to >=0.3.x immediately (critical deserialization CVEs)."),
            ];
            let owned;
            let deps: &[DepEntry] = if let Some(d) = manifest_deps {
                d
            } else {
                owned = extract_manifest_dependencies(&fname_low, &ext_low, text)?;
                &owned
            };
            for dep in deps {
                for (pin_pkg, pin_ver, pin_label, cve_fix) in &exploited_cve_pins {
                    let pr = ParsedManifestRule {
                        pkg: (*pin_pkg).to_string(),
                        ver: (*pin_ver).to_string(),
                        requires_caret: false,
                        is_prefix: false,
                        is_colon_fb: false,
                    };
                    if dep_matches_pin(dep, &pr) {
                        sink.ensure_slot()?;
sink.push_raw("SC-CVE-001", "error", rel, dep.line, &format!("Actively exploited dependency pin detected ({pin_label})."), cve_fix, None)?;
                        break;
                    }
                }
            }
        }
        for (idx, line) in lines.iter().enumerate() {
            let lineno = idx + 1;
            let lower = line.to_ascii_lowercase();
            if lower.contains(&legacy_mor_pkg) {
                sink.push_raw("SC-PAY-001", "error", rel, lineno, "Sunsetting Merchant of Record dependency detected (terminates March 31, 2027).", "Migrate billing integration to Polar.sh or Stripe Managed Payments.", None)?;
            }
            if fname_low == "pyproject.toml" {
                let toml_code = strip_hash_comment_outside_quotes(line);
                let toml_low = toml_code.to_ascii_lowercase();
                let mut rp_pos = 0usize;
                while let Some(rel_idx) = toml_low[rp_pos..].find("requires-python") {
                    let pos = rp_pos + rel_idx;
                    let after_key = toml_code[pos + "requires-python".len()..].trim_start();
                    if let Some(val) = after_key.strip_prefix('=') {
                        if contains_eol_python_ver(val) {
                            sink.push_raw("SC-PY-001", "warning", rel, lineno, "End-of-life Python floor (<3.10) declared in pyproject.toml.", "Raise requires-python to >=3.11.", None)?;
                            break;
                        }
                    }
                    rp_pos = pos + "requires-python".len();
                }
            }
            if fname_low.starts_with("requirements") && is_eol_python_requirements_line(&lower) {
                sink.push_raw("SC-PY-001", "warning", rel, lineno, "End-of-life Python pin (<3.10) declared in requirements.", "Upgrade Python target to >=3.11.", None)?;
            }
            if (fname_low == ".python-version" && is_eol_python_version_file_line(line))
                || (is_dockerfile && contains_eol_python_prefix(&lower, "python:3"))
            {
                sink.push_raw("SC-PY-001", "warning", rel, lineno, "End-of-life Python floor (<3.10) declared in manifest.", "Raise Python version floor to >=3.11.", None)?;
            }
            if (matches!(fname_low.as_str(), ".nvmrc" | ".node-version")
                && is_eol_node_file_line(line))
                || (is_dockerfile && contains_eol_node_ver(line))
            {
                sink.push_raw("SC-NODE-001", "warning", rel, lineno, "End-of-life Node.js runtime referenced in manifest.", "Upgrade Node.js runtime to active LTS (>=22).", None)?;
            }
            if has_live_secret_pattern(line) {
                sink.push_raw("SC-SEC-001", "error", rel, lineno, "Hardcoded credential pattern detected in manifest.", "Remove secret from committed file and rotate immediately.", None)?;
            }
        }
        if !is_code_target {
            return Ok(());
        }
    }

    if is_config_sec_target {
        for (idx, line) in lines.iter().enumerate() {
            if has_live_secret_pattern(line) {
                sink.push_raw("SC-SEC-001", "error", rel, idx + 1, "Hardcoded credential pattern detected in manifest.", "Remove secret from committed file and rotate immediately.", None)?;
            }
        }
        return Ok(());
    }

    if is_code_target {
        for (idx, line) in lines.iter().enumerate() {
            let lineno = idx + 1;
            if has_live_secret_pattern(line) {
                sink.push_raw("SC-SEC-001", "error", rel, lineno, "Hardcoded credential pattern detected in source code.", "Load secrets exclusively from environment variables or Worker secret bindings.", None)?;
            }
            if is_shell_sec_target
                || line_is_non_code_comment(line.trim_start(), fname, &ext_low)
            {
                continue;
            }
            let line_low = line.to_ascii_lowercase();
            if line_low.contains(&legacy_mor_host) {
                sink.push_raw("SC-PAY-001", "error", rel, lineno, "Sunsetting LemonSqueezy API endpoint referenced in code.", "Migrate billing API endpoints to Polar.sh or Stripe Managed Payments.", None)?;
            }
            if retired_models.iter().any(|m| line_low.contains(m)) {
                sink.push_raw("SC-AI-001", "error", rel, lineno, "Retired or legacy high-cost AI model identifier referenced in code.", "Migrate to deepseek-v3, gpt-4.1-mini, or gemini-2.5-flash (see StackCaliper benchmarks).", Some(42))?;
            }
        }
    }
    Ok(())
}

fn find_git_repo_and_dir(start_dir: &Path) -> Option<(PathBuf, PathBuf)> {
    let mut cur = start_dir.canonicalize().ok()?;
    loop {
        let dot_git = cur.join(".git");
        if let Ok(gmeta) = fs::symlink_metadata(&dot_git) {
            let gft = gmeta.file_type();
            if gft.is_symlink() {
                return None;
            }
            if gft.is_dir() {
                return Some((cur, dot_git));
            }
            if gft.is_file() {
                let raw = read_bounded_bytes(&dot_git, 4096).ok()?;
                let txt = String::from_utf8_lossy(&raw);
                for line in split_universal_lines(&txt) {
                    if let Some(rest) = line.strip_prefix("gitdir:") {
                        let raw_gd = rest.trim();
                        if raw_gd.is_empty() {
                            return None;
                        }
                        let gd_path = Path::new(raw_gd);
                        let gd_abs = if gd_path.is_absolute() {
                            gd_path.to_path_buf()
                        } else {
                            cur.join(gd_path)
                        };
                        let mut chk = PathBuf::new();
                        for comp in gd_abs.components() {
                            match comp {
                                Component::ParentDir => {
                                    chk.pop();
                                }
                                Component::CurDir => {}
                                _ => {
                                    chk.push(comp.as_os_str());
                                    let cm = fs::symlink_metadata(&chk).ok()?;
                                    if cm.file_type().is_symlink() {
                                        return None;
                                    }
                                }
                            }
                        }
                        let gd_meta = fs::symlink_metadata(&chk).ok()?;
                        if gd_meta.file_type().is_symlink() || !gd_meta.file_type().is_dir() {
                            return None;
                        }
                        return Some((cur, chk));
                    }
                }
                return None;
            }
            return None;
        }
        if !cur.pop() {
            return None;
        }
    }
}

fn parse_git_index(index_path: &Path) -> Option<(BTreeSet<String>, BTreeSet<String>)> {
    let idx = read_bounded_bytes(index_path, MAX_GIT_INDEX_BYTES).ok()?;
    if idx.len() < 32 || &idx[0..4] != b"DIRC" {
        return None;
    }
    let version = u32::from_be_bytes([idx[4], idx[5], idx[6], idx[7]]);
    if !matches!(version, 2 | 3) {
        return None;
    }
    let entry_count = u32::from_be_bytes([idx[8], idx[9], idx[10], idx[11]]) as usize;
    if entry_count > MAX_GIT_INDEX_ENTRIES {
        return None;
    }
    let end_limit = idx.len().checked_sub(20)?;
    let mut tracked_files = BTreeSet::new();
    let mut tracked_dirs = BTreeSet::new();
    let mut offset = 12usize;
    for _ in 0..entry_count {
        if offset.checked_add(62)? > end_limit {
            return None;
        }
        let mode = u32::from_be_bytes([
            idx[offset + 24],
            idx[offset + 25],
            idx[offset + 26],
            idx[offset + 27],
        ]);
        if (mode & 0o170000) == 0o040000 {
            return None;
        }
        let flags = u16::from_be_bytes([idx[offset + 60], idx[offset + 61]]);
        let hdr_len = if version >= 3 && (flags & 0x4000) != 0 {
            64
        } else {
            62
        };
        let name_start = offset.checked_add(hdr_len)?;
        if name_start >= end_limit {
            return None;
        }
        let nul_rel = idx[name_start..end_limit].iter().position(|b| *b == 0)?;
        if nul_rel == 0 {
            return None;
        }
        let nul_pos = name_start + nul_rel;
        let entry_path = String::from_utf8_lossy(&idx[name_start..nul_pos]).into_owned();
        let mut slash = entry_path.rfind('/');
        while let Some(pos) = slash {
            if pos == 0 {
                break;
            }
            let parent = entry_path[..pos].to_string();
            if !tracked_dirs.insert(parent.clone()) {
                break;
            }
            slash = parent.rfind('/');
        }
        tracked_files.insert(entry_path);
        let raw_len = (nul_pos - offset) + 1;
        let padded_len = (raw_len + 7) & !7;
        offset = offset.checked_add(padded_len)?;
        if offset > end_limit {
            return None;
        }
    }
    while offset + 8 <= end_limit {
        let sig = &idx[offset..offset + 4];
        let ext_sz = u32::from_be_bytes([
            idx[offset + 4],
            idx[offset + 5],
            idx[offset + 6],
            idx[offset + 7],
        ]) as usize;
        if sig == b"link" || sig == b"sdir" {
            return None;
        }
        offset = offset.checked_add(8)?.checked_add(ext_sz)?;
        if offset > end_limit {
            return None;
        }
    }
    Some((tracked_files, tracked_dirs))
}

fn match_char_class(pat: &[char], start: usize, ch: char) -> Option<(bool, usize)> {
    let mut i = start + 1;
    let n = pat.len();
    if i >= n {
        return None;
    }
    let mut neg = false;
    if pat[i] == '!' || pat[i] == '^' {
        neg = true;
        i += 1;
    }
    let mut matched = false;
    let mut first = true;
    while i < n {
        let mut c = pat[i];
        if c == ']' && !first {
            return Some((if neg { !matched } else { matched }, i + 1));
        }
        first = false;
        if c == '\\' && i + 1 < n {
            i += 1;
            c = pat[i];
        }
        if i + 2 < n && pat[i + 1] == '-' && pat[i + 2] != ']' {
            let (end_c, step) = if pat[i + 2] == '\\' && i + 3 < n {
                (pat[i + 3], 4)
            } else {
                (pat[i + 2], 3)
            };
            if c <= ch && ch <= end_c {
                matched = true;
            }
            i += step;
        } else {
            if ch == c {
                matched = true;
            }
            i += 1;
        }
    }
    None
}

/// Iterative O(N*M) gitignore glob matcher supporting *, ?, [...], **/, and /** without recursion.
fn glob_match_iter(pat_str: &str, text_str: &str) -> bool {
    let pat: Vec<char> = pat_str.chars().collect();
    let text: Vec<char> = text_str.chars().collect();
    let pn = pat.len();
    let tn = text.len();
    let mut dp = vec![false; tn + 1];
    let mut ndp = vec![false; tn + 1];
    dp[0] = true;
    let mut pi = 0usize;
    while pi < pn {
        ndp.fill(false);
        if pi + 2 < pn && pat[pi] == '*' && pat[pi + 1] == '*' && pat[pi + 2] == '/' {
            let mut acc = false;
            for ti in 0..=tn {
                if dp[ti] {
                    acc = true;
                    ndp[ti] = true;
                }
                if acc && ti < tn && text[ti] == '/' {
                    ndp[ti + 1] = true;
                }
            }
            pi += 3;
        } else if pi + 1 < pn && pat[pi] == '*' && pat[pi + 1] == '*' {
            let mut acc = false;
            for ti in 0..=tn {
                if dp[ti] {
                    acc = true;
                }
                ndp[ti] = acc;
            }
            pi += 2;
        } else if pat[pi] == '*' {
            for ti in 0..=tn {
                if dp[ti] || (ti > 0 && ndp[ti - 1] && text[ti - 1] != '/') {
                    ndp[ti] = true;
                }
            }
            pi += 1;
        } else if pat[pi] == '?' {
            for ti in 0..tn {
                if dp[ti] && text[ti] != '/' {
                    ndp[ti + 1] = true;
                }
            }
            pi += 1;
        } else if pat[pi] == '[' {
            if let Some((_, next_pi)) = match_char_class(&pat, pi, 'a') {
                for ti in 0..tn {
                    if dp[ti] && text[ti] != '/' {
                        if let Some((hit, _)) = match_char_class(&pat, pi, text[ti]) {
                            if hit {
                                ndp[ti + 1] = true;
                            }
                        }
                    }
                }
                pi = next_pi;
            } else {
                for ti in 0..tn {
                    if dp[ti] && text[ti] == '[' {
                        ndp[ti + 1] = true;
                    }
                }
                pi += 1;
            }
        } else {
            if pat[pi] == '\\' && pi + 1 < pn {
                pi += 1;
            }
            let lit = pat[pi];
            for ti in 0..tn {
                if dp[ti] && text[ti] == lit {
                    ndp[ti + 1] = true;
                }
            }
            pi += 1;
        }
        std::mem::swap(&mut dp, &mut ndp);
    }
    dp[tn]
}

#[derive(Clone)]
struct GitignoreRule {
    pat: String,
    negated: bool,
    dir_only: bool,
    anchored: bool,
}

fn parse_gitignore_rule(raw_line: &str) -> Option<GitignoreRule> {
    let line = raw_line.trim_end_matches('\r');
    let bytes = line.as_bytes();
    let mut end = bytes.len();
    while end > 0 && bytes[end - 1] == b' ' {
        let mut bs = 0usize;
        let mut k = end as isize - 2;
        while k >= 0 && bytes[k as usize] == b'\\' {
            bs += 1;
            k -= 1;
        }
        if bs % 2 == 1 {
            break;
        }
        end -= 1;
    }
    let mut s = &line[..end];
    if s.is_empty() || s.starts_with('#') {
        return None;
    }
    let mut negated = false;
    if let Some(rest) = s.strip_prefix('!') {
        negated = true;
        s = rest;
    } else if s.starts_with("\\#") || s.starts_with("\\!") {
        s = &s[1..];
    }
    if s.is_empty() {
        return None;
    }
    let dir_only = s.ends_with('/');
    if dir_only {
        s = s.trim_end_matches('/');
    }
    if s.is_empty() {
        return None;
    }
    let anchored = s.starts_with('/') || s.contains('/');
    let pat = s.trim_start_matches('/');
    if pat.is_empty() {
        return None;
    }
    Some(GitignoreRule {
        pat: pat.to_string(),
        negated,
        dir_only,
        anchored,
    })
}

struct GitRepoState {
    repo_root: PathBuf,
    tracked_files: BTreeSet<String>,
    tracked_dirs: BTreeSet<String>,
    gi_cache: BTreeMap<String, Option<Rc<[GitignoreRule]>>>,
    gi_total_rules: usize,
    dir_ignore_cache: BTreeMap<String, bool>,
}

impl GitRepoState {
    fn load(root: &Path) -> Option<Self> {
        let (repo_root, gitdir) = find_git_repo_and_dir(root)?;
        let (tracked_files, tracked_dirs) = parse_git_index(&gitdir.join("index"))?;
        Some(Self {
            repo_root,
            tracked_files,
            tracked_dirs,
            gi_cache: BTreeMap::new(),
            gi_total_rules: 0,
            dir_ignore_cache: BTreeMap::new(),
        })
    }

    fn load_rules_for_dir(&mut self, gi_dir_rel: &str) -> Option<Rc<[GitignoreRule]>> {
        if !self.gi_cache.contains_key(gi_dir_rel) {
            if self.gi_cache.len() >= MAX_GITIGNORE_CACHE_FILES {
                return None;
            }
            let gi_path = if gi_dir_rel.is_empty() {
                self.repo_root.join(".gitignore")
            } else {
                self.repo_root.join(gi_dir_rel).join(".gitignore")
            };
            let entry: Option<Rc<[GitignoreRule]>> = match fs::symlink_metadata(&gi_path) {
                Ok(meta) if meta.file_type().is_file() => {
                    match read_bounded_bytes(&gi_path, MAX_GITIGNORE_BYTES) {
                        Ok(raw) => {
                            let text = decode_scannable_bytes(&raw);
                            let mut rules = Vec::new();
                            let mut overflow = false;
                            for ln in split_universal_lines(&text) {
                                if let Some(r) = parse_gitignore_rule(ln) {
                                    if r.pat.len() > MAX_GITIGNORE_PAT_LEN
                                        || rules.len() >= MAX_GITIGNORE_RULES
                                    {
                                        overflow = true;
                                        break;
                                    }
                                    rules.push(r);
                                }
                            }
                            if overflow || self.gi_total_rules.saturating_add(rules.len()) > MAX_GITIGNORE_TOTAL_RULES {
                                None
                            } else {
                                self.gi_total_rules += rules.len();
                                Some(Rc::from(rules))
                            }
                        }
                        Err(_) => None,
                    }
                }
                Ok(_) => None,
                Err(err) if err.kind() == io::ErrorKind::NotFound => Some(Rc::from(Vec::new())),
                Err(_) => None,
            };
            self.gi_cache.insert(gi_dir_rel.to_string(), entry);
        }
        self.gi_cache.get(gi_dir_rel).and_then(|o| o.clone())
    }

    fn is_ignored_exact(&mut self, repo_rel: &str, is_dir: bool) -> bool {
        let fname = repo_rel.rsplit('/').next().unwrap_or(repo_rel);
        let segs: Vec<&str> = repo_rel.split('/').collect();
        let mut gi_dirs = vec![String::new()];
        let mut acc = Vec::new();
        for seg in &segs[..segs.len().saturating_sub(1)] {
            acc.push(*seg);
            gi_dirs.push(acc.join("/"));
        }
        let mut ignored = false;
        for gd in gi_dirs {
            let rules_owned: Rc<[GitignoreRule]> = match self.load_rules_for_dir(&gd) {
                Some(r) => r,
                None => return false,
            };
            let local_rel = if gd.is_empty() {
                repo_rel
            } else {
                match repo_rel
                    .strip_prefix(&gd)
                    .and_then(|r| r.strip_prefix('/'))
                {
                    Some(l) => l,
                    None => continue,
                }
            };
            for r in rules_owned.iter() {
                if r.dir_only && !is_dir {
                    continue;
                }
                let hit = if r.anchored || r.pat.contains("**") {
                    glob_match_iter(&r.pat, local_rel)
                } else {
                    glob_match_iter(&r.pat, fname) || glob_match_iter(&r.pat, local_rel)
                };
                if hit {
                    ignored = !r.negated;
                }
            }
        }
        ignored
    }

    fn is_ignored(&mut self, repo_rel: &str, is_dir: bool) -> bool {
        if is_dir {
            if let Some(&cached) = self.dir_ignore_cache.get(repo_rel) {
                return cached;
            }
        }
        let segs: Vec<&str> = repo_rel.split('/').collect();
        let mut acc = Vec::new();
        for seg in &segs[..segs.len().saturating_sub(1)] {
            acc.push(*seg);
            let parent_rel = acc.join("/");
            let parent_ign = if let Some(&cached) = self.dir_ignore_cache.get(&parent_rel) {
                cached
            } else {
                let res = self.is_ignored_exact(&parent_rel, true);
                self.dir_ignore_cache.insert(parent_rel.clone(), res);
                res
            };
            if parent_ign {
                if is_dir {
                    self.dir_ignore_cache.insert(repo_rel.to_string(), true);
                }
                return true;
            }
        }
        let final_ign = self.is_ignored_exact(repo_rel, is_dir);
        if is_dir {
            self.dir_ignore_cache.insert(repo_rel.to_string(), final_ign);
        }
        final_ign
    }
}

fn scan_single_file(
    read_path: &Path,
    logical_path: &Path,
    rel: &str,
    sink: &mut FindingSink<'_>,
    force_content_wf: bool,
    total_bytes: Option<&AtomicUsize>,
    live_rules: &[LiveOverlayRule],
) -> io::Result<()> {
    if rel.len() > MAX_REL_PATH_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("Relative path exceeds maximum safe limit ({MAX_REL_PATH_BYTES} bytes)"),
        ));
    }
    let raw_bytes = read_bounded_bytes(read_path, MAX_SCANNABLE_FILE_BYTES)?;
    if let Some(counter) = total_bytes {
        let prev = counter.fetch_add(raw_bytes.len(), Ordering::Relaxed);
        if prev.saturating_add(raw_bytes.len()) > MAX_TOTAL_SCANNED_BYTES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("Total scanned byte budget exceeded ({MAX_TOTAL_SCANNED_BYTES} bytes)"),
            ));
        }
    }
    let fname_cow = logical_path
        .file_name()
        .map(|s| s.to_string_lossy())
        .unwrap_or_default();
    let fname = fname_cow.as_ref();
    let fname_low = fname.to_ascii_lowercase();
    let ext_low = logical_path
        .extension()
        .map(|s| s.to_string_lossy().to_ascii_lowercase())
        .unwrap_or_default();
    let is_json_man = matches!(
        fname_low.as_str(),
        "package.json" | "package-lock.json" | "composer.json" | "composer.lock" | "pipfile.lock"
    );
    let text = if is_json_man {
        decode_json_manifest_strict(&raw_bytes, logical_path)?
    } else {
        decode_scannable_bytes(&raw_bytes)
    };
    if matches!(
        fname_low.as_str(),
        "wrangler.toml" | "wrangler.jsonc" | "wrangler.json"
    ) {
        check_wrangler_file(logical_path, rel, &raw_bytes, sink)?;
        run_compiled_rules_on_file(logical_path, rel, &text, false, sink, None, live_rules)?;
        return Ok(());
    }
    let mut is_wf = is_workflow_or_action_path(logical_path);
    if !is_wf && force_content_wf && matches!(ext_low.as_str(), "yml" | "yaml") {
        is_wf = (text.contains("runs-on:") && text.contains("steps:"))
            || (text.contains("on:") && text.contains("jobs:"));
    }
    if is_wf {
        check_workflow_file(rel, &text, sink)?;
        run_compiled_rules_on_file(logical_path, rel, &text, true, sink, None, live_rules)?;
    } else {
        let deps = if is_manifest_filename(fname, &ext_low) {
            Some(extract_manifest_dependencies(&fname_low, &ext_low, &text)?)
        } else {
            None
        };
        check_manifest_or_code_file(logical_path, rel, &text, sink, deps.as_deref())?;
        run_compiled_rules_on_file(logical_path, rel, &text, false, sink, deps.as_deref(), live_rules)?;
    }
    Ok(())
}

enum WorkerFileResult {
    Done(Vec<GuardFinding>),
    Deferred,
    Err(io::Error),
}

struct FileScanOutcome {
    idx: usize,
    result: WorkerFileResult,
}

fn parse_pos_usize_env(name: &str) -> Option<usize> {
    std::env::var(name)
        .ok()
        .and_then(|v| v.trim().parse::<usize>().ok())
        .filter(|&n| n >= 1)
}

fn env_nonempty(name: &str) -> bool {
    std::env::var(name).ok().is_some_and(|v| !v.trim().is_empty())
}

fn resolve_guard_worker_threads(file_count: usize, requested: Option<usize>) -> usize {
    if file_count < 4 {
        return 1;
    }
    if let Some(req) = requested {
        return req.clamp(1, 32).min(file_count);
    }
    if env_nonempty("PYTEST_XDIST_WORKER") || env_nonempty("STACKCALIPER_TEST_SHARD_WORKER") {
        return 1;
    }
    let raw = parse_pos_usize_env("STACKCALIPER_WORKERS")
        .or_else(|| parse_pos_usize_env("STACKCALIPER_MAX_WORKERS"))
        .or_else(|| parse_pos_usize_env("GH_RUNNER_MAX_WORKERS"))
        .or_else(|| parse_pos_usize_env("RAYON_NUM_THREADS"))
        .unwrap_or_else(|| std::thread::available_parallelism().map(|n| n.get()).unwrap_or(1));
    raw.clamp(1, 24).min(file_count)
}

#[cfg(test)]
fn scan_candidates_with_workers(
    scannable: &[(PathBuf, PathBuf, String)],
    workers: usize,
) -> io::Result<Vec<GuardFinding>> {
    scan_candidates_with_workers_and_live(scannable, workers, &[])
}

fn scan_candidates_with_workers_and_live(
    scannable: &[(PathBuf, PathBuf, String)],
    workers: usize,
    live_rules: &[LiveOverlayRule],
) -> io::Result<Vec<GuardFinding>> {
    if scannable.is_empty() {
        return Ok(Vec::new());
    }
    let total_bytes = AtomicUsize::new(0);
    if workers <= 1 || scannable.len() < 4 {
        let mut out = Vec::new();
        for (read_path, logical_path, rel) in scannable {
            let mut sink = FindingSink::new(&mut out, None);
            scan_single_file(read_path, logical_path, rel, &mut sink, false, Some(&total_bytes), live_rules)?;
        }
        return Ok(out);
    }
    let next_idx = AtomicUsize::new(0);
    let abort_idx = AtomicUsize::new(usize::MAX);
    let global_findings = AtomicUsize::new(0);
    let committed_findings = AtomicUsize::new(0);
    let max_committed_idx = AtomicUsize::new(0);
    let mut outcomes: Vec<FileScanOutcome> = std::thread::scope(|scope| -> io::Result<Vec<FileScanOutcome>> {
        let handles: Vec<_> = (0..workers)
            .map(|_| {
                scope.spawn(|| {
                    let mut local = Vec::new();
                    loop {
                        let idx = next_idx.fetch_add(1, Ordering::Relaxed);
                        if idx >= scannable.len() || idx >= abort_idx.load(Ordering::SeqCst) {
                            break;
                        }
                        let (read_path, logical_path, rel) = &scannable[idx];
                        let mut file_findings = Vec::new();
                        let mut sink = FindingSink::new(&mut file_findings, Some(&global_findings));
                        let scan_res = scan_single_file(read_path, logical_path, rel, &mut sink, false, Some(&total_bytes), live_rules);
                        let deferred = sink.deferred_by_global;
                        if deferred {
                            let freed = file_findings.len();
                            drop(file_findings);
                            if freed > 0 {
                                global_findings.fetch_sub(freed, Ordering::Relaxed);
                            }
                            local.push(FileScanOutcome { idx, result: WorkerFileResult::Deferred });
                        } else if let Err(err) = scan_res {
                            let freed = file_findings.len();
                            drop(file_findings);
                            if freed > 0 {
                                global_findings.fetch_sub(freed, Ordering::Relaxed);
                            }
                            abort_idx.fetch_min(idx, Ordering::SeqCst);
                            local.push(FileScanOutcome { idx, result: WorkerFileResult::Err(err) });
                        } else {
                            let k = file_findings.len();
                            if k > 0 {
                                max_committed_idx.fetch_max(idx, Ordering::SeqCst);
                                let prev_c = committed_findings.fetch_add(k, Ordering::SeqCst);
                                if prev_c.saturating_add(k) > MAX_FINDINGS {
                                    let cutoff = max_committed_idx.load(Ordering::SeqCst).saturating_add(1);
                                    abort_idx.fetch_min(cutoff, Ordering::SeqCst);
                                }
                            }
                            local.push(FileScanOutcome { idx, result: WorkerFileResult::Done(file_findings) });
                        }
                    }
                    local
                })
            })
            .collect();
        let mut merged = Vec::with_capacity(scannable.len());
        let mut join_err: Option<io::Error> = None;
        for h in handles {
            match h.join() {
                Ok(chunk) => merged.extend(chunk),
                Err(_) => {
                    abort_idx.store(0, Ordering::SeqCst);
                    if join_err.is_none() {
                        join_err = Some(io::Error::other("Guard worker thread panicked"));
                    }
                }
            }
        }
        if let Some(err) = join_err {
            return Err(err);
        }
        Ok(merged)
    })?;
    outcomes.sort_by_key(|o| o.idx);
    let mut out = Vec::new();
    for item in outcomes {
        match item.result {
            WorkerFileResult::Done(vec) => {
                for f in vec {
                    push_finding(&mut out, f)?;
                }
            }
            WorkerFileResult::Err(err) => return Err(err),
            WorkerFileResult::Deferred => {
                let (read_path, logical_path, rel) = &scannable[item.idx];
                let mut seq_sink = FindingSink::new(&mut out, None);
                scan_single_file(read_path, logical_path, rel, &mut seq_sink, false, None, live_rules)?;
            }
        }
    }
    Ok(out)
}

/// Scan a directory tree or single file cleanly and return sorted findings.
pub fn scan_repository(target: &Path) -> io::Result<Vec<GuardFinding>> {
    scan_repository_with_live_rules(target, None, &[])
}

/// Scan a directory tree or single file using an optional explicit worker thread count.
pub fn scan_repository_with_workers(target: &Path, requested_workers: Option<usize>) -> io::Result<Vec<GuardFinding>> {
    scan_repository_with_live_rules(target, requested_workers, &[])
}

/// Scan a directory tree or single file with optional worker count and verified SC-LIVE-* overlay rules.
pub fn scan_repository_with_live_rules(
    target: &Path,
    requested_workers: Option<usize>,
    live_rules: &[LiveOverlayRule],
) -> io::Result<Vec<GuardFinding>> {
    let lmeta = fs::symlink_metadata(target).map_err(|e| {
        io::Error::new(
            io::ErrorKind::NotFound,
            format!(
                "Guard target path does not exist: {} ({})",
                sanitize_log_field(&target.to_string_lossy()),
                sanitize_log_field(&e.to_string())
            ),
        )
    })?;
    if lmeta.file_type().is_symlink() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "Refusing to scan top-level symbolic link target: {}",
                sanitize_log_field(&target.to_string_lossy())
            ),
        ));
    }
    if !(lmeta.file_type().is_file() || lmeta.file_type().is_dir()) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "Guard target must be a regular file or directory: {}",
                sanitize_log_field(&target.to_string_lossy())
            ),
        ));
    }

    let root = target.canonicalize()?;
    let mut findings = Vec::new();

    if root.is_file() {
        let rel = root
            .file_name()
            .map(|s| s.to_string_lossy().into_owned())
            .unwrap_or_else(|| "target".to_string());
        { let mut sink = FindingSink::new(&mut findings, None); scan_single_file(&root, &root, &rel, &mut sink, true, None, live_rules)?; }
    } else {
        let mut git_state = GitRepoState::load(&root);
        let mut candidates: Vec<(PathBuf, PathBuf, String)> = Vec::new();
        let mut visited_dirs: BTreeSet<(PathBuf, u8, bool, bool)> = BTreeSet::new();
        visited_dirs.insert((root.clone(), 0, false, true));
        let mut stack: Vec<(PathBuf, PathBuf, usize, bool, bool, u8, bool)> =
            vec![(root.clone(), root.clone(), 0, false, false, 0, false)];
        while let Some((read_dir, logical_dir, depth, in_cache_subtree, in_nested_repo, wf_ctx, in_symlink_subtree)) =
            stack.pop()
        {
            if depth > MAX_SCAN_DEPTH {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!(
                        "Directory nesting exceeds maximum scan depth ({MAX_SCAN_DEPTH}): {}",
                        sanitize_log_field(&logical_dir.to_string_lossy())
                    ),
                ));
            }
            let mut entries: Vec<PathBuf> = Vec::new();
            for entry_res in fs::read_dir(&read_dir)? {
                if entries.len() >= MAX_DIR_ENTRIES {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        format!("Directory exceeds maximum entry limit ({MAX_DIR_ENTRIES})"),
                    ));
                }
                entries.push(entry_res?.path());
            }
            entries.sort();
            for epath in entries {
                let ename = epath
                    .file_name()
                    .map(|s| s.to_string_lossy().into_owned())
                    .unwrap_or_default();
                if ename.eq_ignore_ascii_case(".git") {
                    continue;
                }
                let logical_epath = logical_dir.join(&ename);
                let emeta = fs::symlink_metadata(&epath).map_err(|e| {
                    io::Error::new(
                        e.kind(),
                        format!(
                            "Failed reading metadata for {}: {}",
                            sanitize_log_field(&logical_epath.to_string_lossy()),
                            sanitize_log_field(&e.to_string())
                        ),
                    )
                })?;
                let is_symlink_entry = emeta.file_type().is_symlink();
                let (read_path, resolved_meta) = if is_symlink_entry {
                    let target_canon = epath.canonicalize().map_err(|e| {
                        io::Error::new(
                            io::ErrorKind::InvalidInput,
                            format!(
                                "Broken or looping symbolic link {}: {}",
                                sanitize_log_field(&logical_epath.to_string_lossy()),
                                sanitize_log_field(&e.to_string())
                            ),
                        )
                    })?;
                    if !target_canon.starts_with(&root) {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidInput,
                            format!(
                                "Symbolic link escapes scan root: {}",
                                sanitize_log_field(&logical_epath.to_string_lossy())
                            ),
                        ));
                    }
                    if target_canon.strip_prefix(&root).unwrap_or(&target_canon).components().any(|c| {
                        matches!(c, Component::Normal(s) if s.to_string_lossy().eq_ignore_ascii_case(".git"))
                    }) {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidInput,
                            format!(
                                "Symbolic link targets .git metadata: {}",
                                sanitize_log_field(&logical_epath.to_string_lossy())
                            ),
                        ));
                    }
                    let tm = fs::symlink_metadata(&target_canon)?;
                    if !(tm.file_type().is_file() || tm.file_type().is_dir()) {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidInput,
                            format!(
                                "Symbolic link targets non-regular entry: {}",
                                sanitize_log_field(&logical_epath.to_string_lossy())
                            ),
                        ));
                    }
                    (target_canon, tm)
                } else {
                    (epath.clone(), emeta)
                };
                let ft = resolved_meta.file_type();
                let rel_path = match logical_epath.strip_prefix(&root) {
                    Ok(r) => r,
                    Err(_) => continue,
                };
                let rel_posix = rel_path_to_posix(rel_path);
                if rel_posix.len() > MAX_REL_PATH_BYTES {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        format!("Relative path exceeds maximum safe limit ({MAX_REL_PATH_BYTES} bytes)"),
                    ));
                }
                let logical_repo_rel = git_state.as_ref().and_then(|gs| {
                    logical_epath
                        .strip_prefix(&root)
                        .ok()
                        .and_then(|sub| root.strip_prefix(&gs.repo_root).ok().map(|pfx| pfx.join(sub)))
                        .map(|full| rel_path_to_posix(&full))
                });
                let ename_low = ename.to_ascii_lowercase();
                if ft.is_dir() {
                    if depth + 1 > MAX_SCAN_DEPTH {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidInput,
                            format!(
                                "Directory nesting exceeds maximum scan depth ({MAX_SCAN_DEPTH}): {}",
                                sanitize_log_field(&logical_epath.to_string_lossy())
                            ),
                        ));
                    }
                    let next_wf_ctx = if ename_low == ".github" {
                        wf_ctx | 1
                    } else if (wf_ctx & 1) != 0 && matches!(ename_low.as_str(), "workflows" | "actions") {
                        wf_ctx | 2
                    } else {
                        wf_ctx & !1
                    };
                    let child_nested =
                        in_nested_repo || fs::symlink_metadata(read_path.join(".git")).is_ok();
                    let next_cache =
                        in_cache_subtree || CANDIDATE_CACHE_DIRS.contains(&ename.as_str());
                    let next_sym = in_symlink_subtree || is_symlink_entry;
                    let allow_gi_skip = !child_nested && !next_sym;
                    if next_cache && allow_gi_skip {
                        if let (Some(gs), Some(repo_rel)) =
                            (git_state.as_mut(), logical_repo_rel.as_deref())
                        {
                            if !repo_rel.is_empty()
                                && !gs.tracked_dirs.contains(repo_rel)
                                && gs.is_ignored(repo_rel, true)
                            {
                                continue;
                            }
                        }
                    }
                    let visit_key = (read_path.clone(), next_wf_ctx, next_cache, allow_gi_skip);
                    if is_symlink_entry {
                        if visited_dirs.contains(&visit_key) {
                            continue;
                        }
                        if visited_dirs.len() >= MAX_VISITED_DIRS {
                            return Err(io::Error::new(
                                io::ErrorKind::InvalidInput,
                                format!("Visited directory count exceeds limit ({MAX_VISITED_DIRS})"),
                            ));
                        }
                        visited_dirs.insert(visit_key);
                    } else if !visited_dirs.contains(&visit_key) {
                        if visited_dirs.len() >= MAX_VISITED_DIRS {
                            return Err(io::Error::new(
                                io::ErrorKind::InvalidInput,
                                format!("Visited directory count exceeds limit ({MAX_VISITED_DIRS})"),
                            ));
                        }
                        visited_dirs.insert(visit_key);
                    }
                    stack.push((
                        read_path,
                        logical_epath,
                        depth + 1,
                        next_cache,
                        child_nested,
                        next_wf_ctx,
                        next_sym,
                    ));
                } else if ft.is_file() {
                    if candidates.len() >= MAX_SCANNED_FILES {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidInput,
                            format!(
                                "Repository exceeds maximum scannable file limit ({MAX_SCANNED_FILES})"
                            ),
                        ));
                    }
                    let allow_gi_skip = !in_nested_repo && !in_symlink_subtree && !is_symlink_entry;
                    if allow_gi_skip {
                        if let (Some(gs), Some(repo_rel)) =
                            (git_state.as_mut(), logical_repo_rel.as_deref())
                        {
                            if !repo_rel.is_empty() && !gs.tracked_files.contains(repo_rel) {
                                if in_cache_subtree && gs.is_ignored(repo_rel, false) {
                                    continue;
                                }
                                if !LOCAL_ENV_TEMPLATES.contains(&ename_low.as_str())
                                    && is_dot_env_or_vars_file(&ename)
                                    && gs.is_ignored(repo_rel, false)
                                {
                                    continue;
                                }
                            }
                        }
                    }
                    candidates.push((read_path, logical_epath, rel_posix));
                }
            }
        }
        candidates.sort_by(|a, b| a.2.cmp(&b.2));
        let scannable: Vec<(PathBuf, PathBuf, String)> = candidates
            .into_iter()
            .filter(|(_, logical_path, _)| {
                let is_wf = is_workflow_or_action_path(logical_path);
                is_scannable_file(logical_path, is_wf)
            })
            .collect();
        let workers = resolve_guard_worker_threads(scannable.len(), requested_workers);
        for f in scan_candidates_with_workers_and_live(&scannable, workers, live_rules)? {
            push_finding(&mut findings, f)?;
        }
    }

    findings.sort_by(|a, b| {
        a.file_path
            .cmp(&b.file_path)
            .then_with(|| a.line.cmp(&b.line))
            .then_with(|| a.rule_id.cmp(&b.rule_id))
            .then_with(|| a.message.cmp(&b.message))
    });
    let mut seen: BTreeSet<(String, usize, String, String)> = BTreeSet::new();
    findings.retain(|f| {
        seen.insert((
            f.file_path.clone(),
            f.line,
            f.rule_id.clone(),
            f.message.clone(),
        ))
    });
    Ok(findings)
}

fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    let mut prev = '\0';
    for ch in s.chars() {
        let code = ch as u32;
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '#' => out.push_str("\\u0023"),
            ':' if prev == ':' => out.push_str("\\u003a"),
            _ if code < 0x20
                || (0x7F..=0x9F).contains(&code)
                || code == 0x2028
                || code == 0x2029
                || is_bidi_char(code) =>
            {
                out.push_str(&format!("\\u{code:04x}"));
            }
            c => out.push(c),
        }
        prev = ch;
    }
    out.push('"');
    out
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CategoryBreakdown {
    pub rules_checked: usize,
    pub findings: usize,
    pub points: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RiskSummary {
    pub count: usize,
    pub risk_score: u32,
    pub raw_score: u32,
    pub capped_at_100: bool,
    pub risk_grade: &'static str,
    pub remediation_sla: &'static str,
    pub sla_reason: String,
    pub error_count: usize,
    pub warning_count: usize,
    pub info_count: usize,
    pub active_rules_checked: usize,
    pub formula: &'static str,
    pub category_breakdown: BTreeMap<&'static str, CategoryBreakdown>,
}

pub fn compute_risk_summary(findings: &[GuardFinding]) -> RiskSummary {
    compute_risk_summary_with_live_rules(findings, &[])
}

pub fn compute_risk_summary_with_live_rules(
    findings: &[GuardFinding],
    live_rules: &[LiveOverlayRule],
) -> RiskSummary {
    let mut error_count = 0usize;
    let mut warning_count = 0usize;
    let mut info_count = 0usize;
    let mut immediate_sla = false;

    let mut category_breakdown: BTreeMap<&'static str, CategoryBreakdown> = BTreeMap::new();
    for &cat in CANONICAL_CATEGORIES {
        let builtin = match cat {
            "advisories" => 1,
            "ai_cost_drift" => 1,
            "eol_sunsets" => 3,
            "iac_ci_security" => 5,
            "secrets_credentials" => 1,
            _ => 0,
        };
        category_breakdown.insert(
            cat,
            CategoryBreakdown {
                rules_checked: builtin,
                findings: 0,
                points: 0,
            },
        );
    }
    for gr in GENERATED_RULES {
        if let Some(entry) = category_breakdown.get_mut(gr.category) {
            entry.rules_checked += 1;
        }
    }
    for lr in live_rules {
        if let Some(entry) = category_breakdown.get_mut(lr.category.as_str()) {
            entry.rules_checked += 1;
        }
    }

    for f in findings {
        if f.level == "error" {
            error_count += 1;
        } else if f.level == "warning" {
            warning_count += 1;
        } else {
            info_count += 1;
        }
        if f.rule_id.starts_with("SC-SEC-")
            || f.rule_id.starts_with("SC-CRED-")
            || f.rule_id.starts_with("SC-CVE-")
            || f.rule_id.starts_with("SC-LIVE-CRED-")
            || ((f.rule_id.starts_with("SC-ADV-") || f.rule_id.starts_with("SC-LIVE-ADV-")) && f.level == "error")
        {
            immediate_sla = true;
        }
        let cat = finding_category(&f.rule_id);
        if let Some(entry) = category_breakdown.get_mut(cat) {
            entry.findings += 1;
            entry.points += finding_points(&f.level);
        }
    }

    let raw_score = (error_count.saturating_mul(25)
        + warning_count.saturating_mul(10)
        + info_count.saturating_mul(3)) as u32;
    let risk_score = raw_score.min(100);
    let capped_at_100 = raw_score > 100;
    let risk_grade = match risk_score {
        0 => "A",
        1..=19 => "B",
        20..=44 => "C",
        45..=69 => "D",
        _ => "F",
    };
    let (remediation_sla, sla_reason) = if immediate_sla {
        (
            "Immediate (24h)",
            "Critical credential leak or actively exploited vulnerability finding triggered Immediate (24h) SLA.".to_string(),
        )
    } else if error_count > 0 {
        (
            "Urgent (7d)",
            format!("{error_count} error-level finding(s) triggered Urgent (7d) SLA."),
        )
    } else if warning_count > 0 {
        (
            "Planned (30d)",
            format!("{warning_count} warning-level finding(s) triggered Planned (30d) SLA."),
        )
    } else {
        (
            "Clean (0 findings)",
            "Zero security, CVE, EOL, or cost-drift findings detected.".to_string(),
        )
    };

    RiskSummary {
        count: findings.len(),
        risk_score,
        raw_score,
        capped_at_100,
        risk_grade,
        remediation_sla,
        sla_reason,
        error_count,
        warning_count,
        info_count,
        active_rules_checked: RULE_DESCRIPTORS.len() + GENERATED_RULES.len() + live_rules.len(),
        formula: "min(100, errors * 25 + warnings * 10 + info * 3)",
        category_breakdown,
    }
}

pub fn findings_to_markdown(findings: &[GuardFinding]) -> String {
    findings_to_markdown_with_live_rules(findings, &[])
}

pub fn findings_to_markdown_with_live_rules(
    findings: &[GuardFinding],
    live_rules: &[LiveOverlayRule],
) -> String {
    let summary = compute_risk_summary_with_live_rules(findings, live_rules);
    let cap_label = if summary.capped_at_100 {
        "capped at 100"
    } else {
        "uncapped"
    };
    let badge_col = if findings.is_empty() {
        "1B6B52"
    } else if summary.error_count > 0 {
        "C84630"
    } else {
        "B07D2B"
    };
    let status_lbl = if findings.is_empty() {
        "PASS".to_string()
    } else if summary.error_count > 0 {
        format!("CRITICAL%20{}%2F100", summary.risk_score)
    } else {
        format!("WARN%20{}%2F100", summary.risk_score)
    };
    let badge_md = format!(
        "[![StackCaliper Guard](https://stackcaliper.ca/badges/guard-protected.svg)](https://stackcaliper.ca/docs/) ![Risk Score {}/100](https://img.shields.io/badge/StackCaliper_Risk-{}-{})",
        summary.risk_score, status_lbl, badge_col
    );
    let callout = if findings.is_empty() {
        format!(
            "> [!TIP]\n> **PASS (Risk Score 0/100 | Grade {}):** Checked {} rules with zero security, CVE, EOL, or cost-drift issues.",
            summary.risk_grade, summary.active_rules_checked
        )
    } else if summary.error_count > 0 {
        format!(
            "> [!CAUTION]\n> **ACTION REQUIRED (Risk Score {}/100 | Grade {}):** {} error(s) and {} warning(s) flagged. SLA: **{}**.",
            summary.risk_score,
            summary.risk_grade,
            summary.error_count,
            summary.warning_count,
            summary.remediation_sla
        )
    } else {
        format!(
            "> [!WARNING]\n> **REVIEW ADVISED (Risk Score {}/100 | Grade {}):** {} warning/note finding(s) flagged. SLA: **{}**.",
            summary.risk_score, summary.risk_grade, summary.count, summary.remediation_sla
        )
    };
    let mut out = format!(
        "## StackCaliper Guard Risk Report\n\n{badge_md}\n\n{callout}\n\n- **Risk Score:** `{}/100` (Raw: `{}` pts, {}; Grade **{}**)\n- **Score Formula:** `{}` (`{} error x 25 + {} warning x 10 + {} info x 3`)\n- **Active Rules Checked:** `{}` rules across 5 categories ([Docs](https://stackcaliper.ca/docs/))\n- **Remediation SLA:** `{}` - {}\n\n### Category Breakdown\n\n| Category | Rules Checked | Findings | Points |\n| :--- | ---: | ---: | ---: |\n",
        summary.risk_score,
        summary.raw_score,
        cap_label,
        summary.risk_grade,
        summary.formula,
        summary.error_count,
        summary.warning_count,
        summary.info_count,
        summary.active_rules_checked,
        summary.remediation_sla,
        summary.sla_reason,
    );
    for (cat, cb) in &summary.category_breakdown {
        out.push_str(&format!(
            "| `{}` | {} | {} | {} |\n",
            cat, cb.rules_checked, cb.findings, cb.points
        ));
    }
    out.push('\n');
    if findings.is_empty() {
        out.push_str("All checks passed with zero findings.\n");
        return out;
    }
    out.push_str("### Findings & Per-Finding Points\n\n| Severity | Points | Rule | CWE / Taxonomy | Location | Summary | Recommended Fix |\n| :--- | ---: | :--- | :--- | :--- | :--- | :--- |\n");
    for f in findings.iter().take(MAX_MARKDOWN_FINDINGS) {
        let pts = finding_points(&f.level);
        let sev_tag = match f.level.as_str() {
            "error" => "[CRITICAL]",
            "warning" => "[WARN]",
            _ => "[INFO]",
        };
        let msg = sanitize_md_cell(&f.message);
        let fix = sanitize_md_cell(&f.remediation);
        let loc = sanitize_md_cell(&f.file_path);
        let rid = sanitize_md_cell(&f.rule_id);
        let lvl = sanitize_md_cell(&f.level.to_ascii_uppercase());
        let cmeta = resolve_cwe_meta_with_live(&f.rule_id, finding_category(&f.rule_id), &f.level, live_rules);
        let prim_cwe = cmeta.cwe_ids.first().map(String::as_str).unwrap_or("CWE-693");
        let prim_ow = cmeta.owasp_ids.first().map(String::as_str).unwrap_or("");
        let tax_cell = if prim_ow.is_empty() {
            format!("`{}`", sanitize_md_cell(prim_cwe))
        } else {
            format!("`{}` `{}`", sanitize_md_cell(prim_cwe), sanitize_md_cell(prim_ow))
        };
        out.push_str(&format!(
            "| `{} {}` | +{} | `{}` | {} | `{}:{}` | {} | {} |\n",
            sev_tag,
            lvl,
            pts,
            rid,
            tax_cell,
            loc,
            f.line,
            msg,
            fix
        ));
    }
    if findings.len() > MAX_MARKDOWN_FINDINGS {
        out.push_str(&format!(
            "\n> Showing first {MAX_MARKDOWN_FINDINGS} of {} findings.\n",
            findings.len()
        ));
    }
    out.push_str("\n### Remediation Diff Guide\n\n```diff\n");
    for f in findings.iter().take(8) {
        out.push_str(&format!(
            "- [{}] {}:{}: {}\n+ Fix: {}\n",
            sanitize_diff_text(&f.rule_id),
            sanitize_diff_text(&f.file_path),
            f.line,
            sanitize_diff_text(&f.message),
            sanitize_diff_text(&f.remediation)
        ));
    }
    out.push_str("```\n");
    out
}

pub fn findings_to_json(findings: &[GuardFinding]) -> String {
    findings_to_json_with_live_rules(findings, &[])
}

pub fn findings_to_json_with_live_rules(
    findings: &[GuardFinding],
    live_rules: &[LiveOverlayRule],
) -> String {
    let summary = compute_risk_summary_with_live_rules(findings, live_rules);
    let mut items = Vec::with_capacity(findings.len());
    for f in findings {
        let savings = match f.estimated_monthly_savings_usd {
            Some(v) => v.to_string(),
            None => "null".to_string(),
        };
        let pts = finding_points(&f.level);
        let cat_str = finding_category(&f.rule_id);
        let cwe_meta = resolve_cwe_meta_with_live(&f.rule_id, cat_str, &f.level, live_rules);
        let cat_json = json_escape(cat_str);
        let cwes_json = format_json_str_array(&cwe_meta.cwe_ids);
        let owasp_json = format_json_str_array(&cwe_meta.owasp_ids);
        let sev_json = json_escape(&cwe_meta.security_severity);
        let path_json = json_escape(&f.file_path);
        debug_assert!(!path_json.contains('#') && !path_json.contains("::"));
        let level_json = json_escape(&f.level);
        let msg_json = json_escape(&f.message);
        let fix_json = json_escape(&f.remediation);
        let rule_json = json_escape(&f.rule_id);
        let mut obj = String::from("    {\n");
        obj.push_str(&format!("      \"category\": {cat_json},\n"));
        obj.push_str(&format!("      \"cwe_ids\": {cwes_json},\n"));
        obj.push_str(&format!(
            "      \"estimated_monthly_savings_usd\": {savings},\n"
        ));
        obj.push_str(&format!("      \"file_path\": {path_json},\n"));
        obj.push_str(&format!("      \"level\": {level_json},\n"));
        obj.push_str(&format!("      \"line\": {},\n", f.line));
        obj.push_str(&format!("      \"message\": {msg_json},\n"));
        obj.push_str(&format!("      \"owasp_ids\": {owasp_json},\n"));
        obj.push_str(&format!("      \"points\": {pts},\n"));
        obj.push_str(&format!("      \"remediation\": {fix_json},\n"));
        obj.push_str(&format!("      \"rule_id\": {rule_json},\n"));
        obj.push_str(&format!("      \"security_severity\": {sev_json}\n"));
        obj.push_str("    }");
        items.push(obj);
    }
    let cat_entries: Vec<String> = summary
        .category_breakdown
        .iter()
        .map(|(cat, cb)| {
            format!(
                "    {}: {{ \"rules_checked\": {}, \"findings\": {}, \"points\": {} }}",
                json_escape(cat),
                cb.rules_checked,
                cb.findings,
                cb.points
            )
        })
        .collect();
    format!(
        "{{\n  \"count\": {},\n  \"risk_score\": {},\n  \"raw_score\": {},\n  \"capped_at_100\": {},\n  \"risk_grade\": {},\n  \"remediation_sla\": {},\n  \"sla_reason\": {},\n  \"active_rules_checked\": {},\n  \"formula\": {},\n  \"category_breakdown\": {{\n{}\n  }},\n  \"findings\": [\n{}\n  ]\n}}",
        summary.count,
        summary.risk_score,
        summary.raw_score,
        summary.capped_at_100,
        json_escape(summary.risk_grade),
        json_escape(summary.remediation_sla),
        json_escape(&summary.sla_reason),
        summary.active_rules_checked,
        json_escape(summary.formula),
        cat_entries.join(",\n"),
        items.join(",\n")
    )
}

pub struct RuleCweMeta {
    pub cwe_ids: &'static [&'static str],
    pub owasp_ids: &'static [&'static str],
    pub security_severity: &'static str,
    pub help_uri: &'static str,
}

struct OwnedRuleCweMeta {
    cwe_ids: Vec<String>,
    owasp_ids: Vec<String>,
    security_severity: String,
    help_uri: String,
}

fn sarif_level(level: &str) -> &'static str {
    let low = level.trim();
    if low.eq_ignore_ascii_case("error") {
        "error"
    } else if low.eq_ignore_ascii_case("warning") {
        "warning"
    } else {
        "note"
    }
}

fn format_sarif_cwe_tag(cid: &str) -> String {
    let upper = cid.trim().to_ascii_uppercase();
    if let Some(rest) = upper.strip_prefix("CWE-") {
        if !rest.is_empty() && rest.bytes().all(|b| b.is_ascii_digit()) {
            if let Ok(num) = rest.parse::<u32>() {
                return format!("external/cwe/cwe-{num:03}");
            }
        }
    }
    format!("external/cwe/{}", upper.to_ascii_lowercase())
}

fn cwe_help_uri(cid: &str) -> String {
    let upper = cid.trim().to_ascii_uppercase();
    if let Some(rest) = upper.strip_prefix("CWE-") {
        if !rest.is_empty() && rest.bytes().all(|b| b.is_ascii_digit()) {
            if let Ok(num) = rest.parse::<u32>() {
                return format!("https://cwe.mitre.org/data/definitions/{num}.html");
            }
        }
    }
    "https://cwe.mitre.org/data/definitions/693.html".to_string()
}

pub fn rule_cwe_metadata(rule_id: &str, category: &str, level: &str) -> RuleCweMeta {
    if let Ok(idx) = COMPILED_RULE_CWE_META.binary_search_by_key(&rule_id, |row| row.0) {
        let row = COMPILED_RULE_CWE_META[idx];
        return RuleCweMeta {
            cwe_ids: row.1,
            owasp_ids: row.2,
            security_severity: row.3,
            help_uri: row.4,
        };
    }
    if rule_id == "SC-CI-003" {
        return RuleCweMeta {
            cwe_ids: &["CWE-78", "CWE-94"],
            owasp_ids: &["OWASP-A05:2025", "CICD-SEC-4"],
            security_severity: "9.3",
            help_uri: "https://cwe.mitre.org/data/definitions/78.html",
        };
    }
    if rule_id == "SC-CF-001" {
        return RuleCweMeta {
            cwe_ids: &["CWE-1188"],
            owasp_ids: &["OWASP-A02:2025"],
            security_severity: "6.8",
            help_uri: "https://cwe.mitre.org/data/definitions/1188.html",
        };
    }
    if rule_id == "SC-CF-002" {
        return RuleCweMeta {
            cwe_ids: &["CWE-770", "CWE-400", "CWE-778"],
            owasp_ids: &["OWASP-A02:2025", "OWASP-A09:2025"],
            security_severity: "8.6",
            help_uri: "https://cwe.mitre.org/data/definitions/770.html",
        };
    }
    if rule_id.starts_with("SC-CRED-") || rule_id.starts_with("SC-SEC-") || rule_id.starts_with("SC-LIVE-CRED-") {
        return RuleCweMeta {
            cwe_ids: &["CWE-798", "CWE-540", "CWE-312"],
            owasp_ids: &["OWASP-A07:2025", "CICD-SEC-6"],
            security_severity: "9.8",
            help_uri: "https://cwe.mitre.org/data/definitions/798.html",
        };
    }
    if rule_id.starts_with("SC-CVE-") || rule_id.starts_with("SC-ADV-") || rule_id.starts_with("SC-LIVE-ADV-") {
        return RuleCweMeta {
            cwe_ids: &["CWE-1395", "CWE-1104"],
            owasp_ids: &["OWASP-A03:2025", "CICD-SEC-3"],
            security_severity: if level == "error" { "9.3" } else { "7.0" },
            help_uri: "https://cwe.mitre.org/data/definitions/1395.html",
        };
    }
    if rule_id.starts_with("SC-EOL-") || rule_id.starts_with("SC-PY-") || rule_id.starts_with("SC-NODE-") || rule_id.starts_with("SC-PAY-") || rule_id.starts_with("SC-LIVE-EOL-") {
        return RuleCweMeta {
            cwe_ids: &["CWE-1104", "CWE-1395"],
            owasp_ids: &["OWASP-A03:2025", "OWASP-A06:2025"],
            security_severity: if level == "error" { "8.0" } else { "5.8" },
            help_uri: "https://cwe.mitre.org/data/definitions/1104.html",
        };
    }
    if rule_id.starts_with("SC-AI-") || rule_id.starts_with("SC-MODEL-") || rule_id.starts_with("SC-LIVE-MODEL-") {
        return RuleCweMeta {
            cwe_ids: &["CWE-770", "CWE-1104"],
            owasp_ids: &["OWASP-LLM10:2025", "OWASP-A06:2025"],
            security_severity: "4.8",
            help_uri: "https://cwe.mitre.org/data/definitions/770.html",
        };
    }
    if rule_id.starts_with("SC-CI-") || rule_id.starts_with("SC-CF-") {
        return RuleCweMeta {
            cwe_ids: &["CWE-693", "CWE-829", "CWE-1188"],
            owasp_ids: &["OWASP-A02:2025", "CICD-SEC-2"],
            security_severity: if level == "error" { "8.2" } else { "6.0" },
            help_uri: "https://cwe.mitre.org/data/definitions/693.html",
        };
    }
    match category {
        "secrets_credentials" => RuleCweMeta {
            cwe_ids: &["CWE-798", "CWE-312"],
            owasp_ids: &["OWASP-A07:2025"],
            security_severity: "9.8",
            help_uri: "https://cwe.mitre.org/data/definitions/798.html",
        },
        "advisories" => RuleCweMeta {
            cwe_ids: &["CWE-1395", "CWE-1104"],
            owasp_ids: &["OWASP-A03:2025"],
            security_severity: "8.8",
            help_uri: "https://cwe.mitre.org/data/definitions/1395.html",
        },
        "eol_sunsets" => RuleCweMeta {
            cwe_ids: &["CWE-1104"],
            owasp_ids: &["OWASP-A03:2025"],
            security_severity: "5.8",
            help_uri: "https://cwe.mitre.org/data/definitions/1104.html",
        },
        "ai_cost_drift" => RuleCweMeta {
            cwe_ids: &["CWE-770"],
            owasp_ids: &["OWASP-LLM10:2025"],
            security_severity: "4.8",
            help_uri: "https://cwe.mitre.org/data/definitions/770.html",
        },
        _ => RuleCweMeta {
            cwe_ids: &["CWE-693", "CWE-1188"],
            owasp_ids: &["OWASP-A02:2025"],
            security_severity: if level == "error" { "9.0" } else if level == "warning" { "6.5" } else { "3.5" },
            help_uri: "https://cwe.mitre.org/data/definitions/693.html",
        },
    }
}

fn resolve_cwe_meta_with_live(
    rule_id: &str,
    category: &str,
    level: &str,
    live_rules: &[LiveOverlayRule],
) -> OwnedRuleCweMeta {
    if let Some(lr) = live_rules.iter().find(|r| r.id == rule_id && !r.cwe_ids.is_empty()) {
        let base = rule_cwe_metadata(rule_id, category, level);
        let owasps = if !lr.owasp_ids.is_empty() {
            lr.owasp_ids.clone()
        } else {
            base.owasp_ids.iter().map(|s| (*s).to_string()).collect()
        };
        return OwnedRuleCweMeta {
            cwe_ids: lr.cwe_ids.clone(),
            owasp_ids: owasps,
            security_severity: base.security_severity.to_string(),
            help_uri: cwe_help_uri(&lr.cwe_ids[0]),
        };
    }
    let m = rule_cwe_metadata(rule_id, category, level);
    OwnedRuleCweMeta {
        cwe_ids: m.cwe_ids.iter().map(|s| (*s).to_string()).collect(),
        owasp_ids: m.owasp_ids.iter().map(|s| (*s).to_string()).collect(),
        security_severity: m.security_severity.to_string(),
        help_uri: m.help_uri.to_string(),
    }
}

fn format_sarif_rule_entry(
    id: &str,
    name: &str,
    short_desc: &str,
    full_desc: &str,
    category: &str,
    level: &str,
    live_rules: &[LiveOverlayRule],
) -> String {
    let meta = resolve_cwe_meta_with_live(id, category, level, live_rules);
    let s_level = sarif_level(level);
    let eff_full = if full_desc.is_empty() { short_desc } else { full_desc };
    let mut tags = Vec::with_capacity(1 + meta.cwe_ids.len() + meta.owasp_ids.len());
    tags.push("\"security\"".to_string());
    for cwe in &meta.cwe_ids {
        tags.push(json_escape(&format_sarif_cwe_tag(cwe)));
    }
    for ow in &meta.owasp_ids {
        tags.push(json_escape(&format!("external/owasp/{}", ow.to_ascii_lowercase().replace(':', "-"))));
    }
    let cwes_str = meta.cwe_ids.join(", ");
    let owasp_str = meta.owasp_ids.join(", ");
    let help_text = format!("{eff_full} Classification: {cwes_str} ({owasp_str}). Reference: {}", meta.help_uri);
    let help_md = format!(
        "**{name}**\n\n{eff_full}\n\n- **CWE:** {cwes_str}\n- **Taxonomy:** {owasp_str}\n- **Security Severity:** `{}`\n- **Reference:** [{}]({})",
        meta.security_severity, meta.help_uri, meta.help_uri
    );
    format!(
        concat!(
            "            {{\n",
            "              \"id\": {},\n",
            "              \"name\": {},\n",
            "              \"shortDescription\": {{ \"text\": {} }},\n",
            "              \"fullDescription\": {{ \"text\": {} }},\n",
            "              \"defaultConfiguration\": {{ \"level\": {} }},\n",
            "              \"help\": {{ \"text\": {}, \"markdown\": {} }},\n",
            "              \"helpUri\": {},\n",
            "              \"properties\": {{ \"precision\": \"high\", \"security-severity\": {}, \"tags\": [{}] }}\n",
            "            }}"
        ),
        json_escape(id),
        json_escape(name),
        json_escape(short_desc),
        json_escape(eff_full),
        json_escape(s_level),
        json_escape(&help_text),
        json_escape(&help_md),
        json_escape(&meta.help_uri),
        json_escape(&meta.security_severity),
        tags.join(", "),
    )
}

fn format_json_str_array<T: AsRef<str>>(items: &[T]) -> String {
    let parts: Vec<String> = items.iter().map(|s| json_escape(s.as_ref())).collect();
    format!("[{}]", parts.join(", "))
}

pub fn findings_to_sarif(findings: &[GuardFinding]) -> String {
    findings_to_sarif_with_live_rules(findings, &[])
}

pub fn findings_to_sarif_with_live_rules(
    findings: &[GuardFinding],
    live_rules: &[LiveOverlayRule],
) -> String {
    let mut rules_json: Vec<String> = RULE_DESCRIPTORS
        .iter()
        .map(|r| format_sarif_rule_entry(r.id, r.name, r.short_description, r.short_description, finding_category(r.id), r.default_level, live_rules))
        .collect();
    for gr in GENERATED_RULES {
        rules_json.push(format_sarif_rule_entry(gr.id, gr.name, gr.short_description, gr.message, gr.category, gr.level, live_rules));
    }
    for lr in live_rules {
        rules_json.push(format_sarif_rule_entry(&lr.id, &lr.name, &lr.short_description, &lr.message, &lr.category, &lr.level, live_rules));
    }

    let results_json: Vec<String> = findings
        .iter()
        .map(|f| {
            let msg = format!("{} Remediation: {}", f.message, f.remediation);
            let pts = finding_points(&f.level);
            let cat = finding_category(&f.rule_id);
            let cwe_meta = resolve_cwe_meta_with_live(&f.rule_id, cat, &f.level, live_rules);
            let uri_json = json_escape(&encode_sarif_uri(&f.file_path));
            format!(
                concat!(
                    "        {{\n",
                    "          \"ruleId\": {},\n",
                    "          \"level\": {},\n",
                    "          \"message\": {{ \"text\": {} }},\n",
                    "          \"locations\": [\n",
                    "            {{\n",
                    "              \"physicalLocation\": {{\n",
                    "                \"artifactLocation\": {{ \"uri\": {}, \"uriBaseId\": \"%SRCROOT%\" }},\n",
                    "                \"region\": {{ \"startLine\": {} }}\n",
                    "              }}\n",
                    "            }}\n",
                    "          ],\n",
                    "          \"properties\": {{ \"points\": {}, \"category\": {}, \"cwe_ids\": {}, \"owasp_ids\": {}, \"security-severity\": {} }}\n",
                    "        }}"
                ),
                json_escape(&f.rule_id),
                json_escape(sarif_level(&f.level)),
                json_escape(&msg),
                uri_json,
                f.line.max(1),
                pts,
                json_escape(cat),
                format_json_str_array(&cwe_meta.cwe_ids),
                format_json_str_array(&cwe_meta.owasp_ids),
                json_escape(&cwe_meta.security_severity),
            )
        })
        .collect();

    format!(
        concat!(
            "{{\n",
            "  \"$schema\": \"https://json.schemastore.org/sarif-2.1.0.json\",\n",
            "  \"version\": \"2.1.0\",\n",
            "  \"runs\": [\n",
            "    {{\n",
            "      \"tool\": {{\n",
            "        \"driver\": {{\n",
            "          \"name\": \"StackCaliper PR Cost & Deprecation Guard\",\n",
            "          \"version\": {},\n",
            "          \"rules\": [\n",
            "{}\n",
            "          ]\n",
            "        }}\n",
            "      }},\n",
            "      \"results\": [\n",
            "{}\n",
            "      ]\n",
            "    }}\n",
            "  ]\n",
            "}}"
        ),
        json_escape(SCRIPT_VERSION),
        rules_json.join(",\n"),
        results_json.join(",\n"),
    )
}

// =========================================================================
// Zero-dependency pure-Rust FIPS 180-4 SHA-256 & FIPS 204 ML-DSA-87
// =========================================================================

const SHA256_K: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

pub fn sha256_bytes(data: &[u8]) -> [u8; 32] {
    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
        0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
    ];
    let cap = data.len().saturating_add(72);
    let mut msg = Vec::with_capacity(cap);
    msg.extend_from_slice(data);
    msg.push(0x80);
    while (msg.len() % 64) != 56 {
        msg.push(0);
    }
    let bit_len = (data.len() as u64).checked_mul(8).unwrap_or(0);
    msg.extend_from_slice(&bit_len.to_be_bytes());
    let mut w = [0u32; 64];
    #[allow(clippy::chunks_exact_to_as_chunks)]
    for chunk in msg.chunks_exact(64) {
        for (idx, word) in w.iter_mut().take(16).enumerate() {
            let b = idx * 4;
            *word = u32::from_be_bytes([chunk[b], chunk[b + 1], chunk[b + 2], chunk[b + 3]]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16].wrapping_add(s0).wrapping_add(w[i - 7]).wrapping_add(s1);
        }
        let (mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh) =
            (h[0], h[1], h[2], h[3], h[4], h[5], h[6], h[7]);
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let t1 = hh.wrapping_add(s1).wrapping_add(ch).wrapping_add(SHA256_K[i]).wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);
            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(t1);
            d = c;
            c = b;
            b = a;
            a = t1.wrapping_add(t2);
        }
        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
        h[5] = h[5].wrapping_add(f);
        h[6] = h[6].wrapping_add(g);
        h[7] = h[7].wrapping_add(hh);
    }
    let mut out = [0u8; 32];
    for (i, val) in h.iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&val.to_be_bytes());
    }
    out
}

// =========================================================================
// Zero-dependency pure-Rust FIPS 202 SHAKE-128/256 & FIPS 204 ML-DSA-87
// =========================================================================

const MLDSA_Q: i64 = 8_380_417;
const MLDSA_N: usize = 256;
const MLDSA_D: u32 = 13;
const MLDSA_TAU: usize = 60;
const MLDSA_GAMMA1: i64 = 1 << 19;
const MLDSA_GAMMA2: i64 = (MLDSA_Q - 1) / 32;
const MLDSA_TWO_GAMMA2: i64 = 2 * MLDSA_GAMMA2;
const MLDSA_K: usize = 8;
const MLDSA_L: usize = 7;
const MLDSA_BETA: i64 = 120;
const MLDSA_OMEGA: usize = 75;
const MLDSA_LAMBDA_BYTES: usize = 64;
const MLDSA_INV_N: i64 = 8_347_681;
const MLDSA_ZETA: i64 = 1753;

const KECCAK_RC: [u64; 24] = [
    0x0000000000000001, 0x0000000000008082, 0x800000000000808a, 0x8000000080008000,
    0x000000000000808b, 0x0000000080000001, 0x8000000080008081, 0x8000000000008009,
    0x000000000000008a, 0x0000000000000088, 0x0000000080008009, 0x000000008000000a,
    0x000000008000808b, 0x800000000000008b, 0x8000000000008089, 0x8000000000008003,
    0x8000000000008002, 0x8000000000000080, 0x000000000000800a, 0x800000008000000a,
    0x8000000080008081, 0x8000000000008080, 0x0000000080000001, 0x8000000080008008,
];
const KECCAK_ROTC: [u32; 24] = [
    1, 3, 6, 10, 15, 21, 28, 36, 45, 55, 2, 14, 27, 41, 56, 8, 25, 43, 62, 18, 39, 61, 20, 44,
];
const KECCAK_PILN: [usize; 24] = [
    10, 7, 11, 17, 18, 3, 5, 16, 8, 21, 24, 4, 15, 23, 19, 13, 12, 2, 20, 14, 22, 9, 6, 1,
];

fn keccak_f1600(s: &mut [u64; 25]) {
    for &rc in &KECCAK_RC {
        let mut bc = [0u64; 5];
        for i in 0..5 {
            bc[i] = s[i] ^ s[i + 5] ^ s[i + 10] ^ s[i + 15] ^ s[i + 20];
        }
        for i in 0..5 {
            let t = bc[(i + 4) % 5] ^ bc[(i + 1) % 5].rotate_left(1);
            for j in (0..25).step_by(5) {
                s[j + i] ^= t;
            }
        }
        let mut t = s[1];
        for i in 0..24 {
            let j = KECCAK_PILN[i];
            let tmp = s[j];
            s[j] = t.rotate_left(KECCAK_ROTC[i]);
            t = tmp;
        }
        for j in (0..25).step_by(5) {
            bc.copy_from_slice(&s[j..(j + 5)]);
            for i in 0..5 {
                s[j + i] ^= (!bc[(i + 1) % 5]) & bc[(i + 2) % 5];
            }
        }
        s[0] ^= rc;
    }
}

struct ShakeXof {
    s: [u64; 25],
    rate: usize,
    buf: [u8; 168],
    pos: usize,
}

impl ShakeXof {
    fn new(rate: usize, data: &[u8]) -> Self {
        let mut s = [0u64; 25];
        let mut buf = [0u8; 168];
        let mut pos = 0usize;
        for &b in data {
            buf[pos] ^= b;
            pos += 1;
            if pos == rate {
                for (i, slot) in s.iter_mut().enumerate().take(rate / 8) {
                    let o = i * 8;
                    *slot ^= u64::from_le_bytes([
                        buf[o], buf[o + 1], buf[o + 2], buf[o + 3],
                        buf[o + 4], buf[o + 5], buf[o + 6], buf[o + 7],
                    ]);
                }
                keccak_f1600(&mut s);
                buf = [0u8; 168];
                pos = 0;
            }
        }
        buf[pos] ^= 0x1f;
        buf[rate - 1] ^= 0x80;
        for (i, slot) in s.iter_mut().enumerate().take(rate / 8) {
            let o = i * 8;
            *slot ^= u64::from_le_bytes([
                buf[o], buf[o + 1], buf[o + 2], buf[o + 3],
                buf[o + 4], buf[o + 5], buf[o + 6], buf[o + 7],
            ]);
        }
        keccak_f1600(&mut s);
        let mut out_buf = [0u8; 168];
        for i in 0..(rate / 8) {
            out_buf[i * 8..i * 8 + 8].copy_from_slice(&s[i].to_le_bytes());
        }
        Self { s, rate, buf: out_buf, pos: 0 }
    }

    fn squeeze(&mut self, out: &mut [u8]) {
        let mut off = 0usize;
        while off < out.len() {
            if self.pos == self.rate {
                keccak_f1600(&mut self.s);
                for i in 0..(self.rate / 8) {
                    self.buf[i * 8..i * 8 + 8].copy_from_slice(&self.s[i].to_le_bytes());
                }
                self.pos = 0;
            }
            let take = (self.rate - self.pos).min(out.len() - off);
            out[off..off + take].copy_from_slice(&self.buf[self.pos..self.pos + take]);
            self.pos += take;
            off += take;
        }
    }

    fn next_u8(&mut self) -> u8 {
        let mut b = [0u8; 1];
        self.squeeze(&mut b);
        b[0]
    }
}

fn mldsa_mod_q(x: i64) -> i64 {
    let r = x % MLDSA_Q;
    if r < 0 { r + MLDSA_Q } else { r }
}

fn mldsa_pow_mod_q(mut base: i64, mut exp: u32) -> i64 {
    let mut res = 1i64;
    base %= MLDSA_Q;
    while exp > 0 {
        if (exp & 1) == 1 {
            res = (res * base) % MLDSA_Q;
        }
        base = (base * base) % MLDSA_Q;
        exp >>= 1;
    }
    res
}

fn mldsa_zetas() -> [i64; MLDSA_N] {
    let mut z = [0i64; MLDSA_N];
    for (i, slot) in z.iter_mut().enumerate() {
        let mut r = 0u32;
        for b in 0..8 {
            if ((i >> b) & 1) == 1 {
                r |= 1 << (7 - b);
            }
        }
        *slot = mldsa_pow_mod_q(MLDSA_ZETA, r);
    }
    z
}

fn mldsa_ntt(poly: &[i64; MLDSA_N], zetas: &[i64; MLDSA_N]) -> [i64; MLDSA_N] {
    let mut w = [0i64; MLDSA_N];
    for i in 0..MLDSA_N {
        w[i] = mldsa_mod_q(poly[i]);
    }
    let mut k = 0usize;
    let mut len = 128usize;
    while len >= 1 {
        let mut start = 0usize;
        while start < MLDSA_N {
            k += 1;
            let zeta = zetas[k];
            for j in start..(start + len) {
                let t = (zeta * w[j + len]) % MLDSA_Q;
                let u = w[j];
                let vs = u - t;
                w[j + len] = if vs < 0 { vs + MLDSA_Q } else { vs };
                let va = u + t;
                w[j] = if va >= MLDSA_Q { va - MLDSA_Q } else { va };
            }
            start += 2 * len;
        }
        len /= 2;
    }
    w
}

fn mldsa_inv_ntt(poly: &[i64; MLDSA_N], zetas: &[i64; MLDSA_N]) -> [i64; MLDSA_N] {
    let mut w = [0i64; MLDSA_N];
    for i in 0..MLDSA_N {
        w[i] = mldsa_mod_q(poly[i]);
    }
    let mut k = 256usize;
    let mut len = 1usize;
    while len < MLDSA_N {
        let mut start = 0usize;
        while start < MLDSA_N {
            k -= 1;
            let zeta = MLDSA_Q - zetas[k];
            for j in start..(start + len) {
                let t = w[j];
                let u = w[j + len];
                let va = t + u;
                w[j] = if va >= MLDSA_Q { va - MLDSA_Q } else { va };
                let diff = t - u;
                let dd = if diff < 0 { diff + MLDSA_Q } else { diff };
                w[j + len] = (zeta * dd) % MLDSA_Q;
            }
            start += 2 * len;
        }
        len *= 2;
    }
    for coeff in &mut w {
        *coeff = (*coeff * MLDSA_INV_N) % MLDSA_Q;
    }
    w
}

fn mldsa_centered_mod(x: i64, m: i64) -> i64 {
    let mut r = x % m;
    if r < 0 {
        r += m;
    }
    if r > m / 2 {
        r -= m;
    }
    r
}

fn mldsa_use_hint(h: u8, r: i64) -> u8 {
    let rp = mldsa_mod_q(r);
    let mut r0 = mldsa_centered_mod(rp, MLDSA_TWO_GAMMA2);
    let r1 = if rp - r0 == MLDSA_Q - 1 {
        r0 -= 1;
        0i64
    } else {
        (rp - r0) / MLDSA_TWO_GAMMA2
    };
    if h == 1 {
        if r0 > 0 { ((r1 + 1) & 15) as u8 } else { ((r1 - 1) & 15) as u8 }
    } else {
        (r1 & 15) as u8
    }
}

fn mldsa_rej_ntt_poly(rho: &[u8; 32], s_col: u8, r_row: u8) -> [i64; MLDSA_N] {
    let mut seed = [0u8; 34];
    seed[..32].copy_from_slice(rho);
    seed[32] = s_col;
    seed[33] = r_row;
    let mut xof = ShakeXof::new(168, &seed);
    let mut out = [0i64; MLDSA_N];
    let mut count = 0usize;
    let mut tri = [0u8; 3];
    while count < MLDSA_N {
        xof.squeeze(&mut tri);
        let z = (tri[0] as i64) | ((tri[1] as i64) << 8) | (((tri[2] & 0x7f) as i64) << 16);
        if z < MLDSA_Q {
            out[count] = z;
            count += 1;
        }
    }
    out
}

fn mldsa_sample_in_ball(c_tilde: &[u8; MLDSA_LAMBDA_BYTES]) -> [i64; MLDSA_N] {
    let mut xof = ShakeXof::new(136, c_tilde);
    let mut signs = [0u8; 8];
    xof.squeeze(&mut signs);
    let mut c = [0i64; MLDSA_N];
    for (sign_idx, i) in ((MLDSA_N - MLDSA_TAU)..MLDSA_N).enumerate() {
        let mut j = xof.next_u8() as usize;
        while j > i {
            j = xof.next_u8() as usize;
        }
        c[i] = c[j];
        let sb = (signs[sign_idx / 8] >> (sign_idx & 7)) & 1;
        c[j] = if sb == 1 { MLDSA_Q - 1 } else { 1 };
    }
    c
}

fn mldsa_unpack_10(raw: &[u8]) -> [i64; MLDSA_N] {
    let mut out = [0i64; MLDSA_N];
    for i in 0..64 {
        let o = i * 5;
        let v = (raw[o] as u64)
            | ((raw[o + 1] as u64) << 8)
            | ((raw[o + 2] as u64) << 16)
            | ((raw[o + 3] as u64) << 24)
            | ((raw[o + 4] as u64) << 32);
        out[4 * i] = (v & 0x3ff) as i64;
        out[4 * i + 1] = ((v >> 10) & 0x3ff) as i64;
        out[4 * i + 2] = ((v >> 20) & 0x3ff) as i64;
        out[4 * i + 3] = ((v >> 30) & 0x3ff) as i64;
    }
    out
}

fn mldsa_unpack_z(raw: &[u8]) -> Option<[i64; MLDSA_N]> {
    let mut out = [0i64; MLDSA_N];
    let bound = MLDSA_GAMMA1 - MLDSA_BETA;
    for i in 0..64 {
        let o = i * 10;
        let u0 = (raw[o] as i64) | ((raw[o + 1] as i64) << 8) | (((raw[o + 2] & 0x0f) as i64) << 16);
        let u1 = ((raw[o + 2] >> 4) as i64) | ((raw[o + 3] as i64) << 4) | ((raw[o + 4] as i64) << 12);
        let u2 = (raw[o + 5] as i64) | ((raw[o + 6] as i64) << 8) | (((raw[o + 7] & 0x0f) as i64) << 16);
        let u3 = ((raw[o + 7] >> 4) as i64) | ((raw[o + 8] as i64) << 4) | ((raw[o + 9] as i64) << 12);
        for (j, u) in [u0, u1, u2, u3].into_iter().enumerate() {
            let sc = MLDSA_GAMMA1 - u;
            if sc <= -bound || sc >= bound {
                return None;
            }
            out[4 * i + j] = mldsa_mod_q(sc);
        }
    }
    Some(out)
}

fn mldsa_unpack_hint(raw: &[u8]) -> Option<[[u8; MLDSA_N]; MLDSA_K]> {
    if raw.len() != MLDSA_OMEGA + MLDSA_K {
        return None;
    }
    let mut h = [[0u8; MLDSA_N]; MLDSA_K];
    let mut idx = 0usize;
    for (i, h_poly) in h.iter_mut().enumerate() {
        let limit = raw[MLDSA_OMEGA + i] as usize;
        if limit < idx || limit > MLDSA_OMEGA {
            return None;
        }
        let first = idx;
        while idx < limit {
            if idx > first && raw[idx] <= raw[idx - 1] {
                return None;
            }
            h_poly[raw[idx] as usize] = 1;
            idx += 1;
        }
    }
    if raw[idx..MLDSA_OMEGA].iter().any(|&b| b != 0) {
        return None;
    }
    Some(h)
}

/// Pure NIST FIPS 204 ML-DSA-87 verification (CNSA 2.0 Category 5, ctx=b"", zero crates, zero unsafe).
pub fn mldsa87_verify(pubkey: &[u8; MLDSA87_PK_BYTES], msg: &[u8], sig: &[u8; MLDSA87_SIG_BYTES]) -> bool {
    let mut rho = [0u8; 32];
    rho.copy_from_slice(&pubkey[..32]);
    let mut c_tilde = [0u8; MLDSA_LAMBDA_BYTES];
    c_tilde.copy_from_slice(&sig[..MLDSA_LAMBDA_BYTES]);
    let z_off = MLDSA_LAMBDA_BYTES;
    let mut z_vec = [[0i64; MLDSA_N]; MLDSA_L];
    for (i, z_slot) in z_vec.iter_mut().enumerate() {
        let Some(zp) = mldsa_unpack_z(&sig[z_off + i * 640..z_off + (i + 1) * 640]) else {
            return false;
        };
        *z_slot = zp;
    }
    let Some(h_vec) = mldsa_unpack_hint(&sig[z_off + MLDSA_L * 640..]) else {
        return false;
    };
    let zetas = mldsa_zetas();
    let mut tr = [0u8; 64];
    ShakeXof::new(136, pubkey).squeeze(&mut tr);
    let mut mu_in = Vec::with_capacity(66 + msg.len());
    mu_in.extend_from_slice(&tr);
    mu_in.extend_from_slice(&[0u8, 0u8]);
    mu_in.extend_from_slice(msg);
    let mut mu = [0u8; 64];
    ShakeXof::new(136, &mu_in).squeeze(&mut mu);
    let c_hat = mldsa_ntt(&mldsa_sample_in_ball(&c_tilde), &zetas);
    let mut z_hat = [[0i64; MLDSA_N]; MLDSA_L];
    for i in 0..MLDSA_L {
        z_hat[i] = mldsa_ntt(&z_vec[i], &zetas);
    }
    let mut w1_packed = [0u8; 64 + MLDSA_K * 128];
    w1_packed[..64].copy_from_slice(&mu);
    for (r, h_poly) in h_vec.iter().enumerate() {
        let mut acc = [0i64; MLDSA_N];
        for (s, z_h) in z_hat.iter().enumerate() {
            let a_rs = mldsa_rej_ntt_poly(&rho, s as u8, r as u8);
            for j in 0..MLDSA_N {
                let prod = (a_rs[j] * z_h[j]) % MLDSA_Q;
                let v = acc[j] + prod;
                acc[j] = if v >= MLDSA_Q { v - MLDSA_Q } else { v };
            }
        }
        let t1_raw = mldsa_unpack_10(&pubkey[32 + r * 320..32 + (r + 1) * 320]);
        let mut t1_scaled = [0i64; MLDSA_N];
        for j in 0..MLDSA_N {
            t1_scaled[j] = mldsa_mod_q(t1_raw[j] << MLDSA_D);
        }
        let t1_hat = mldsa_ntt(&t1_scaled, &zetas);
        let mut diff = [0i64; MLDSA_N];
        for j in 0..MLDSA_N {
            let ct = (c_hat[j] * t1_hat[j]) % MLDSA_Q;
            let v = acc[j] - ct;
            diff[j] = if v < 0 { v + MLDSA_Q } else { v };
        }
        let wp = mldsa_inv_ntt(&diff, &zetas);
        let base_off = 64 + r * 128;
        for i in 0..128 {
            let lo = mldsa_use_hint(h_poly[2 * i], wp[2 * i]);
            let hi = mldsa_use_hint(h_poly[2 * i + 1], wp[2 * i + 1]);
            w1_packed[base_off + i] = (lo & 0x0f) | ((hi & 0x0f) << 4);
        }
    }
    let mut c_prime = [0u8; MLDSA_LAMBDA_BYTES];
    ShakeXof::new(136, &w1_packed).squeeze(&mut c_prime);
    ct_eq_bytes(&c_tilde, &c_prime)
}

fn bytes_to_hex_lower(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        out.push_str(&format!("{b:02x}"));
    }
    out
}

fn hex_to_bytes_strict(hex: &str) -> Option<Vec<u8>> {
    #[allow(clippy::manual_is_multiple_of)]
    if hex.len() % 2 != 0 {
        return None;
    }
    let mut out = Vec::with_capacity(hex.len() / 2);
    let bs = hex.as_bytes();
    let mut i = 0;
    while i < bs.len() {
        let hi = match bs[i] {
            b'0'..=b'9' => bs[i] - b'0',
            b'a'..=b'f' => bs[i] - b'a' + 10,
            b'A'..=b'F' => bs[i] - b'A' + 10,
            _ => return None,
        };
        let lo = match bs[i + 1] {
            b'0'..=b'9' => bs[i + 1] - b'0',
            b'a'..=b'f' => bs[i + 1] - b'a' + 10,
            b'A'..=b'F' => bs[i + 1] - b'A' + 10,
            _ => return None,
        };
        out.push((hi << 4) | lo);
        i += 2;
    }
    Some(out)
}

fn lp_append(buf: &mut Vec<u8>, s: &str) {
    let raw = s.as_bytes();
    let n = u32::try_from(raw.len()).unwrap_or(u32::MAX);
    buf.extend_from_slice(&n.to_be_bytes());
    buf.extend_from_slice(raw);
}

pub fn compute_live_rules_sha256(rules: &[LiveOverlayRule]) -> String {
    let mut sorted: Vec<&LiveOverlayRule> = rules.iter().collect();
    sorted.sort_by(|a, b| a.id.cmp(&b.id));
    let mut buf = Vec::new();
    buf.extend_from_slice(b"SC-GUARD-RULES-V1\n");
    for r in sorted {
        lp_append(&mut buf, &r.id);
        lp_append(&mut buf, &r.category);
        lp_append(&mut buf, &r.scope);
        lp_append(&mut buf, &r.match_kind);
        lp_append(&mut buf, &r.needle);
        lp_append(&mut buf, &r.min_tail.to_string());
        lp_append(&mut buf, &r.level);
        lp_append(&mut buf, &r.name);
        lp_append(&mut buf, &r.message);
        lp_append(&mut buf, &r.remediation);
        lp_append(&mut buf, &r.short_description);
        lp_append(&mut buf, &r.monthly_savings_usd.to_string());
        lp_append(&mut buf, &r.source_url);
        lp_append(&mut buf, &r.observed_at);
        lp_append(&mut buf, &r.cwe_ids.join(","));
        lp_append(&mut buf, &r.owasp_ids.join(","));
    }
    bytes_to_hex_lower(&sha256_bytes(&buf))
}

#[allow(clippy::too_many_arguments)]
pub fn build_live_rules_transcript(
    schema_version: &str,
    contract_version: &str,
    polled_at: &str,
    poll_generation: u64,
    refresh_interval_seconds: u64,
    base_rule_count: u64,
    live_rule_count: usize,
    rules_sha256: &str,
) -> Vec<u8> {
    let mut buf = Vec::new();
    buf.extend_from_slice(b"SC-GUARD-LIVE-V1\n");
    lp_append(&mut buf, schema_version);
    lp_append(&mut buf, contract_version);
    lp_append(&mut buf, polled_at);
    lp_append(&mut buf, &poll_generation.to_string());
    lp_append(&mut buf, &refresh_interval_seconds.to_string());
    lp_append(&mut buf, &base_rule_count.to_string());
    lp_append(&mut buf, &live_rule_count.to_string());
    lp_append(&mut buf, rules_sha256);
    buf
}

fn has_forbidden_live_chars(s: &str) -> bool {
    if s.contains("##") || s.contains("::") || s.contains('`') {
        return true;
    }
    s.chars().any(|ch| {
        let code = ch as u32;
        code < 0x20 || (0x7F..=0x9F).contains(&code) || code == 0x2028 || code == 0x2029 || is_bidi_char(code)
    })
}

fn is_valid_live_cwe_id(s: &str) -> bool {
    let Some(rest) = s.strip_prefix("CWE-") else {
        return false;
    };
    let b = rest.as_bytes();
    (1..=5).contains(&b.len())
        && (b'1'..=b'9').contains(&b[0])
        && b[1..].iter().all(u8::is_ascii_digit)
}

fn is_valid_live_owasp_id(s: &str) -> bool {
    if let Some(rest) = s.strip_prefix("OWASP-A") {
        let b = rest.as_bytes();
        return b.len() == 7
            && b[0].is_ascii_digit()
            && b[1].is_ascii_digit()
            && &b[2..6] == b":202"
            && (b[6] == b'1' || b[6] == b'5');
    }
    if let Some(rest) = s.strip_prefix("OWASP-API") {
        if let Some(num) = rest.strip_suffix(":2023") {
            let b = num.as_bytes();
            return (1..=2).contains(&b.len()) && b.iter().all(u8::is_ascii_digit);
        }
        return false;
    }
    if let Some(rest) = s.strip_prefix("OWASP-LLM") {
        let b = rest.as_bytes();
        return b.len() == 7
            && b[0].is_ascii_digit()
            && b[1].is_ascii_digit()
            && &b[2..7] == b":2025";
    }
    if let Some(num) = s.strip_prefix("CICD-SEC-") {
        let b = num.as_bytes();
        return (1..=2).contains(&b.len()) && b.iter().all(u8::is_ascii_digit);
    }
    if let Some(num) = s.strip_prefix("ASVS-V") {
        let b = num.as_bytes();
        return (1..=2).contains(&b.len()) && b.iter().all(u8::is_ascii_digit);
    }
    false
}

fn is_valid_live_rule_id(rid: &str) -> bool {
    if let Some(rest) = rid.strip_prefix("SC-LIVE-") {
        let n = rest.len();
        (3..=40).contains(&n) && rest.bytes().all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'-')
    } else {
        false
    }
}

#[derive(Debug)]
enum LiveJsonVal {
    Null,
    Bool,
    Int(i64),
    Str(String),
    Arr(Vec<LiveJsonVal>),
    Obj(BTreeMap<String, LiveJsonVal>),
}

struct LiveJsonParser<'a> {
    bytes: &'a [u8],
    pos: usize,
    depth: usize,
    nodes: usize,
}

impl<'a> LiveJsonParser<'a> {
    fn new(src: &'a str) -> Self {
        Self { bytes: src.as_bytes(), pos: 0, depth: 0, nodes: 0 }
    }
    fn skip_ws(&mut self) {
        while self.pos < self.bytes.len() && matches!(self.bytes[self.pos], b' ' | b'\t' | b'\r' | b'\n') {
            self.pos += 1;
        }
    }
    fn parse_str(&mut self) -> Result<String, String> {
        if self.pos >= self.bytes.len() || self.bytes[self.pos] != b'"' {
            return Err("expected string".to_string());
        }
        self.pos += 1;
        let mut out = String::new();
        while self.pos < self.bytes.len() {
            let b = self.bytes[self.pos];
            self.pos += 1;
            if b == b'"' {
                return Ok(out);
            }
            if b < 0x20 {
                return Err("unescaped control in json string".to_string());
            }
            if b == b'\\' {
                if self.pos >= self.bytes.len() {
                    return Err("truncated escape".to_string());
                }
                let esc = self.bytes[self.pos];
                self.pos += 1;
                match esc {
                    b'"' => out.push('"'),
                    b'\\' => out.push('\\'),
                    b'/' => out.push('/'),
                    b'b' => out.push('\u{0008}'),
                    b'f' => out.push('\u{000C}'),
                    b'n' => out.push('\n'),
                    b'r' => out.push('\r'),
                    b't' => out.push('\t'),
                    b'u' => {
                        if self.pos + 4 > self.bytes.len() {
                            return Err("truncated unicode escape".to_string());
                        }
                        let hex_s = std::str::from_utf8(&self.bytes[self.pos..self.pos + 4])
                            .map_err(|_| "invalid unicode escape".to_string())?;
                        let code = u16::from_str_radix(hex_s, 16)
                            .map_err(|_| "invalid unicode hex".to_string())?;
                        self.pos += 4;
                        if (0xD800..=0xDBFF).contains(&code) {
                            if self.pos + 6 > self.bytes.len() || self.bytes[self.pos] != b'\\' || self.bytes[self.pos + 1] != b'u' {
                                return Err("unpaired high surrogate".to_string());
                            }
                            let low_s = std::str::from_utf8(&self.bytes[self.pos + 2..self.pos + 6])
                                .map_err(|_| "invalid surrogate escape".to_string())?;
                            let low = u16::from_str_radix(low_s, 16)
                                .map_err(|_| "invalid surrogate hex".to_string())?;
                            if !(0xDC00..=0xDFFF).contains(&low) {
                                return Err("invalid low surrogate".to_string());
                            }
                            self.pos += 6;
                            let combined = 0x10000 + (((code as u32 - 0xD800) << 10) | (low as u32 - 0xDC00));
                            let ch = char::from_u32(combined).ok_or_else(|| "invalid codepoint".to_string())?;
                            out.push(ch);
                        } else if (0xDC00..=0xDFFF).contains(&code) {
                            return Err("unexpected low surrogate".to_string());
                        } else {
                            let ch = char::from_u32(code as u32).ok_or_else(|| "invalid codepoint".to_string())?;
                            out.push(ch);
                        }
                    }
                    _ => return Err("unknown json escape".to_string()),
                }
            } else if b < 0x80 {
                out.push(b as char);
            } else {
                let rem = std::str::from_utf8(&self.bytes[self.pos - 1..])
                    .map_err(|_| "invalid utf8 in json string".to_string())?;
                let ch = rem.chars().next().ok_or_else(|| "invalid utf8".to_string())?;
                out.push(ch);
                self.pos += ch.len_utf8() - 1;
            }
        }
        Err("unterminated json string".to_string())
    }
    fn parse_val(&mut self) -> Result<LiveJsonVal, String> {
        self.nodes += 1;
        if self.nodes > 50_000 {
            return Err("live_rules_too_many_json_nodes".to_string());
        }
        self.skip_ws();
        if self.pos >= self.bytes.len() {
            return Err("unexpected eof".to_string());
        }
        match self.bytes[self.pos] {
            b'"' => Ok(LiveJsonVal::Str(self.parse_str()?)),
            b'{' => {
                self.depth += 1;
                if self.depth > 16 {
                    return Err("live_rules_json_too_deep".to_string());
                }
                self.pos += 1;
                let mut map = BTreeMap::new();
                self.skip_ws();
                if self.pos < self.bytes.len() && self.bytes[self.pos] == b'}' {
                    self.pos += 1;
                    self.depth -= 1;
                    return Ok(LiveJsonVal::Obj(map));
                }
                loop {
                    self.skip_ws();
                    let k = self.parse_str()?;
                    self.skip_ws();
                    if self.pos >= self.bytes.len() || self.bytes[self.pos] != b':' {
                        return Err("expected colon".to_string());
                    }
                    self.pos += 1;
                    let v = self.parse_val()?;
                    if map.insert(k, v).is_some() {
                        return Err("duplicate_json_key".to_string());
                    }
                    self.skip_ws();
                    if self.pos >= self.bytes.len() {
                        return Err("unterminated object".to_string());
                    }
                    if self.bytes[self.pos] == b'}' {
                        self.pos += 1;
                        self.depth -= 1;
                        return Ok(LiveJsonVal::Obj(map));
                    }
                    if self.bytes[self.pos] != b',' {
                        return Err("expected comma in object".to_string());
                    }
                    self.pos += 1;
                }
            }
            b'[' => {
                self.depth += 1;
                if self.depth > 16 {
                    return Err("live_rules_json_too_deep".to_string());
                }
                self.pos += 1;
                let mut arr = Vec::new();
                self.skip_ws();
                if self.pos < self.bytes.len() && self.bytes[self.pos] == b']' {
                    self.pos += 1;
                    self.depth -= 1;
                    return Ok(LiveJsonVal::Arr(arr));
                }
                loop {
                    arr.push(self.parse_val()?);
                    self.skip_ws();
                    if self.pos >= self.bytes.len() {
                        return Err("unterminated array".to_string());
                    }
                    if self.bytes[self.pos] == b']' {
                        self.pos += 1;
                        self.depth -= 1;
                        return Ok(LiveJsonVal::Arr(arr));
                    }
                    if self.bytes[self.pos] != b',' {
                        return Err("expected comma in array".to_string());
                    }
                    self.pos += 1;
                }
            }
            b't' if self.bytes[self.pos..].starts_with(b"true") => {
                self.pos += 4;
                Ok(LiveJsonVal::Bool)
            }
            b'f' if self.bytes[self.pos..].starts_with(b"false") => {
                self.pos += 5;
                Ok(LiveJsonVal::Bool)
            }
            b'n' if self.bytes[self.pos..].starts_with(b"null") => {
                self.pos += 4;
                Ok(LiveJsonVal::Null)
            }
            b'-' | b'0'..=b'9' => {
                let start = self.pos;
                if self.bytes[self.pos] == b'-' {
                    self.pos += 1;
                }
                if self.pos >= self.bytes.len() || !self.bytes[self.pos].is_ascii_digit() {
                    return Err("invalid number".to_string());
                }
                if self.bytes[self.pos] == b'0' && self.pos + 1 < self.bytes.len() && self.bytes[self.pos + 1].is_ascii_digit() {
                    return Err("leading zero in json number".to_string());
                }
                while self.pos < self.bytes.len() && self.bytes[self.pos].is_ascii_digit() {
                    self.pos += 1;
                }
                let mut is_float = false;
                if self.pos < self.bytes.len() && self.bytes[self.pos] == b'.' {
                    is_float = true;
                    self.pos += 1;
                    if self.pos >= self.bytes.len() || !self.bytes[self.pos].is_ascii_digit() {
                        return Err("invalid fraction".to_string());
                    }
                    while self.pos < self.bytes.len() && self.bytes[self.pos].is_ascii_digit() {
                        self.pos += 1;
                    }
                }
                if self.pos < self.bytes.len() && matches!(self.bytes[self.pos], b'e' | b'E') {
                    is_float = true;
                    self.pos += 1;
                    if self.pos < self.bytes.len() && matches!(self.bytes[self.pos], b'+' | b'-') {
                        self.pos += 1;
                    }
                    if self.pos >= self.bytes.len() || !self.bytes[self.pos].is_ascii_digit() {
                        return Err("invalid exponent".to_string());
                    }
                    while self.pos < self.bytes.len() && self.bytes[self.pos].is_ascii_digit() {
                        self.pos += 1;
                    }
                }
                if is_float {
                    return Ok(LiveJsonVal::Null);
                }
                let s = std::str::from_utf8(&self.bytes[start..self.pos])
                    .map_err(|_| "invalid number".to_string())?;
                let n = s.parse::<i64>().map_err(|_| "invalid integer".to_string())?;
                Ok(LiveJsonVal::Int(n))
            }
            _ => Err("unexpected json token".to_string()),
        }
    }
}

fn live_str<'a>(map: &'a BTreeMap<String, LiveJsonVal>, key: &str) -> &'a str {
    match map.get(key) {
        Some(LiveJsonVal::Str(s)) => s.as_str(),
        _ => "",
    }
}

fn live_int(map: &BTreeMap<String, LiveJsonVal>, key: &str) -> Option<i64> {
    match map.get(key) {
        Some(LiveJsonVal::Int(n)) => Some(*n),
        _ => None,
    }
}

fn is_leap_year(y: i64) -> bool {
    (y % 4 == 0 && y % 100 != 0) || (y % 400 == 0)
}

fn days_from_civil(y: i64, m: u32, d: u32) -> i64 {
    let yr = y - if m <= 2 { 1 } else { 0 };
    let era = if yr >= 0 { yr } else { yr - 399 } / 400;
    let yoe = (yr - era * 400) as u64;
    let mp = if m > 2 { m - 3 } else { m + 9 } as u64;
    let doy = (153 * mp + 2) / 5 + (d as u64) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + (doe as i64) - 719_468
}

/// Strictly parse canonical UTC ISO-8601 timestamps (YYYY-MM-DDTHH:MM:SS[.frac](Z|+00:00)).
pub fn parse_iso8601_utc_unix_secs(ts: &str) -> Option<u64> {
    let core = ts.strip_suffix('Z').or_else(|| ts.strip_suffix("+00:00"))?;
    let (main_part, _frac) = match core.split_once('.') {
        Some((m, f)) => {
            if f.is_empty() || f.len() > 9 || !f.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            (m, f)
        }
        None => (core, ""),
    };
    let b = main_part.as_bytes();
    if b.len() != 19 || b[4] != b'-' || b[7] != b'-' || b[10] != b'T' || b[13] != b':' || b[16] != b':' {
        return None;
    }
    let y: i64 = std::str::from_utf8(&b[0..4]).ok()?.parse().ok()?;
    let m: u32 = std::str::from_utf8(&b[5..7]).ok()?.parse().ok()?;
    let d: u32 = std::str::from_utf8(&b[8..10]).ok()?.parse().ok()?;
    let hh: u64 = std::str::from_utf8(&b[11..13]).ok()?.parse().ok()?;
    let mm: u64 = std::str::from_utf8(&b[14..16]).ok()?.parse().ok()?;
    let ss: u64 = std::str::from_utf8(&b[17..19]).ok()?.parse().ok()?;
    if !(1970..=9999).contains(&y) || !(1..=12).contains(&m) || hh > 23 || mm > 59 || ss > 59 {
        return None;
    }
    let max_d = match m {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if is_leap_year(y) => 29,
        2 => 28,
        _ => return None,
    };
    if d < 1 || d > max_d {
        return None;
    }
    let days = days_from_civil(y, m, d);
    if days < 0 {
        return None;
    }
    Some((days as u64) * 86_400 + hh * 3_600 + mm * 60 + ss)
}

/// Fail-closed parser and cryptographic verifier for SC-GUARD-LIVE-V1 JSON payloads.
pub fn verify_and_parse_live_rules_json(
    raw: &[u8],
    trusted_pubkeys_hex: &[String],
    require_signature: bool,
) -> Result<(Vec<LiveOverlayRule>, LiveRulesMetadata), String> {
    let now_secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(|_| "live_rules_clock_error".to_string())?
        .as_secs();
    verify_and_parse_live_rules_json_with_policy(
        raw,
        trusted_pubkeys_hex,
        require_signature,
        now_secs,
        LIVE_GUARD_MAX_AGE_SECS,
        0,
    )
}

/// Fail-closed parser, ML-DSA-87 verifier, and replay-window policy validator.
pub fn verify_and_parse_live_rules_json_with_policy(
    raw: &[u8],
    trusted_pubkeys_hex: &[String],
    require_signature: bool,
    now_unix_secs: u64,
    max_age_secs: u64,
    min_poll_generation: u64,
) -> Result<(Vec<LiveOverlayRule>, LiveRulesMetadata), String> {
    if raw.len() > LIVE_GUARD_MAX_BYTES {
        return Err("live_rules_payload_too_large".to_string());
    }
    let text = std::str::from_utf8(raw).map_err(|_| "live_rules_invalid_utf8".to_string())?;
    let mut parser = LiveJsonParser::new(text);
    let root_val = parser.parse_val()?;
    parser.skip_ws();
    if parser.pos != parser.bytes.len() {
        return Err("live_rules_trailing_bytes".to_string());
    }
    let LiveJsonVal::Obj(doc) = root_val else {
        return Err("live_rules_root_not_object".to_string());
    };
    let schema_v = live_str(&doc, "schema_version");
    let contract_v = live_str(&doc, "contract_version");
    let polled_at = live_str(&doc, "polled_at");
    let poll_gen = live_int(&doc, "poll_generation").ok_or_else(|| "live_rules_bad_counters".to_string())?;
    let ref_sec = live_int(&doc, "refresh_interval_seconds").ok_or_else(|| "live_rules_bad_counters".to_string())?;
    let base_cnt = live_int(&doc, "base_rule_count").ok_or_else(|| "live_rules_bad_counters".to_string())?;
    let claimed_sha = live_str(&doc, "rules_sha256");
    let sig_alg = match doc.get("signature_alg") {
        Some(LiveJsonVal::Str(s)) if !s.is_empty() => s.as_str(),
        None => "unsigned",
        _ => return Err("live_rules_bad_signature_alg".to_string()),
    };
    let sig_hex = live_str(&doc, "signature_hex");
    let pub_hex = live_str(&doc, "public_key_hex");
    if schema_v != LIVE_GUARD_SCHEMA_VERSION {
        return Err("live_rules_bad_schema_version".to_string());
    }
    if contract_v.is_empty() || polled_at.is_empty() || has_forbidden_live_chars(contract_v) || has_forbidden_live_chars(polled_at) {
        return Err("live_rules_bad_header".to_string());
    }
    if poll_gen < 0 || ref_sec <= 0 || base_cnt < 0 {
        return Err("live_rules_bad_counters".to_string());
    }
    if claimed_sha.len() != 64 || !claimed_sha.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)) {
        return Err("live_rules_bad_sha256".to_string());
    }
    if sig_alg == "ed25519" {
        return Err("live_rules_unsupported_legacy_signature_alg".to_string());
    }
    if sig_alg != "ml-dsa-87" && sig_alg != "unsigned" {
        return Err("live_rules_bad_signature_alg".to_string());
    }
    let Some(LiveJsonVal::Arr(raw_rules)) = doc.get("live_rules") else {
        return Err("live_rules_missing_array".to_string());
    };
    if raw_rules.len() > LIVE_GUARD_MAX_RULES {
        return Err("live_rules_bad_count".to_string());
    }
    if let Some(lrc_val) = doc.get("live_rule_count") {
        match lrc_val {
            LiveJsonVal::Int(n) if *n >= 0 && (*n as usize) == raw_rules.len() => {}
            _ => return Err("live_rules_bad_count".to_string()),
        }
    }

    let mut validated: Vec<LiveOverlayRule> = Vec::with_capacity(raw_rules.len());
    let mut seen_ids: BTreeSet<String> = BTreeSet::new();
    for item in raw_rules {
        let LiveJsonVal::Obj(rm) = item else {
            return Err("live_rule_not_object".to_string());
        };
        let rid = live_str(rm, "id");
        let cat = live_str(rm, "category");
        let scope = live_str(rm, "scope");
        let mkind = live_str(rm, "match_kind");
        let needle = live_str(rm, "needle");
        let lvl = live_str(rm, "level");
        let name = live_str(rm, "name");
        let msg = live_str(rm, "message");
        let rem = live_str(rm, "remediation");
        let raw_short = match rm.get("short_description") {
            Some(LiveJsonVal::Str(s)) => s.as_str(),
            Some(LiveJsonVal::Null) | None => "",
            Some(_) => return Err("live_rule_bad_text".to_string()),
        };
        let short_d = if raw_short.is_empty() { msg } else { raw_short };
        let src_u = live_str(rm, "source_url");
        let obs = live_str(rm, "observed_at");
        let min_tail = match rm.get("min_tail") {
            Some(LiveJsonVal::Int(n)) => *n,
            None | Some(LiveJsonVal::Null) => 0,
            Some(_) => return Err("live_rule_bad_int".to_string()),
        };
        let savings = match rm.get("monthly_savings_usd") {
            Some(LiveJsonVal::Int(n)) => *n,
            None | Some(LiveJsonVal::Null) => 0,
            Some(_) => return Err("live_rule_bad_int".to_string()),
        };
        if !is_valid_live_rule_id(rid) || !seen_ids.insert(rid.to_string()) {
            return Err("live_rule_bad_id".to_string());
        }
        if !matches!(cat, "advisories" | "ai_cost_drift" | "eol_sunsets" | "iac_ci_security" | "secrets_credentials")
            || !matches!(scope, "manifest" | "dockerfile" | "workflow" | "iac" | "wrangler" | "code" | "markup" | "env" | "any_code_and_config")
            || !matches!(mkind, "contains_ci" | "contains_ci_no_hash" | "token_ci" | "secret_prefix")
            || !matches!(lvl, "error" | "warning" | "info")
        {
            return Err("live_rule_bad_enum".to_string());
        }
        if !(0..=64).contains(&min_tail) || !(0..=100_000).contains(&savings) {
            return Err("live_rule_bad_int".to_string());
        }
        if !(4..=160).contains(&needle.len()) || has_forbidden_live_chars(needle) {
            return Err("live_rule_bad_needle".to_string());
        }
        if mkind == "secret_prefix" && min_tail < 8 {
            return Err("live_rule_weak_secret_tail".to_string());
        }
        if scope == "manifest" && mkind != "secret_prefix" && parse_manifest_rule_needle(rid, needle).is_none() {
            return Err("live_rule_unpinned_manifest".to_string());
        }
        if name.is_empty() || msg.is_empty() || rem.is_empty() || short_d.is_empty() {
            return Err("live_rule_bad_text".to_string());
        }
        for txt_f in [name, msg, rem, short_d, obs] {
            if txt_f.len() > 512 || has_forbidden_live_chars(txt_f) {
                return Err("live_rule_bad_text".to_string());
            }
        }
        if !src_u.is_empty() && (!src_u.starts_with("https://") || src_u.len() > 256 || has_forbidden_live_chars(src_u) || src_u.chars().any(|c| c.is_whitespace())) {
            return Err("live_rule_bad_url".to_string());
        }
        let mut clean_cwe_ids: Vec<String> = Vec::new();
        match rm.get("cwe_ids") {
            None | Some(LiveJsonVal::Null) => {}
            Some(LiveJsonVal::Arr(arr)) => {
                if arr.len() > 8 {
                    return Err("live_rule_bad_cwe_ids".to_string());
                }
                for el in arr {
                    let LiveJsonVal::Str(cs) = el else {
                        return Err("live_rule_bad_cwe_ids".to_string());
                    };
                    if !is_valid_live_cwe_id(cs) {
                        return Err("live_rule_bad_cwe_ids".to_string());
                    }
                    if !clean_cwe_ids.contains(cs) {
                        clean_cwe_ids.push(cs.clone());
                    }
                }
            }
            Some(_) => return Err("live_rule_bad_cwe_ids".to_string()),
        }
        let mut clean_owasp_ids: Vec<String> = Vec::new();
        match rm.get("owasp_ids") {
            None | Some(LiveJsonVal::Null) => {}
            Some(LiveJsonVal::Arr(arr)) => {
                if arr.len() > 8 {
                    return Err("live_rule_bad_owasp_ids".to_string());
                }
                for el in arr {
                    let LiveJsonVal::Str(os) = el else {
                        return Err("live_rule_bad_owasp_ids".to_string());
                    };
                    if has_forbidden_live_chars(os) || !is_valid_live_owasp_id(os) {
                        return Err("live_rule_bad_owasp_ids".to_string());
                    }
                    if !clean_owasp_ids.contains(os) {
                        clean_owasp_ids.push(os.clone());
                    }
                }
            }
            Some(_) => return Err("live_rule_bad_owasp_ids".to_string()),
        }
        validated.push(LiveOverlayRule {
            id: rid.to_string(),
            category: cat.to_string(),
            scope: scope.to_string(),
            match_kind: mkind.to_string(),
            needle: needle.to_string(),
            min_tail: min_tail as usize,
            level: lvl.to_string(),
            name: name.to_string(),
            message: msg.to_string(),
            remediation: rem.to_string(),
            short_description: short_d.to_string(),
            monthly_savings_usd: savings,
            source_url: src_u.to_string(),
            observed_at: obs.to_string(),
            cwe_ids: clean_cwe_ids,
            owasp_ids: clean_owasp_ids,
        });
    }

    let calc_sha = compute_live_rules_sha256(&validated);
    if !ct_eq_bytes(calc_sha.as_bytes(), claimed_sha.as_bytes()) {
        return Err("live_rules_sha256_mismatch".to_string());
    }

    let mut trusted_set: BTreeSet<String> = BTreeSet::new();
    for k in TRUSTED_GUARD_PUBKEYS {
        if k.len() == MLDSA87_PK_BYTES * 2 && k.bytes().all(|b| b.is_ascii_hexdigit()) {
            trusted_set.insert(k.to_ascii_lowercase());
        }
    }
    for k in trusted_pubkeys_hex {
        let kt = k.trim();
        if kt.len() == MLDSA87_PK_BYTES * 2 && kt.bytes().all(|b| b.is_ascii_hexdigit()) {
            trusted_set.insert(kt.to_ascii_lowercase());
        }
    }
    let transcript = build_live_rules_transcript(
        schema_v,
        contract_v,
        polled_at,
        poll_gen as u64,
        ref_sec as u64,
        base_cnt as u64,
        validated.len(),
        &calc_sha,
    );
    let sig_status = if sig_alg == "ml-dsa-87" {
        if sig_hex.len() != MLDSA87_SIG_BYTES * 2 || pub_hex.len() != MLDSA87_PK_BYTES * 2 {
            return Err("live_rules_malformed_signature".to_string());
        }
        let pub_vec = hex_to_bytes_strict(pub_hex).ok_or_else(|| "live_rules_malformed_signature".to_string())?;
        let sig_vec = hex_to_bytes_strict(sig_hex).ok_or_else(|| "live_rules_malformed_signature".to_string())?;
        if !trusted_set.is_empty() && !trusted_set.contains(&pub_hex.to_ascii_lowercase()) {
            return Err("live_rules_untrusted_pubkey".to_string());
        }
        let pub_arr: [u8; MLDSA87_PK_BYTES] = pub_vec
            .try_into()
            .map_err(|_| "live_rules_malformed_signature".to_string())?;
        let sig_arr: [u8; MLDSA87_SIG_BYTES] = sig_vec
            .try_into()
            .map_err(|_| "live_rules_malformed_signature".to_string())?;
        if !mldsa87_verify(&pub_arr, &transcript, &sig_arr) {
            return Err("live_rules_invalid_signature".to_string());
        }
        if trusted_set.is_empty() { "valid_unpinned_key" } else { "verified_ml_dsa_87" }
    } else {
        if require_signature || !trusted_set.is_empty() {
            return Err("live_rules_signature_required".to_string());
        }
        "unsigned_tls_only"
    };

    // Replay protection checked AFTER signature verification (authenticate-before-claims)
    let polled_unix = parse_iso8601_utc_unix_secs(polled_at)
        .ok_or_else(|| "live_rules_bad_polled_at".to_string())?;
    if polled_unix > now_unix_secs.saturating_add(LIVE_GUARD_MAX_FUTURE_SKEW_SECS) {
        return Err("live_rules_polled_at_in_future".to_string());
    }
    let eff_max_age = max_age_secs.clamp(60, 86_400);
    if now_unix_secs.saturating_sub(polled_unix) > eff_max_age {
        return Err("live_rules_stale_payload".to_string());
    }
    if (poll_gen as u64) < min_poll_generation {
        return Err("live_rules_poll_generation_rollback".to_string());
    }

    Ok((
        validated,
        LiveRulesMetadata {
            schema_version: schema_v.to_string(),
            contract_version: contract_v.to_string(),
            polled_at: polled_at.to_string(),
            poll_generation: poll_gen as u64,
            refresh_interval_seconds: ref_sec as u64,
            base_rule_count: base_cnt as u64,
            live_rule_count: seen_ids.len(),
            rules_sha256: calc_sha,
            signature_status: sig_status.to_string(),
        },
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn make_temp_dir(label: &str) -> PathBuf {
        static TMP_SEQ: AtomicUsize = AtomicUsize::new(0);
        let pid = std::process::id();
        loop {
            let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
            let nanos = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .expect("clock")
                .as_nanos();
            let dir = std::env::temp_dir().join(format!("sc_rust_guard_{label}_{pid}_{nanos}_{seq}"));
            match fs::create_dir(&dir) {
                Ok(()) => return dir,
                Err(err) if err.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(err) => panic!("mkdir failed: {err}"),
            }
        }
    }

    #[test]
    fn strip_jsonc_trailing_commas_and_comments_preserves_lines() {
        let raw = "{\n  // comment\n  \"a\": [1, 2,],\n  \"url\": \"https://x.dev/a//b\",\n}\n";
        let clean = strip_jsonc_comments(raw);
        let parsed = JsonParser::new(&clean).parse_root().expect("valid jsonc");
        match parsed {
            JsonVal::Obj(map) => {
                assert!(map.contains_key("a"));
                assert_eq!(map.get("url"), Some(&JsonVal::Str("https://x.dev/a//b".to_string())));
            }
            _ => panic!("expected object"),
        }
    }

    #[test]
    fn detects_legacy_configs_eol_and_credentials_and_emits_sarif() {
        let dir = make_temp_dir("detects");
        fs::create_dir_all(dir.join(".github/workflows")).unwrap();
        fs::write(dir.join("wrangler.toml"), "name = \"legacy\"\n").unwrap();
        fs::write(dir.join("pyproject.toml"), "requires-python = \">=3.9\"\n[project]\ndependencies = [\"lemonsqueezy\"]\n").unwrap();
        fs::write(
            dir.join(".github/workflows/ci.yml"),
            "jobs:\n  b:\n    runs-on: ubuntu-20.04\n    steps:\n      - uses: actions/checkout@v2\n      - with:\n          node-version: '18'\n",
        )
        .unwrap();
        let cred = ["sk", "-proj-", "1234567890abcdef1234567890"].concat();
        let retired = ["gpt-", "3.5-turbo"].concat();
        fs::write(dir.join("app.py"), format!("M = \"{retired}\"\nK = \"{cred}\"\n")).unwrap();

        let findings = scan_repository(&dir).expect("scan succeeds");
        let rules: Vec<&str> = findings.iter().map(|f| f.rule_id.as_str()).collect();
        for req in ["SC-CF-001", "SC-PAY-001", "SC-PY-001", "SC-CI-001", "SC-NODE-001", "SC-AI-001", "SC-SEC-001"] {
            assert!(rules.contains(&req), "missing rule {req} in {rules:?}");
        }
        let sarif = findings_to_sarif(&findings);
        assert!(sarif.contains("StackCaliper PR Cost & Deprecation Guard"));
        assert!(sarif.contains("\"rules\""));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn missing_target_returns_not_found() {
        let res = scan_repository(Path::new("/tmp/stackcaliper_does_not_exist_12345"));
        assert!(res.is_err());
    }

    #[test]
    fn valid_wrangler_jsonc_with_trailing_commas_passes_cleanly() {
        let dir = make_temp_dir("valid_jsonc");
        fs::write(
            dir.join("wrangler.jsonc"),
            "{\n  // trailing commas OK\n  \"limits\": { \"cpu_ms\": 500, },\n  \"observability\": { \"enabled\": true, \"traces\": { \"enabled\": true, }, },\n}\n",
        )
        .unwrap();
        let findings = scan_repository(&dir).expect("scan ok");
        assert!(findings.is_empty(), "expected 0 findings, got {findings:?}");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn detects_node20_actions_and_exploited_cve_pins_with_risk_summary() {
        let dir = make_temp_dir("node20_cve");
        fs::create_dir_all(dir.join(".github/workflows")).unwrap();
        let old_co = ["actions/checkout", "@v4"].concat();
        let old_py = ["actions/setup-python", "@v5"].concat();
        fs::write(
            dir.join(".github/workflows/deploy.yml"),
            format!("jobs:\n  d:\n    runs-on: ubuntu-24.04\n    steps:\n      - uses: {old_co}\n      - uses: {old_py}\n"),
        )
        .unwrap();
        fs::write(
            dir.join("requirements.txt"),
            format!("{}\n", ["urllib3==", "1.26.4"].concat()),
        )
        .unwrap();

        let findings = scan_repository(&dir).expect("scan succeeds");
        let rules: Vec<&str> = findings.iter().map(|f| f.rule_id.as_str()).collect();
        assert!(rules.contains(&"SC-CI-002"), "expected SC-CI-002 in {rules:?}");
        assert!(rules.contains(&"SC-CVE-001"), "expected SC-CVE-001 in {rules:?}");

        let summary = compute_risk_summary(&findings);
        assert_eq!(summary.risk_score, 45);
        assert_eq!(summary.risk_grade, "D");
        assert_eq!(summary.remediation_sla, "Immediate (24h)");

        let json_out = findings_to_json(&findings);
        assert!(json_out.contains("\"risk_score\": 45"));
        assert!(json_out.contains("\"remediation_sla\": \"Immediate (24h)\""));
        let md_out = findings_to_markdown(&findings);
        assert!(md_out.contains("Risk Score:"));
        assert!(md_out.contains("SC-CVE-001"));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn detects_compiled_ecosystem_rules_and_risk_breakdown() {
        let dir = make_temp_dir("compiled_800");
        fs::write(
            dir.join("requirements.txt"),
            format!("{}\n{}\n", ["urllib3==", "1.26.6"].concat(), ["cryptography==", "41.0.2"].concat()),
        )
        .unwrap();
        fs::write(
            dir.join("Dockerfile"),
            format!("FROM {}\nRUN chmod 777 /app\n", ["python:", "3.7-slim"].concat()),
        )
        .unwrap();
        fs::write(
            dir.join("deploy.yaml"),
            "spec:\n  securityContext:\n    privileged: true\n    hostNetwork: true\n",
        )
        .unwrap();
        let oai = ["model=\"", "gpt-4o", "\""].concat();
        let gho = ["gh", "o_", "AbCdEf0123456789abcd"].concat();
        fs::write(
            dir.join("app.py"),
            format!("m = {oai}\ntok = \"{gho}\"\n"),
        )
        .unwrap();

        let findings = scan_repository(&dir).expect("scan compiled rules");
        let rules: Vec<&str> = findings.iter().map(|f| f.rule_id.as_str()).collect();
        for prefix in ["SC-ADV-", "SC-EOL-", "SC-IAC-", "SC-MODEL-", "SC-CRED-"] {
            assert!(
                rules.iter().any(|r| r.starts_with(prefix)),
                "missing prefix {prefix} in {rules:?}"
            );
        }

        let summary = compute_risk_summary(&findings);
        assert!(summary.active_rules_checked >= 750, "expected >= 750 active rules, got {}", summary.active_rules_checked);
        assert!(summary.raw_score >= 100);
        assert_eq!(summary.risk_score, 100);
        assert!(summary.capped_at_100);
        assert_eq!(summary.risk_grade, "F");
        assert_eq!(summary.remediation_sla, "Immediate (24h)");

        let json_out = findings_to_json(&findings);
        assert!(json_out.contains("\"raw_score\""));
        assert!(json_out.contains("\"active_rules_checked\""));
        assert!(json_out.contains("\"category_breakdown\""));
        let md_out = findings_to_markdown(&findings);
        assert!(md_out.contains("### Category Breakdown"));
        assert!(md_out.contains("| Severity | Points |"));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn hardens_symlinks_non_utf8_yaml_quotes_env_and_sarif_uris() {
        let dir = make_temp_dir("cwe_hardening");
        fs::create_dir_all(dir.join(".github/workflows")).unwrap();
        let ghp = ["gh", "p_", "1234567890abcdef1234567890abcdef1234"].concat();
        let mut py_bytes = b"# \xe9\nTOK = \"".to_vec();
        py_bytes.extend_from_slice(ghp.as_bytes());
        py_bytes.extend_from_slice(b"\"\n");
        fs::write(dir.join("latin1.py"), py_bytes).unwrap();
        fs::write(
            dir.join(".github/workflows/q.yml"),
            format!("jobs:\n  t:\n    runs-on: ubuntu-24.04\n    steps:\n      - run: \"echo ' # ok' && TOK={ghp}\"\n"),
        )
        .unwrap();
        fs::write(dir.join(".gitignore"), ".env\n.env.*\n.dev.vars*\n").unwrap();
        fs::write(dir.join(".env.production"), format!("TOKEN={ghp}\n")).unwrap();
        fs::write(dir.join(".dev.vars.example"), format!("TOKEN={ghp}\n")).unwrap();
        fs::create_dir_all(dir.join("public_repo")).unwrap();
        fs::write(dir.join("public_repo/leak.py"), format!("K = \"{ghp}\"\n")).unwrap();
        #[cfg(unix)]
        {
            let _ = std::os::unix::fs::symlink(".", dir.join("loop_a"));
            let _ = std::os::unix::fs::symlink(".", dir.join("loop_b"));
        }
        fs::write(dir.join("a#1?b%20c.py"), format!("K = \"{ghp}\"\n")).unwrap();

        let findings = scan_repository(&dir).expect("scan hardened");
        assert!(findings.iter().any(|f| f.file_path == "latin1.py" && f.rule_id == "SC-SEC-001"));
        assert!(findings.iter().any(|f| f.file_path == ".github/workflows/q.yml" && f.rule_id == "SC-SEC-001"));
        assert!(findings.iter().any(|f| f.file_path == ".env.production" && f.rule_id == "SC-SEC-001"));
        assert!(findings.iter().any(|f| f.file_path == ".dev.vars.example" && f.rule_id == "SC-SEC-001"));
        assert!(findings.iter().any(|f| f.file_path == "public_repo/leak.py" && f.rule_id == "SC-SEC-001"));
        let sarif = findings_to_sarif(&findings);
        assert!(sarif.contains("\"uri\": \"a%231%3Fb%2520c.py\""), "missing encoded uri in {sarif}");
        assert!(sarif.contains("\"uriBaseId\": \"%SRCROOT%\""), "missing uriBaseId in {sarif}");

        let deep = "[".repeat(80) + &"]".repeat(80);
        assert!(JsonParser::new(&deep).parse_root().is_err());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn hardens_v122_manifest_nested_action_cr_bom_logs_and_gitignore() {
        let dir = make_temp_dir("v122_hardening");
        fs::create_dir_all(dir.join(".github/actions/sub")).unwrap();
        fs::write(
            dir.join(".github/actions/sub/action.yml"),
            "name: sub\nruns:\n  using: 'node20'\n  main: index.js\n",
        )
        .unwrap();
        fs::write(
            dir.join("package.json"),
            "{\"dependencies\":{\"next\":\"14.1.0\",\"react-server-dom-webpack\":\"^19.0.0\"}}\n",
        )
        .unwrap();
        fs::write(
            dir.join("pyproject.toml"),
            "[project]\ndependencies = [\n  \"urllib3==1.26.4\",\n]\n",
        )
        .unwrap();
        fs::write(dir.join(".node-version"), "v18.19.0\n").unwrap();
        let gho = ["gh", "o_", "AbCdEf0123456789abcd"].concat();
        fs::write(dir.join("secret_cmt.py"), format!("# {gho}\n")).unwrap();
        fs::write(dir.join("bare_cr.py"), format!("x = 1\r# ok\rK = \"{gho}\"\r")).unwrap();
        let utf16_src = format!("K = \"{gho}\"\n");
        let mut bom_bytes = vec![0xFFu8, 0xFEu8];
        for u in utf16_src.encode_utf16() {
            bom_bytes.extend_from_slice(&u.to_le_bytes());
        }
        fs::write(dir.join("bom16.py"), bom_bytes).unwrap();
        let findings = scan_repository(&dir).expect("scan v122");
        assert!(findings.iter().any(|f| f.file_path == ".github/actions/sub/action.yml" && f.rule_id == "SC-CI-002"));
        assert!(findings.iter().any(|f| f.file_path == "package.json" && f.rule_id == "SC-CVE-001"));
        assert!(findings.iter().any(|f| f.file_path == "pyproject.toml" && f.rule_id == "SC-CVE-001"));
        assert!(findings.iter().any(|f| f.file_path == ".node-version" && f.rule_id == "SC-NODE-001"));
        assert!(findings.iter().any(|f| f.file_path == "secret_cmt.py" && f.rule_id.starts_with("SC-CRED-")));
        assert!(findings.iter().any(|f| f.file_path == "bare_cr.py" && f.line == 3 && f.rule_id.starts_with("SC-CRED-")));
        assert!(findings.iter().any(|f| f.file_path == "bom16.py" && f.rule_id.starts_with("SC-CRED-")));

        let log_safe = sanitize_log_field("a\nb\rc\u{0085}\u{202e}::stop-commands::##[error]");
        assert!(!log_safe.contains('\n') && !log_safe.contains('\r') && !log_safe.contains("::") && !log_safe.contains("##["));
        assert_eq!(encode_sarif_uri("//evil/../a\\b#c.py"), "evil/%2E%2E/a/b%23c.py");
        assert!(glob_match_iter("**/dist", "apps/web/dist"));
        let parsed_dir_rule = parse_gitignore_rule("**/dist/").unwrap();
        assert!(parsed_dir_rule.dir_only && glob_match_iter(&parsed_dir_rule.pat, "apps/web/dist"));
        assert!(glob_match_iter("*.env", "local.env"));
        assert!(glob_match_iter("**/*.env", "sub/local.env"));
        assert!(!glob_match_iter("*.env", "sub/local.env"));
        assert!(!glob_match_iter("*.env", "local.env.bak"));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn hardens_v124_symlinks_json_fail_closed_delimiters_and_xml_comments() {
        let dir = make_temp_dir("v124_hardening");
        fs::create_dir_all(dir.join("data")).unwrap();
        fs::create_dir_all(dir.join("ci_defs")).unwrap();
        fs::create_dir_all(dir.join(".github/workflows")).unwrap();
        fs::write(
            dir.join("data/deps.blob"),
            "{\"dependencies\":{\"next\":\"14.1.0\"}}\n",
        )
        .unwrap();
        fs::write(
            dir.join("ci_defs/wf.txt"),
            "name: ci\njobs:\n  a:\n    runs-on: ubuntu-20.04\n    steps:\n      - run: echo ok\n",
        )
        .unwrap();
        #[cfg(unix)]
        {
            let _ = std::os::unix::fs::symlink("data/deps.blob", dir.join("package.json"));
            let _ = std::os::unix::fs::symlink("../../ci_defs/wf.txt", dir.join(".github/workflows/ci.yml"));
        }
        fs::write(
            dir.join("app.csproj"),
            "<Project><!-- <PackageReference Include=\"Newtonsoft.Json\" Version=\"1.0.0\" /> --><ItemGroup><PackageReference\n Include=\"next\"\n Version=\"14.1.0\" /></ItemGroup></Project>\n",
        )
        .unwrap();
        fs::write(
            dir.join("pnpm-lock.yaml"),
            "packages:\n    workspace:next@14.1.0:\n      resolution: {}\n",
        )
        .unwrap();
        let findings = scan_repository(&dir).expect("scan v124 symlink targets");
        assert!(findings.iter().any(|f| f.file_path == "package.json" && f.rule_id == "SC-CVE-001"));
        assert!(findings.iter().any(|f| f.file_path == ".github/workflows/ci.yml" && f.rule_id == "SC-CI-001"));
        assert!(findings.iter().any(|f| f.file_path == "app.csproj" && f.rule_id == "SC-CVE-001"));
        assert!(findings.iter().any(|f| f.file_path == "pnpm-lock.yaml" && f.rule_id == "SC-CVE-001"));

        // #22 fail-closed malformed JSON & TOML unclosed delimiter & surrogate pair
        assert!(extract_json_deps("package.json", "{bad").is_err());
        assert!(extract_json_deps("package.json", "{\"a\":\"\\uD800\"}").is_err());
        assert!(extract_toml_deps("pyproject.toml", "[project]\ndependencies = [\n  \"urllib3==1.26.4\"").is_err());
        assert!(LineJsonParser::new("{\"a\":01}").parse_root().is_err());

        // #23 lossless JSON escaping of ##[ and ::
        let esc = json_escape("::stop-commands::##[error]");
        assert!(!esc.contains("::") && !esc.contains("##["));
        assert!(esc.contains("\\u003a") && esc.contains("\\u0023"));

        // #24 broken symlink fails closed
        #[cfg(unix)]
        {
            let bad_dir = make_temp_dir("v124_broken_sym");
            let _ = std::os::unix::fs::symlink("missing_target", bad_dir.join("dangling.py"));
            assert!(scan_repository(&bad_dir).is_err());
            let _ = fs::remove_dir_all(&bad_dir);
        }

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn multithreaded_scan_is_byte_identical_to_single_thread() {
        let dir = make_temp_dir("v126_mt_parity");
        let retired = ["gpt-", "3.5-turbo"].concat();
        for i in 0..16 {
            let body = if i % 3 == 0 {
                format!("M = \"{retired}\"\n")
            } else {
                format!("X = {i}\n")
            };
            fs::write(dir.join(format!("mod_{i:02}.py")), body).unwrap();
        }
        let scannable: Vec<(PathBuf, PathBuf, String)> = (0..16)
            .map(|i| {
                let name = format!("mod_{i:02}.py");
                let p = dir.join(&name);
                (p.clone(), p, name)
            })
            .collect();
        let mut f1 = scan_candidates_with_workers(&scannable, 1).expect("1-thread scan");
        let mut f8 = scan_candidates_with_workers(&scannable, 8).expect("8-thread scan");
        f1.sort_by(|a, b| a.file_path.cmp(&b.file_path).then_with(|| a.line.cmp(&b.line)).then_with(|| a.rule_id.cmp(&b.rule_id)).then_with(|| a.message.cmp(&b.message)));
        f8.sort_by(|a, b| a.file_path.cmp(&b.file_path).then_with(|| a.line.cmp(&b.line)).then_with(|| a.rule_id.cmp(&b.rule_id)).then_with(|| a.message.cmp(&b.message)));
        assert_eq!(findings_to_json(&f1), findings_to_json(&f8));
        assert_eq!(findings_to_sarif(&f1), findings_to_sarif(&f8));
        assert!(f1.len() >= 6);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn fips204_mldsa87_and_sha256_vectors_match_openssl() {
        let h_empty = bytes_to_hex_lower(&sha256_bytes(b""));
        assert_eq!(h_empty, "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
        let pk_v = hex_to_bytes_strict("9792bcec2f2430686a82fccf3c2f5ff665e771d7ab41b90258cfa7e90ec97124a73b323b9ba21ab64d767c433f5a521effe18f86e46a188952c4467e048b729e7fc4d115e7e48da1896d5fe119b10dcddef62cb307954074b42336e52836de61da941f8d37ea68ac8106fabe19070679af6008537120f70793b8ea9cc0e6e7b7b4c9a5c7421c60f24451ba1e933db1a2ee16c79559f21b3d1b8305850aa42afbb13f1f4d5b9f4835f9d87dfceb162d0ef4a7fdc4cba1743cd1c87bb4967da16cc8764b6569df8ee5bdcbffe9a4e05748e6fdf225af9e4eeb7773b62e8f85f9b56b548945551844fbd89806a4ac369bed2d256100f688a6ad5e0a709826dc4449e91e23c5506e642361ef5a313712f79bc4b3186861ca85a4bab17e7f943d1b8a333aa3ae7ce16b440d6018f9e04daf5725c7f1a93fad1a5a27b67895bd249aa91685de20af32c8b7e268c7f96877d0c85001135a4f0a8f1b8264fa6ebe5a349d8aecad1a16299ccf2fd9c7b85bace2ced3aa1276ba61ee78ed7e5ca5b67cdd458a9354030e6abbbabf56a0a2316fec9dba83b51d42fd3167f1e0f90855d5c66509b210265dc1e54ec44b43ba7cf9aef118b44d80912ce75166a6651e116cebe49229a7062c09931f71abd2293f76f7efc3215ba97800037e58e470bdbbb43c1b0439eaf79c54d93b44aac9efe9fbe151874cfb2a64cbee28cc4c0fe7775e5d870f1c02e5b2e3c5004c995f24c9b779cb753a277d0e71fd425eb6bc2ca56ce129db51f70740f31e63976b50c7312e9797d78c5b1ac24a5fa347cc916e0a83f5c3b675cd30b81e3fa10b93444e07397571cce98b28da51db9056bc728c5b0b1181e2fbd387b4c79ab1a5fefece37167af772ddad14eb4c3982da5a59d0e9eb173ec6315091170027a3ab5ef6aa129cb8585727b9358a28501d713a72f3f1db31714286f9b6408013af06045d75592fc0b7dd47c73ed9c75b11e9d7c69f7cadfc3280a9062c5273c43be1c34f87448864cea7b5c97d6d32f59bd5f25384653bb5c4faa45bea8b89402843e645b6b9269e2bd988ddacb033328ffb060450f7df080053e6969b251e875ecec32cfc592840d69ab69a75e06b379c535d95266b082f4f09c93162b33b0d9f7307a4eaaa52104437fed66f8ee3eabbd45d67b25a8133f496468b52baffdbfad93eef1a9818b5e42ec722788a3d8d3529fc777d2ba570801dfae01ec88302837c1fb9e0355727645ee1046c3f915f6ae82dad4fb6b0356a46518ffc834155c3b4fe6dafa6cc8a5ccf53c73a0849d8d44f7dcf72754e70e1b7dfb447bb4ef49d1a718f6171bbce200950e0ce926106b151a3e871d5ce49731bd6650a9b0ca972da1c5f136d44820ea6383c08f3b384cf2338e789c513f618cc5694a6f0cee104511e1ed7c5f23a1ebfd8a0db8424553240156dbf622831b0c643d1c551b6f3f7a98d29b85c2de05a65fa615eee16495bd90737672115b53e91c5d90028cf3f1a93953a153de53b44084e9ccff6b736693926daefebb2d77aa5ad689b92f31686669df16d1715cc58f7a2cfb72dd1a51e92f825993a74022be7e9eb6054654457094d14928f20215e7b222ac56b51adbec8d8bdb6983979a7e3a21b44b5d1518ca97d0b5195f51ed6a24350c89747e1edea51b448e3e9147054ce927873c90db394d86888e07dff177593d6f79e152302204aeb03be2386af3e24078bd028b1689f5e147c9f452c8ceb02ec59cc9db63a03576ceeafe98239023897da0236630a53c0de7f435a19869792fab36e7b9e635760f09069e6432e700035ac2a02879fff0a1e1bec522047193d94eb5df1efd53eea1144ca78940852f5ec9727904b366ede4f5e2d331fad5fc282ea2c47e923142771c3dd75a87357487def99e5f18e9d9ed623c175d02888c51f82c07a80d54716b3c3c2bdbe2e9f0a9bbaaebeb4d52936876406f5c00e8e4bbd0a5ec05797e6207c5ab6c88f1a688421bd05a114f4d7de2ac241fa0e8bedff47f762ddcbeaa91004f8d31e85095c81054994ad3826e344ba96040810fc0b2ad1de48cfade002c62e5a49a0731ab38344bc1636df16bf607d56855e56d684003c718e4bad9e5a099979fcddeeb1c4a7776cd37a3417cb0e184e29ef9bc0e87475ba663be09e00ab562eb7c0f7165f969a9b42414198ccf1bff2a2c8d689a414ece7662927665689e94db961ebaec5615cbc1a7895c6851ac961432ff1118d4607d32ef9dc732d51333be4b4d0e30ddea784eca8be47e741be9c19631dc470a52ef4dc13a4f3633fd434d787c170977b417df598e1d0dde506bb71d6f0bc17ec70e3b03cdc1965cb36993f633b0472e50d0923ac6c66fdf1d3e6459cc121f0f5f94d09e9dbcf5d690e23233838a0bacb7c638d1b2650a4308cd171b6855126d1da672a6ed85a8d78c286fb56f4ab3d21497528045c63262c8a42af2f9802c53b7bb8be28e78fe0b5ce45fbb7a1af1a3b28a8d94b7890e3c882e39bc98e9f0ad76025bf0dd2f00298e7141a226b3d7cee414f604d1e0ba54d11d5fe58bccea6ad77ad2e8c1caacf32459014b7b91001b1efa8ad172a523fb8e365b577121bf9fd88a2c60c21e821d7b6acb47a5a995e40caced5c223b8fe6de5e18e9d2e5893aefebb7aae7ff1a146260e2f110e939528213a0025a38ec79aabc861b25ebc509a4674c132aaacb7e0146f14efd11cfcaf4caa4f775a716ce325e0a435a4d349d720bcf137450afc45046fc1a1f83a9d329777a7084e4aadae7122ce97005930528eb3c7f7f1129b372887a371155a3ba201a25cbf1dcb64e7cdee092c3141fb5550fe3d0dd82e870e578b2b46500818113b8f6569773c677385b69a42b77dcba7acffd95fd4452e23aaa1d37e1da2151ea658d40a3596b27ac9f8129dc6cf0643772624b59f4f461230df471ca26087c3942d5c6687df6082835935a3f87cb762b0c3b1d0dda4a6533965bef1b7b8292e254c014d090fed857c44c1839c694c0a64e3fad90a11f534722b6ee1574f2e149d55d744de4887024e08511431c062750e16c74ab9f3242f2db3ffb12a8d6107faa229d6f6373b07f36d3932b3bdb04c19dd64eadd7f93c3c564c358a1c81dcf1c9c31e5b06568f97544c17dc15698c5cb38983a9afc42783faa773a52c9d8260690be9e3156aa5bc1509dea3f69587695cd6ff172ba83e6a6d8a7d6bbebbbcda3672731983f89bc5831dc37c3f3c5c56facc697f3cb20bd5dbadbd702e54844ac2f626901fe159db93dfd4773d8fe73562b846c1fc856d1802762840ebc72d7988bde75cbca70d319d32ce0cc0253bb2ad455723ee0c7f4736ce6e6665c5aca32a481c53839bc259167b013d0423395eeb9aaaee3206149a7d550d67fc5fdfe4a8a5c35d2510b664379ab8f72855a2af47abce2a632048eaf89e5cb4a88debc53a595103acce4f1cff18acff07afe1eb5716aa1e40b63134c3a3ae9579fa87f515be093c2d29db6d6b65c93661e00636b592704d093cc6716c2342eb1853d48c85c63ac8a2854462c7b77e7e3bd1eac5bca28ffaa00b5d349f8a547ad875b96a8c2b2910c9301309a3f9138a5693111f55b3c009ca947c39dfc82d98eb1caa4a9cbe885f786fa86e55be062222f8ba90a974073326b31212aece0a34a60").unwrap();
        let sig_v = hex_to_bytes_strict("8fd495cc145bdd82a532c435e9a15317bdff2971da0aed227f28cb568f9b1008a3cbe4ec2ae289df78335e0c8b7a9fb74b45fc37ddaebca0a303bbfc63c4f2473628a04a3476548bfa9dc05c7121efdfd3adacc040f34d069a214d6fcc51a58a6f170008b707021337764326d0afc44dcab7016add950953a3b91326030e7e0ef0b0aab5e5fcc9823de9cfe168f6651729b6392f474bda75be2a3bc0bd22432da58852c60e4377ae67b107816f7b7d18cae1dc0a89c74597afca60d9d9f5ffb7c44d7ee4057cc89fee89acb2c320752608c5f2ce2f413dfb5a45ee0dcc1d4678eb670e56a67b7362bdff3be685137d1b0ba4e1ef3f1f63192f1667469ecf9e6548d702ed766103086e56689ba5ac9a20474e621ea9cabe2335d4568767518653d8d167f575c93e85dd779f57424a32ff0d61e308ef45b58ba63c6f4af8468dbfceee7c0f57134c064faaecac560591959dbb57f23e3546262846b9fab27c6c91db96a341b05d03936449d78f9e7ca8d91cd9340831edb63df32a066d9e5ac53ba3928f90560c2fbd8aa54a7c9fb53b32ac4a3e976ca3993b3d703dd2385b2b81d0cc8a382be366cb203daea5a91f6d08f3fd7694353d305b4c8b6ecab73449854426c8412d92aa10c4941b68b27f30591ddd85fe2c3b45fc2a95df66403183e1bf23b9b3802ee8e89925e1ac7add46286476670e0ab9e80779c2a926912b6ea80c1b5b6e2ec1ee875cf38b1317fa82da05b5d2abe837fdf5e020503587c82e728441c43e6a445ae315ff8a21af4568c7b15975a11f3f5b4954e57c3e02892794461c168fc299ea56c59c4d4484e687392efd28f110321039aa5e52281fc9c5b0b5cde6e5760cfedefdec4adaefbedff2914a387eabb56fd10e099dc1757a8210b4edf1aacdc9e20b0cfc5487ccb505898d5875feaaa13f30ad004f236911ef7b7017f5238553982f62b674f51f99e455360b58ad023eab13d1a61ad92a977cf2205a708330d5f2139b6d32818574b4656a3f73f7ae434c982071fc12adea37be5e2419c31054eba0dd495341aa92a3e38acdfe006400285de8f0a8c343f3e4bed3130663fbd282e3258e91753185c9aac860cff6400baeda0224bbb5f32a55ce8e88c5cce8db80e4f19bc980306d9c65ea34412d514a96cc2a6d2f4042b3c997642707ba5645afaa70b32ec29ca52c031128e446f9fb9d8d907cddccf8f990b3be310586858adbddb1e643475583f10ab35cf3613bf97854a8f20b14d21a78581f357d53842232940cff50eb100a669eefe0fe4c732361864ea54c559b10218bcc73964535efc3a86f455c8624be8a6230b0b1d82302535c301ffc3ce8e0966d05de8224e14c1c9e66b96acd6a932551ed1d72cfe3e38a0d0cdd554c7dd3b560e8b11d9f887f7c1d42b851722ac8cd49399e0c4372a3a1df47ca44128f5ae6162564da112b7f437f50714ce3f8e197384d186a1166bfb988ca8fa7440e257e1dce1591f3902a56a128f8a9a51d6980c108bae01b6d1aa4fd0d3333d1fc094ff4c86eb7116411604067b1068dad8349b3696bb289f609997fea85825a229e6f0a0c5b6eb2f8ffee34292f61d13472e52b36991819d3905520148d1774bac38c80c74d0c9a350840054ae02109578a8fe59f4ea183aa47ec1dca984e1f9c6fc7129640245a506acdbfe15990a16ca61bde51da1d34913b41347053def370f9ddfde9be6a4ffa6c76106ef39646dea86d9be31a42efed510eecb65b083024bbfe899640b58f30d1c526e4b90b52a3310143fa47f98372b3ef122743a3739e2c62be5c639cd04f41e65cffbf03aaa385640fc11e9ca0b38fad09620f5e1277a2daf55db3d6b018e08a5a1ac2b7ce2336d0758a3804d0a6b068ebc63eff514c2755320fa379801c1224afb5e753a4467a92bae713140e493be027a4caf244b07fc9ceecab25ad2caec426d087a5c6e159180a757965e786f82dbb7244e50df6d54a322ebe34d60b59d0e39f39dc261189c22783279c020cb7121f3a3fdca20a7e0b185f3e97fe26a0bfcddced73558fc1591e5711d3b7fec08079125487a07477587a60eab6171db663112e792df064eb3fc199dc3e659f5f7abbfe11eb78aa4a3bee15caadc026cdc787f50fce5d97fa1aa0a57ffaf19c69d415b10b7536c762974fade8a64604e3d42e82922d518fe4a2b217a4e697f5ff1c43ffbb6b9faf2782e7725fff0a5da452ccbe7873ff783cf460766debf5240168729eaf1cac8873bc2405181a60641f44cd6abc4ac1703dd2aa1000b45c67242166b7e5420221041a9fa474e1e19b1db62bacd1c4c9c8422ee8b052540502f8cce0ba7ee6f8099ef6ec5e1a0eb305923cd645cdd820fc37539611a20ad7d6cb2b19fe4aed7977564e607246fe36d2d2c87fee81549ead037bb66be087bf0942e54a1b26fe835c0c115d1e51222b2c8f30f4f5c0572e8dfb01e1a6c067a23960112a31d06a2cbaafd80c19a02850003102a4ad7b5c28f4924223c779ccaceb5cb13891c35551cba2cea1915b119195a4f887f485bc36b4db934e1c45ad73d860ef97d8d43b870a4d2e35030aee8ab06c08dc2f66090acb1baabd714344ffd3e4ebebca5cdbb3920a9f4261b49d1edc82fb29edf4b365da30b67ea37a362669aa7694f3124bae1095510d229077b64224123ef59f4e870c3fba77f4d4b3777c6d25c9777c75f78d992c48399c3983b863eba28f8af061c25af1193ae8a10281362aa31ca0add976c82dd280c9cee07fc78914b8a48f12b71d7e5a516a2c2c1fc6df05ec1999507c56cfaa668296a7dd227869585133724fe2a5ea786602d93b5f211dde812ccab7d0f588bd84edb13b36b4ed1d7023932cf59ddb79028070783e101cef4fb1b9dbebc0bd3489848dd1b0bbee6f86f30707d6169a0f6f280758fccbd89bfdb6eebb5b42be465877c4b37bd7f92731e675b4c79aca14c27410d6e3db4cc0f38693c193c70cef2cccf44440a3aadd1e117cba503e945287b77076b75bc085ce3cd98fabadfdf44cbfd6bd716a3b966d4a1549ec4223d6f5b1dc037dc6044e536242ef58c9cdcfd8956ac5b173262d88e2f4b86eb3e3f298cbb353b030d7645e3b13041e7c31df617b9211164cc09d52fc18771ba2bbb802aceb39de9e2d6195666ab0784b5b184413e3164df958cb2119113bd5ddadb8dbf4f3392f7064d96d81c8d34d8c407b359921f5fa80552b5275030cb862860589f636ec684a956847785950c1fe2f468d1ab5f366d9eaf109235b8de25322b7ea23580d3c8c395fd0233df9d787bdc1dd83f5293048412ede44c3787d24781d289d771870158bd8030847df907463d60f868d667a2899a41946101c2cc62f4491314e640d8023287150d99ddf33a496ef186c0f72bbd44f209e451b007713019e64b6e95d953f38b21165ec70ba8dc4fd2a0e7dea0771ce95d8ce21a9563e430e59b9f7842c3525f9f3b473c9cc899d148caea08faff2402f7403df562636474cbbb5e8a6ea2bedb0d24079087bcf0bdce5a753a2825e13d20a32d64da16ee0742f6658261ef290a0f29ccce7deb8e19629d9de46a4eb2cc4fa293f2f613aea6b36c28c96bc8a47d6805c11305432d94075d11386a831b05eb23579e0ac01f5a163c1bae88f14ab5fc51a40601c5a16d45d753f1daca99a7870a4347963f5f3cd966d158c899b095b9b086d93ff55d24656521b945f2543645770175eba63588e6692b87e56633873c24a95eaa39e078dca857ffdfb483f5e78bbb57a0107d2b9339b995318ac711a5b0ce655235bb0ad5d5645b19b6a4afd93941e2c3e19b829b1eb602a54e6c869d088d8eef2d19b98ddb06bd49277c4b34108ab3c50ff1af1a35481d3fbe9bc411efee4fd82c480161a2eaf0a7e0b81433aa0056b60300588e7c5000708aa9d325da6257c597adfa55ed2f72954bb75744a38a1164a37debd94d9a43fbc69e73365d65c3867c3f1b15b1209e47f14a0b0d5026dd4b7287ac1b2e348084ca0012dceaa0f36232aab2652821f0c045dd6930373d25ed9661acf453097be3df415acc1565d81762a3a5e52851e358a854009c7d55ef2bc99e728661ef24662a1e6117cd7b909f3b937e142e415ffdc03719220392b1c6f05d1095232f5fc5887062ff7e8dc1ce011565dd4d6f63376f3b66089a525c1a21f0a42f67a1f2d26a023f44ad3ffddecf6bc36b0a5f569d7f6e03ec0d4abdb5cb79f7ca889126e88598f2366be87b4b49ef9947013db26703b5a068daafab723a053c08f0f02293f4e6bcceb33b4df91fec39f88e1f0c7f596f0c01f4924ece429d7a71eb00db6c167918f1d5c593e65bc8a3bfa02bb1e7041ac6e48b0622a3d679a2ef0c9a7da644673474da76d384d300fa4aeb8376fb1ebd5785a3a26810b754f6306d358506908788934e6d95fe895ae36bf894e50250f0e9cb9478bd9c2fd4735a5112e2a8f2de3b11e5b6024dd7d8051674483caf9dc94ef2ee91c5d591cfbb2e36d96d703ab6544cf0cd47f5c7c21912ee4e09c8114336c4e4352ed2ffc752f33f8ddd7e654fae520d6119912a06a806d6659160c04e200d1dff09e0ae78fa04b4ab6402b6cf6e4de8ce586ec401a5e069300c210cf0f64d8208dd6660c999896a6ddf0c451d802709f973f552ef64f71eaf3820781cc537ed9ef600b2d1432ccabc28f3108bbba948212e0dee5977265a5bd1d55bb1f53104b079aacf787a4c1d370d35a7f4394849b01341817067fb9fa1c9005ce0ccb386179e42503059af02c8c361588e8425b2e71d8fd79b88a599105d131b6a39d04680c054caec47af7d8fa4e8ce05cef92af7bfd7eb6d7258855d357838beb93bfb1eaf6cc848219e8807d976a0aa50476c62e943c4277d3ec5ad3a34f16972d6524ddbacf3775c9c16a87d01536c573bebc915aad6e233044d85fa09cef3e5ac0385523532dd57a6d3671ebd030d5685c55267b4f8e1af9c1632b890c6d4597d853d24585beebf31d00224153941b472b8389476882d146adb7515eb82f5f5e9918c29e29f713a2c79f2c497012e2a83b50990765afdd8e5011862de8f1730cfed54f6bfca04364d69c8c5533a9bcb7d4ce284afe8a559ca2993c540183227bb350ff44f6c8f387336a6215aeea26b43570af93cde4aedd7dbce31df0702a69a185058f0f10d1dc6a285865c836072c77c93b9285c8e85915e52e11d51472b7154e368b4bd9192f3a90866213340bab762e5d2aa030604b3d8e8ed264cffef539cfa6227954a1870898b63fce6fa889c78b9bd56a39188b9cd390ee76fc8b052fba0262ef14318b5bf9b4db6b8b59f1dbd2d94fb30f2d69ca38dee57e6b9c9c594215fa8561cb2e0d437d363f794f23ac6238ea74765945c06f27eabe3bc4deddca28988bd8bb686564e1aa61c8a0a749e944b32fb3c0bd4a393550e568dacb6056d5c4f428cd08435ff43469723e50e7764a6739ce6eb9c17652a1469cf6fbd429b4ba22cb428940fd1c75f5047c8c867a8ac6bc9d98ee859b683b37f68dd92afa587d6f173da246203aadaf63e823cbfed36e80053258358482f9cea5c89d6c60d71038acdf221a052befc55a4168868729f529a7dab9a065fcec787690d1dca77ca5c2d05e1ef5fa42a9230817116b4abc0f7fa52493b37b87180e2cf23eaa6ff5057eaa50d2128e41e1479d5684743643bf8a0d31adf05828f80532e2723efe0ecb162812eaec3beab5535aa698dffc5540059eb138131c9eefacf5d25a0e8f92b0b812ade71d68c46242086f8fd6a67a69168c3de3d8502ca6030745c3f3ce1d8b9ac5aaacfb3933c948b4623730d2e07c3542015853ee60ce498a3d56c5c3776e2ed92e2581fcd32a369931b2fe3a4829a847c435db3b1d5e2b1b7b79ef58feef4e8fb6511c3f4cabe16d9408b816e492a96fa627bbe08ce9d23c5616676306a22e2c4230b2a4b4f44dae3205c0efcf644fd7f4fe7b479420d3520039aee4d6313477f90afdc9eeda21b60ca0ad5de77e901da65b8c907b81fca63bcba7bd1cdb0f8abaf5f93c19f62f0a4aff4f5f95c99788b95650dd7ae55e2fef09641dfe337e624d88f0621a4434782a85ae8dc4b17d687794155f2356e39036441a3da34d142e3eed1f762f43437621707c9197fc92b10fa3e0e2c34e1ea822f60bf16e83b261554dcec9876686900105c8c81921d028e14b9d295d348b9af022e91126715f43675d6cc9482e2d041588eb04a2d84cbbd1db84a7625aea75d21f0f27b159d4409b210fc78715a64a606009a670089f515681deac4d824a870d68eb94366910472302c1ff98d356b2e4d551ed1cbff63ad5c23ae0c41c98994102ae9e260805152c05492c8ce856b0a58e40d43bdc1aa0e611ac1604aa97246561b8d057f90859c4043733529568f4fc9fc7dc1ec302ce0e40a8b4bddcf25d65a0f0f6091dab091ea3e7fc4950588bcebac8e216283a5564979baeb6dae71d6a7895c4c9d6e900000000000000000000000000000000000000000000000000000000070c0f14191c272f").unwrap();
        assert_eq!(bytes_to_hex_lower(&sha256_bytes(&pk_v)), "91dc389cfaa01470b7f66eee45a4ae9026d154817c754dfe22298b3fa241ffcd");
        assert_eq!(bytes_to_hex_lower(&sha256_bytes(&sig_v)), "e0044406a8b09cba61a6a582790bb14aec2812f6824ea59539c79d69fcbc951d");
        let pk: [u8; MLDSA87_PK_BYTES] = pk_v.try_into().unwrap();
        let sig: [u8; MLDSA87_SIG_BYTES] = sig_v.try_into().unwrap();
        let msg = b"StackCaliper FIPS 204 ML-DSA-87 KAT";
        assert!(mldsa87_verify(&pk, msg, &sig));
        assert!(!mldsa87_verify(&pk, b"tampered", &sig));
        let mut bad_sig = sig;
        bad_sig[0] ^= 0x01;
        assert!(!mldsa87_verify(&pk, msg, &bad_sig));
    }

    #[test]
    fn hardens_v130_cwe_bounds_parallel_cap_and_sarif_tags() {
        // #23 unconditional '#' escaping
        let esc_h = json_escape("a#b##[error]::stop-commands::");
        assert!(!esc_h.contains('#') && !esc_h.contains("::"));
        // #28 parse_pep508_spec bounds (spec, pkg name, clause count)
        let mut deps = Vec::new();
        let big_spec = format!("{}==1.0", "a".repeat(600));
        assert!(parse_pep508_spec(&big_spec, 1, &mut deps).is_err());
        let mut clauses = String::from("urllib3");
        for i in 0..33 {
            clauses.push_str(&format!(",==1.0.{i}"));
        }
        assert!(parse_pep508_spec(&clauses, 1, &mut deps).is_err());
        assert!(extract_toml_deps("cargo.lock", &format!("[[package]]\nname = \"{}\"\nversion = \"1.0\"\n", "x".repeat(600))).is_err());
        // #27 parallel MAX_FINDINGS deterministic error precedence
        let dir = make_temp_dir("v130_prec");
        let retired = ["gpt-", "3.5-turbo"].concat();
        let line_hit = format!("M = \"{retired}\"\n").repeat(600);
        fs::write(dir.join("00_bad_package.json"), "").unwrap();
        fs::write(dir.join("package.json"), "{bad").unwrap();
        for i in 0..24 {
            fs::write(dir.join(format!("z_{i:02}.py")), &line_hit).unwrap();
        }
        let e1 = scan_repository_with_workers(&dir, Some(1)).unwrap_err().to_string();
        let e16 = scan_repository_with_workers(&dir, Some(16)).unwrap_err().to_string();
        assert!(e1.contains("package.json") && e16.contains("package.json"));
        let _ = fs::remove_dir_all(&dir);
        // #27 pure overflow across multiple small files (< 10k each)
        let ov_dir = make_temp_dir("v130_overflow");
        for i in 0..20 {
            fs::write(ov_dir.join(format!("m_{i:02}.py")), &line_hit).unwrap();
        }
        let ov1 = scan_repository_with_workers(&ov_dir, Some(1)).unwrap_err().to_string();
        let ov8 = scan_repository_with_workers(&ov_dir, Some(8)).unwrap_err().to_string();
        assert!(ov1.contains("10000") && ov8.contains("10000"));
        let _ = fs::remove_dir_all(&ov_dir);
        // SARIF CWE metadata
        let s = findings_to_sarif(&[]);
        assert!(s.contains("external/cwe/cwe-798") && s.contains("security-severity"));
        // ISO-8601 strict UTC parser
        assert!(parse_iso8601_utc_unix_secs("2026-12-22T15:30:00Z").is_some());
        assert!(parse_iso8601_utc_unix_secs("2026-12-22T15:30:00.123Z").is_some());
        assert!(parse_iso8601_utc_unix_secs("2026-02-29T00:00:00Z").is_none());
    }
}
