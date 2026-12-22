//! StackCaliper zero-dependency static repository scanner for PR gates and local CLI checks.
//!
//! SCRIPT_VERSION = "1.29.3"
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

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::fs::{self, OpenOptions};
use std::io::{self, Read};
use std::path::{Component, Path, PathBuf};
use std::rc::Rc;
use std::sync::atomic::{AtomicUsize, Ordering};

pub const SCRIPT_VERSION: &str = "1.29.3";
pub const TRUSTED_GUARD_PUBKEYS: &[&str] = &["8a68fc5f83b2edbc48f7bb65a97f176fdd29b128369e00410ec9abde2d2461b4"];
pub const LIVE_GUARD_SCHEMA_VERSION: &str = "1.0.0";
pub const LIVE_GUARD_MAX_RULES: usize = 64;
pub const LIVE_GUARD_MAX_BYTES: usize = 2 * 1024 * 1024;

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
}

pub const RULE_DESCRIPTORS: &[RuleDescriptor] = &[
    RuleDescriptor {
        id: "SC-CF-001",
        name: "Legacy Wrangler TOML",
        short_description: "Migrate wrangler.toml to wrangler.jsonc.",
    },
    RuleDescriptor {
        id: "SC-CF-002",
        name: "Cloudflare Worker Safety",
        short_description: "Require valid JSONC, observability traces, and limits.cpu_ms.",
    },
    RuleDescriptor {
        id: "SC-PAY-001",
        name: "Sunsetting Payment Rail",
        short_description: "Replace sunsetting LemonSqueezy billing rail (ends March 31, 2027).",
    },
    RuleDescriptor {
        id: "SC-CI-001",
        name: "Deprecated GitHub CI Pin",
        short_description: "Upgrade retired GitHub runners or Node-16 actions.",
    },
    RuleDescriptor {
        id: "SC-CI-002",
        name: "Node-20 GitHub Action Sunset",
        short_description: "Pin Node-24 compatible v7 action commit SHAs ahead of the Node-20 runner sunset.",
    },
    RuleDescriptor {
        id: "SC-CVE-001",
        name: "Actively Exploited Dependency Pin",
        short_description: "Upgrade vulnerable package pins exposed to active CISA KEV or critical CVEs.",
    },
    RuleDescriptor {
        id: "SC-AI-001",
        name: "Retired AI Model Identifier",
        short_description: "Replace retired or costly legacy LLM identifiers.",
    },
    RuleDescriptor {
        id: "SC-PY-001",
        name: "End-of-Life Python Version",
        short_description: "Upgrade Python version floor to >=3.11.",
    },
    RuleDescriptor {
        id: "SC-NODE-001",
        name: "End-of-Life Node.js Version",
        short_description: "Upgrade Node.js runtime to active LTS (>=22).",
    },
    RuleDescriptor {
        id: "SC-SEC-001",
        name: "Embedded Live Credential",
        short_description: "Remove hardcoded API keys, GitHub tokens, or private keys before push.",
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
const MAX_TOTAL_SCANNED_BYTES: usize = 256 * 1024 * 1024;
const MAX_XML_BUF_BYTES: usize = 64 * 1024;
const MAX_MARKDOWN_FINDINGS: usize = 200;

fn push_dep(deps: &mut Vec<DepEntry>, entry: DepEntry) -> io::Result<()> {
    if deps.len() >= MAX_MANIFEST_DEPS {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("Manifest dependency count exceeds limit ({MAX_MANIFEST_DEPS})"),
        ));
    }
    deps.push(entry);
    Ok(())
}

fn push_finding(findings: &mut Vec<GuardFinding>, finding: GuardFinding) -> io::Result<()> {
    if findings.len() >= MAX_FINDINGS {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("Guard findings exceed maximum safe limit ({MAX_FINDINGS})"),
        ));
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
        } else {
            out.push(ch);
        }
    }
    out.replace("::", ":\\x3a").replace("##[", "#\\x23[")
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
    ) || ext_low == "csproj"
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
        let lead = line.bytes().take_while(|b| *b == b' ').count();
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
        } else {
            out.push(ch);
        }
    }
    out.replace("::", ":\\x3a").replace("##[", "#\\x23[")
}

fn sanitize_md_cell(text: &str) -> String {
    let base = text.replace('\\', "\\\\").replace('|', "\\|").replace('`', "'");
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
    let is_iac = matches!(ext.as_str(), "tf" | "tfvars" | "hcl")
        || (matches!(ext.as_str(), "yml" | "yaml") && !is_workflow_target);
    let is_code = is_code_ext(&ext);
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
        "any_code_and_config" => {
            is_manifest
                || is_dockerfile
                || is_workflow_target
                || is_iac
                || is_wrangler
                || is_code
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
        i += 1;
    }
    let pkg = normalize_pkg(&s[..i]);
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
    for clause in rest.split(',') {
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
            vi += 1;
        }
        if vi == 0 {
            continue;
        }
        if matches!(op, "!=" | ">" | "<" | ">=") {
            continue;
        }
        let ver = v_part[..vi].trim_start_matches(['v', 'V']).to_ascii_lowercase();
        push_dep(deps, DepEntry {
            pkg: pkg.clone(),
            version: ver,
            op: op.to_string(),
            line,
        })?;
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
    let (op, ver) = split_version_op(spec);
    let ver_clean = ver
        .split_whitespace()
        .next()
        .unwrap_or("")
        .split(',')
        .next()
        .unwrap_or("")
        .trim();
    if !ver_clean.is_empty() {
        push_dep(deps, DepEntry {
            pkg: normalize_pkg(pkg),
            version: ver_clean.to_ascii_lowercase(),
            op: op.to_string(),
            line,
        })?;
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
                push_dep(out, DepEntry {
                    pkg: normalize_pkg(&pkg_name),
                    version: ver.to_ascii_lowercase(),
                    op: op.to_string(),
                    line,
                })?;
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
                lock_pkg = nm;
            }
            if let Some(vm) = extract_key_quoted_eq(code, "version") {
                if !lock_pkg.is_empty() {
                    push_dep(&mut deps, DepEntry {
                        pkg: normalize_pkg(&lock_pkg),
                        version: vm.trim_start_matches(['v', 'V']).to_ascii_lowercase(),
                        op: "==".to_string(),
                        line: idx,
                    })?;
                }
            }
            continue;
        }
        if let Some(sec_pkg) = match_toml_dep_subsection(&section) {
            if let Some(vm) = extract_key_quoted_eq(code, "version") {
                let (op, ver) = split_version_op(&vm);
                if !ver.is_empty() && !matches!(op, "!=" | ">" | "<" | ">=") {
                    push_dep(&mut deps, DepEntry {
                        pkg: normalize_pkg(sec_pkg),
                        version: ver.to_ascii_lowercase(),
                        op: op.to_string(),
                        line: idx,
                    })?;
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
                let pkg = lhs.trim().trim_matches(['"', '\'']);
                let rhs_s = rhs.trim();
                if rhs_s.starts_with('{') {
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
                    let (op, ver) = split_version_op(&val);
                    if !ver.is_empty() && !matches!(op, "!=" | ">" | "<" | ">=") {
                        push_dep(&mut deps, DepEntry {
                            pkg: normalize_pkg(pkg),
                            version: ver.to_ascii_lowercase(),
                            op: op.to_string(),
                            line: idx,
                        })?;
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
                        push_dep(&mut deps, DepEntry {
                            pkg: normalize_pkg(&artifact),
                            version: version.trim_start_matches(['v', 'V']).to_ascii_lowercase(),
                            op: "==".to_string(),
                            line: vline,
                        })?;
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
                let ql = qs.to_ascii_lowercase();
                if ql.starts_with("http:") || ql.starts_with("https:") || qs.contains(' ') {
                    continue;
                }
                let parts: Vec<&str> = qs.split(':').collect();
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
                        push_dep(&mut deps, DepEntry {
                            pkg: normalize_pkg(parts[1]),
                            version: ver.to_ascii_lowercase(),
                            op: "==".to_string(),
                            line: idx,
                        })?;
                    }
                }
            }
            if let (Some(nm), Some(vr)) = (
                extract_gradle_map_field(code, "name"),
                extract_gradle_map_field(code, "version"),
            ) {
                let ver = vr.trim_start_matches(['v', 'V']).trim();
                if ver.as_bytes().first().is_some_and(u8::is_ascii_digit) {
                    push_dep(&mut deps, DepEntry {
                        pkg: normalize_pkg(&nm),
                        version: ver.to_ascii_lowercase(),
                        op: "==".to_string(),
                        line: idx,
                    })?;
                }
            }
        }
        return if deps.len() > MAX_MANIFEST_DEPS { Err(io::Error::new(io::ErrorKind::InvalidData, format!("Manifest dependency count exceeds limit ({MAX_MANIFEST_DEPS})"))) } else { Ok(deps) };
    }
    if ext_low == "csproj" || matches!(fname_low, "directory.packages.props" | "packages.config") {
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
                        push_dep(&mut deps, DepEntry {
                            pkg: normalize_pkg(&cur_pkg),
                            version: ver.to_ascii_lowercase(),
                            op: "==".to_string(),
                            line: idx,
                        })?;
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
                                push_dep(&mut deps, DepEntry {
                                    pkg: normalize_pkg(im),
                                    version: ver.to_ascii_lowercase(),
                                    op: "==".to_string(),
                                    line: tag_line,
                                })?;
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
                                push_dep(&mut deps, DepEntry {
                                    pkg: normalize_pkg(im),
                                    version: ver.to_ascii_lowercase(),
                                    op: "==".to_string(),
                                    line: idx,
                                })?;
                            }
                        } else if let Some(im) = inc {
                            if !tag_txt.contains("/>") {
                                cur_pkg = im;
                            }
                        }
                    } else {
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
                        push_dep(&mut deps, DepEntry {
                            pkg: p.to_ascii_lowercase(),
                            version: ver,
                            op: "==".to_string(),
                            line: idx,
                        })?;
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
                    push_dep(&mut deps, DepEntry {
                        pkg: p.to_ascii_lowercase(),
                        version: ver,
                        op: "==".to_string(),
                        line: idx,
                    })?;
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
                push_dep(&mut deps, DepEntry {
                    pkg: p.to_ascii_lowercase(),
                    version: ver,
                    op: "==".to_string(),
                    line: i + 1,
                })?;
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
                    push_dep(&mut deps, DepEntry {
                        pkg: normalize_pkg(&p),
                        version: ver.to_ascii_lowercase(),
                        op: op.to_string(),
                        line: i + 1,
                    })?;
                }
            }
        }
        return if deps.len() > MAX_MANIFEST_DEPS { Err(io::Error::new(io::ErrorKind::InvalidData, format!("Manifest dependency count exceeds limit ({MAX_MANIFEST_DEPS})"))) } else { Ok(deps) };
    }
    if fname_low == "gemfile.lock" {
        for (i, raw) in lines.iter().enumerate() {
            if let Some((p, v)) = match_gemlock_line(raw) {
                push_dep(&mut deps, DepEntry {
                    pkg: normalize_pkg(&p),
                    version: v.trim_start_matches(['v', 'V']).to_ascii_lowercase(),
                    op: "==".to_string(),
                    line: i + 1,
                })?;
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
                    push_dep(&mut deps, DepEntry {
                        pkg: normalize_pkg(&cur_pkg),
                        version: ver,
                        op: "==".to_string(),
                        line: i + 1,
                    })?;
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
                push_dep(&mut deps, DepEntry {
                    pkg: normalize_pkg(pkg),
                    version: ver.to_ascii_lowercase(),
                    op: "==".to_string(),
                    line: i + 1,
                })?;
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
    findings: &mut Vec<GuardFinding>,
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
                        push_finding(findings, GuardFinding {
                            rule_id: r_id.to_string(),
                            level: r_level.to_string(),
                            file_path: rel.to_string(),
                            line: dep.line,
                            message: r_msg.to_string(),
                            remediation: r_rem.to_string(),
                            estimated_monthly_savings_usd: if r_save > 0 { Some(r_save) } else { None },
                        })?;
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
    live_line_rules.retain(|entry| {
        if entry.2 == "secret_prefix" {
            text.contains(entry.3)
        } else {
            lower_text.contains(&entry.3.to_ascii_lowercase())
        }
    });
    if live_line_rules.is_empty() {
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
        for entry in &live_line_rules {
            let (r_id, _r_scope, r_mkind, r_needle, r_min_tail, r_level, r_msg, r_rem, r_save) = *entry;
            let matched = if r_mkind == "secret_prefix" {
                has_secret_prefix_match(raw_line, r_needle, r_min_tail)
            } else if r_mkind == "contains_ci_no_hash" {
                !is_comment_only && line_low.contains(&r_needle.to_ascii_lowercase()) && !code_line.contains('#')
            } else {
                !is_comment_only && line_low.contains(&r_needle.to_ascii_lowercase())
            };
            if matched {
                push_finding(findings, GuardFinding {
                    rule_id: r_id.to_string(),
                    level: r_level.to_string(),
                    file_path: rel.to_string(),
                    line: line_num,
                    message: r_msg.to_string(),
                    remediation: r_rem.to_string(),
                    estimated_monthly_savings_usd: if r_save > 0 { Some(r_save) } else { None },
                })?;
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
    findings: &mut Vec<GuardFinding>,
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
            push_finding(findings, GuardFinding {
                rule_id: "SC-SEC-001".to_string(),
                level: "error".to_string(),
                file_path: rel.to_string(),
                line: s_idx + 1,
                message: "Hardcoded credential pattern detected in wrangler config.".to_string(),
                remediation: "Move secrets to encrypted Worker secret bindings and rotate immediately.".to_string(),
                estimated_monthly_savings_usd: None,
            })?;
        }
    }
    if fname_low == "wrangler.toml" {
        push_finding(findings, GuardFinding {
            rule_id: "SC-CF-001".to_string(),
            level: "warning".to_string(),
            file_path: rel.to_string(),
            line: 1,
            message: "Legacy wrangler.toml configuration detected; Worker schemas target wrangler.jsonc.".to_string(),
            remediation: "Migrate wrangler.toml to wrangler.jsonc with observability.traces.enabled=true and limits.cpu_ms.".to_string(),
            estimated_monthly_savings_usd: None,
        })?;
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
            push_finding(findings, GuardFinding {
                rule_id: "SC-CF-002".to_string(),
                level: "error".to_string(),
                file_path: rel.to_string(),
                line: 1,
                message: format!("Invalid UTF-8 encoding in wrangler config {fname_safe}."),
                remediation: "Re-encode wrangler configuration as valid UTF-8 JSON/JSONC.".to_string(),
                estimated_monthly_savings_usd: None,
            })?;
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
            push_finding(findings, GuardFinding {
                rule_id: "SC-CF-002".to_string(),
                level: "error".to_string(),
                file_path: rel.to_string(),
                line: err.line.max(1),
                message: format!("Invalid JSON/JSONC syntax in {fname_safe}: {}", sanitize_log_field(&err.msg)),
                remediation: "Fix malformed JSONC syntax and validate against Wrangler configuration schema.".to_string(),
                estimated_monthly_savings_usd: None,
            })?;
            return Ok(());
        }
    };

    let obj = match parsed {
        JsonVal::Obj(m) => m,
        _ => {
            push_finding(findings, GuardFinding {
                rule_id: "SC-CF-002".to_string(),
                level: "error".to_string(),
                file_path: rel.to_string(),
                line: 1,
                message: format!("{fname_safe} root must be a JSON object."),
                remediation: "Replace top-level config with a JSON object.".to_string(),
                estimated_monthly_savings_usd: None,
            })?;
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
        push_finding(findings, GuardFinding {
            rule_id: "SC-CF-002".to_string(),
            level: "warning".to_string(),
            file_path: rel.to_string(),
            line: 1,
            message: "Workers observability.enabled and observability.traces.enabled must both be true.".to_string(),
            remediation: "Set observability.enabled=true and observability.traces.enabled=true in wrangler.jsonc.".to_string(),
            estimated_monthly_savings_usd: None,
        })?;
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
        push_finding(findings, GuardFinding {
            rule_id: "SC-CF-002".to_string(),
            level: "warning".to_string(),
            file_path: rel.to_string(),
            line: 1,
            message: "Missing or invalid limits.cpu_ms integer cap (1-30000) exposes Worker to runaway CPU billing loops.".to_string(),
            remediation: "Set limits.cpu_ms (for example 500) in wrangler.jsonc.".to_string(),
            estimated_monthly_savings_usd: None,
        })?;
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

fn check_workflow_file(rel: &str, text: &str, findings: &mut Vec<GuardFinding>) -> io::Result<()> {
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
    for (idx, line) in split_universal_lines_bounded(text, MAX_FILE_LINES)?.iter().enumerate() {
        let lineno = idx + 1;
        let (code_part, next_block) = strip_workflow_yaml_comment(line, block_indent);
        block_indent = next_block;
        if has_live_secret_pattern(line) {
            push_finding(findings, GuardFinding {
                rule_id: "SC-SEC-001".to_string(),
                level: "error".to_string(),
                file_path: rel.to_string(),
                line: lineno,
                message: "Hardcoded credential pattern detected in workflow file.".to_string(),
                remediation: "Move secrets into GitHub Repository Secrets and reference via ${{ secrets.* }}.".to_string(),
                estimated_monthly_savings_usd: None,
            })?;
        }
        if code_part.trim().is_empty() {
            continue;
        }
        let code_low = code_part.to_ascii_lowercase();
        if legacy_runners.iter().any(|r| code_low.contains(r)) {
            push_finding(findings, GuardFinding {
                rule_id: "SC-CI-001".to_string(),
                level: "error".to_string(),
                file_path: rel.to_string(),
                line: lineno,
                message: "Retired GitHub runner image detected (ubuntu-18.04, ubuntu-20.04, or macos-12).".to_string(),
                remediation: "Upgrade runs-on to ubuntu-24.04.".to_string(),
                estimated_monthly_savings_usd: None,
            })?;
        }
        if let Some(rt) = using_node_runtime(code_part) {
            if matches!(rt, "node12" | "node16") {
                push_finding(findings, GuardFinding {
                    rule_id: "SC-CI-001".to_string(),
                    level: "warning".to_string(),
                    file_path: rel.to_string(),
                    line: lineno,
                    message: "Deprecated legacy GitHub Action runtime detected (using: node12/node16).".to_string(),
                    remediation: "Upgrade action runtime to using: node24 or composite.".to_string(),
                    estimated_monthly_savings_usd: None,
                })?;
            } else {
                push_finding(findings, GuardFinding {
                    rule_id: "SC-CI-002".to_string(),
                    level: "warning".to_string(),
                    file_path: rel.to_string(),
                    line: lineno,
                    message: "Deprecated Node-20 GitHub Action runtime detected (using: node20).".to_string(),
                    remediation: "Upgrade action runtime to using: node24 or composite ahead of runner sunset.".to_string(),
                    estimated_monthly_savings_usd: None,
                })?;
            }
        }
        if legacy_actions.iter().any(|a| code_low.contains(a.as_str())) {
            push_finding(findings, GuardFinding {
                rule_id: "SC-CI-001".to_string(),
                level: "warning".to_string(),
                file_path: rel.to_string(),
                line: lineno,
                message: "Deprecated legacy GitHub Action pin detected (Node 12/16 runtime sunset).".to_string(),
                remediation: "Upgrade to v4+ action tags or pinned commit SHAs.".to_string(),
                estimated_monthly_savings_usd: None,
            })?;
        } else if contains_uses_key(&code_low)
            && node20_actions.iter().any(|a| code_low.contains(a.as_str()))
        {
            push_finding(findings, GuardFinding {
                rule_id: "SC-CI-002".to_string(),
                level: "warning".to_string(),
                file_path: rel.to_string(),
                line: lineno,
                message: "Deprecated Node-20 GitHub Action pin detected ahead of runner sunset.".to_string(),
                remediation: "Pin Node-24 compatible v7 action commit SHAs ahead of the Node-20 runner sunset.".to_string(),
                estimated_monthly_savings_usd: None,
            })?;
        }
        if has_workflow_eol_python(code_part) {
            push_finding(findings, GuardFinding {
                rule_id: "SC-PY-001".to_string(),
                level: "warning".to_string(),
                file_path: rel.to_string(),
                line: lineno,
                message: "End-of-life Python version (<3.10) configured in GitHub workflow.".to_string(),
                remediation: "Upgrade python-version to '3.14' or '3.13'.".to_string(),
                estimated_monthly_savings_usd: None,
            })?;
        }
        if contains_eol_node_ver(code_part) {
            push_finding(findings, GuardFinding {
                rule_id: "SC-NODE-001".to_string(),
                level: "warning".to_string(),
                file_path: rel.to_string(),
                line: lineno,
                message: "End-of-life Node.js version configured in GitHub workflow.".to_string(),
                remediation: "Upgrade node-version to '22' or '24'.".to_string(),
                estimated_monthly_savings_usd: None,
            })?;
        }
    }
    Ok(())
}

fn check_manifest_or_code_file(
    path: &Path,
    rel: &str,
    text: &str,
    findings: &mut Vec<GuardFinding>,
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
        || matches!(fname_low.as_str(), ".ruby-version" | ".tool-versions")
        || matches!(ext_low.as_str(), "tf" | "tfvars" | "hcl" | "yml" | "yaml");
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
                        push_finding(findings, GuardFinding {
                            rule_id: "SC-CVE-001".to_string(),
                            level: "error".to_string(),
                            file_path: rel.to_string(),
                            line: dep.line,
                            message: format!("Actively exploited dependency pin detected ({pin_label})."),
                            remediation: (*cve_fix).to_string(),
                            estimated_monthly_savings_usd: None,
                        })?;
                        break;
                    }
                }
            }
        }
        for (idx, line) in lines.iter().enumerate() {
            let lineno = idx + 1;
            let lower = line.to_ascii_lowercase();
            if lower.contains(&legacy_mor_pkg) {
                push_finding(findings, GuardFinding {
                    rule_id: "SC-PAY-001".to_string(),
                    level: "error".to_string(),
                    file_path: rel.to_string(),
                    line: lineno,
                    message: "Sunsetting Merchant of Record dependency detected (terminates March 31, 2027).".to_string(),
                    remediation: "Migrate billing integration to Polar.sh or Stripe Managed Payments.".to_string(),
                    estimated_monthly_savings_usd: None,
                })?;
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
                            push_finding(findings, GuardFinding {
                                rule_id: "SC-PY-001".to_string(),
                                level: "warning".to_string(),
                                file_path: rel.to_string(),
                                line: lineno,
                                message: "End-of-life Python floor (<3.10) declared in pyproject.toml.".to_string(),
                                remediation: "Raise requires-python to >=3.11.".to_string(),
                                estimated_monthly_savings_usd: None,
                            })?;
                            break;
                        }
                    }
                    rp_pos = pos + "requires-python".len();
                }
            }
            if fname_low.starts_with("requirements") && is_eol_python_requirements_line(&lower) {
                push_finding(findings, GuardFinding {
                    rule_id: "SC-PY-001".to_string(),
                    level: "warning".to_string(),
                    file_path: rel.to_string(),
                    line: lineno,
                    message: "End-of-life Python pin (<3.10) declared in requirements.".to_string(),
                    remediation: "Upgrade Python target to >=3.11.".to_string(),
                    estimated_monthly_savings_usd: None,
                })?;
            }
            if (fname_low == ".python-version" && is_eol_python_version_file_line(line))
                || (is_dockerfile && contains_eol_python_prefix(&lower, "python:3"))
            {
                push_finding(findings, GuardFinding {
                    rule_id: "SC-PY-001".to_string(),
                    level: "warning".to_string(),
                    file_path: rel.to_string(),
                    line: lineno,
                    message: "End-of-life Python floor (<3.10) declared in manifest.".to_string(),
                    remediation: "Raise Python version floor to >=3.11.".to_string(),
                    estimated_monthly_savings_usd: None,
                })?;
            }
            if (matches!(fname_low.as_str(), ".nvmrc" | ".node-version")
                && is_eol_node_file_line(line))
                || (is_dockerfile && contains_eol_node_ver(line))
            {
                push_finding(findings, GuardFinding {
                    rule_id: "SC-NODE-001".to_string(),
                    level: "warning".to_string(),
                    file_path: rel.to_string(),
                    line: lineno,
                    message: "End-of-life Node.js runtime referenced in manifest.".to_string(),
                    remediation: "Upgrade Node.js runtime to active LTS (>=22).".to_string(),
                    estimated_monthly_savings_usd: None,
                })?;
            }
            if has_live_secret_pattern(line) {
                push_finding(findings, GuardFinding {
                    rule_id: "SC-SEC-001".to_string(),
                    level: "error".to_string(),
                    file_path: rel.to_string(),
                    line: lineno,
                    message: "Hardcoded credential pattern detected in manifest.".to_string(),
                    remediation: "Remove secret from committed file and rotate immediately.".to_string(),
                    estimated_monthly_savings_usd: None,
                })?;
            }
        }
        if !is_code_target {
            return Ok(());
        }
    }

    if is_config_sec_target {
        for (idx, line) in lines.iter().enumerate() {
            if has_live_secret_pattern(line) {
                push_finding(findings, GuardFinding {
                    rule_id: "SC-SEC-001".to_string(),
                    level: "error".to_string(),
                    file_path: rel.to_string(),
                    line: idx + 1,
                    message: "Hardcoded credential pattern detected in manifest.".to_string(),
                    remediation: "Remove secret from committed file and rotate immediately.".to_string(),
                    estimated_monthly_savings_usd: None,
                })?;
            }
        }
        return Ok(());
    }

    if is_code_target {
        for (idx, line) in lines.iter().enumerate() {
            let lineno = idx + 1;
            if has_live_secret_pattern(line) {
                push_finding(findings, GuardFinding {
                    rule_id: "SC-SEC-001".to_string(),
                    level: "error".to_string(),
                    file_path: rel.to_string(),
                    line: lineno,
                    message: "Hardcoded credential pattern detected in source code.".to_string(),
                    remediation: "Load secrets exclusively from environment variables or Worker secret bindings.".to_string(),
                    estimated_monthly_savings_usd: None,
                })?;
            }
            if is_shell_sec_target
                || line_is_non_code_comment(line.trim_start(), fname, &ext_low)
            {
                continue;
            }
            let line_low = line.to_ascii_lowercase();
            if line_low.contains(&legacy_mor_host) {
                push_finding(findings, GuardFinding {
                    rule_id: "SC-PAY-001".to_string(),
                    level: "error".to_string(),
                    file_path: rel.to_string(),
                    line: lineno,
                    message: "Sunsetting LemonSqueezy API endpoint referenced in code.".to_string(),
                    remediation: "Migrate billing API endpoints to Polar.sh or Stripe Managed Payments.".to_string(),
                    estimated_monthly_savings_usd: None,
                })?;
            }
            if retired_models.iter().any(|m| line_low.contains(m)) {
                push_finding(findings, GuardFinding {
                    rule_id: "SC-AI-001".to_string(),
                    level: "error".to_string(),
                    file_path: rel.to_string(),
                    line: lineno,
                    message: "Retired or legacy high-cost AI model identifier referenced in code.".to_string(),
                    remediation: "Migrate to deepseek-v3, gpt-4.1-mini, or gemini-2.5-flash (see StackCaliper benchmarks).".to_string(),
                    estimated_monthly_savings_usd: Some(42),
                })?;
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
    dp[0] = true;
    let mut pi = 0usize;
    while pi < pn {
        let mut ndp = vec![false; tn + 1];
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
        dp = ndp;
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
            dir_ignore_cache: BTreeMap::new(),
        })
    }

    fn load_rules_for_dir(&mut self, gi_dir_rel: &str) -> Option<Rc<[GitignoreRule]>> {
        if !self.gi_cache.contains_key(gi_dir_rel) {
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
                            if overflow {
                                None
                            } else {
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
    findings: &mut Vec<GuardFinding>,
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
        check_wrangler_file(logical_path, rel, &raw_bytes, findings)?;
        run_compiled_rules_on_file(logical_path, rel, &text, false, findings, None, live_rules)?;
        return Ok(());
    }
    let mut is_wf = is_workflow_or_action_path(logical_path);
    if !is_wf && force_content_wf && matches!(ext_low.as_str(), "yml" | "yaml") {
        is_wf = (text.contains("runs-on:") && text.contains("steps:"))
            || (text.contains("on:") && text.contains("jobs:"));
    }
    if is_wf {
        check_workflow_file(rel, &text, findings)?;
        run_compiled_rules_on_file(logical_path, rel, &text, true, findings, None, live_rules)?;
    } else {
        let deps = if is_manifest_filename(fname, &ext_low) {
            Some(extract_manifest_dependencies(&fname_low, &ext_low, &text)?)
        } else {
            None
        };
        check_manifest_or_code_file(logical_path, rel, &text, findings, deps.as_deref())?;
        run_compiled_rules_on_file(logical_path, rel, &text, false, findings, deps.as_deref(), live_rules)?;
    }
    Ok(())
}

struct FileScanOutcome {
    idx: usize,
    result: io::Result<Vec<GuardFinding>>,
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
            scan_single_file(read_path, logical_path, rel, &mut out, false, Some(&total_bytes), live_rules)?;
        }
        return Ok(out);
    }
    let next_idx = AtomicUsize::new(0);
    let abort_idx = AtomicUsize::new(usize::MAX);
    let mut outcomes: Vec<FileScanOutcome> = std::thread::scope(|scope| -> io::Result<Vec<FileScanOutcome>> {
        let handles: Vec<_> = (0..workers)
            .map(|_| {
                scope.spawn(|| {
                    let mut local = Vec::new();
                    loop {
                        let idx = next_idx.fetch_add(1, Ordering::Relaxed);
                        if idx >= scannable.len() || idx >= abort_idx.load(Ordering::Relaxed) {
                            break;
                        }
                        let (read_path, logical_path, rel) = &scannable[idx];
                        let mut file_findings = Vec::new();
                        let res = scan_single_file(read_path, logical_path, rel, &mut file_findings, false, Some(&total_bytes), live_rules)
                            .map(|()| file_findings);
                        if res.is_err() {
                            abort_idx.fetch_min(idx, Ordering::Relaxed);
                        }
                        local.push(FileScanOutcome { idx, result: res });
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
                    abort_idx.store(0, Ordering::Relaxed);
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
        for f in item.result? {
            push_finding(&mut out, f)?;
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
        scan_single_file(&root, &root, &rel, &mut findings, true, None, live_rules)?;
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
            '#' if prev == '#' => out.push_str("\\u0023"),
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
            "iac_ci_security" => 4,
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
    out.push_str("### Findings & Per-Finding Points\n\n| Severity | Points | Rule | Location | Summary | Recommended Fix |\n| :--- | ---: | :--- | :--- | :--- | :--- |\n");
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
        out.push_str(&format!(
            "| `{} {}` | +{} | `{}` | `{}:{}` | {} | {} |\n",
            sev_tag,
            lvl,
            pts,
            rid,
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
        let cat_json = json_escape(finding_category(&f.rule_id));
        let path_json = json_escape(&f.file_path);
        let level_json = json_escape(&f.level);
        let msg_json = json_escape(&f.message);
        let fix_json = json_escape(&f.remediation);
        let rule_json = json_escape(&f.rule_id);
        let mut obj = String::from("    {\n");
        obj.push_str(&format!("      \"category\": {cat_json},\n"));
        obj.push_str(&format!(
            "      \"estimated_monthly_savings_usd\": {savings},\n"
        ));
        obj.push_str(&format!("      \"file_path\": {path_json},\n"));
        obj.push_str(&format!("      \"level\": {level_json},\n"));
        obj.push_str(&format!("      \"line\": {},\n", f.line));
        obj.push_str(&format!("      \"message\": {msg_json},\n"));
        obj.push_str(&format!("      \"points\": {pts},\n"));
        obj.push_str(&format!("      \"remediation\": {fix_json},\n"));
        obj.push_str(&format!("      \"rule_id\": {rule_json}\n"));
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

pub fn findings_to_sarif(findings: &[GuardFinding]) -> String {
    findings_to_sarif_with_live_rules(findings, &[])
}

pub fn findings_to_sarif_with_live_rules(
    findings: &[GuardFinding],
    live_rules: &[LiveOverlayRule],
) -> String {
    let mut rules_json: Vec<String> = RULE_DESCRIPTORS
        .iter()
        .map(|r| {
            format!(
                concat!(
                    "            {{\n",
                    "              \"id\": {},\n",
                    "              \"name\": {},\n",
                    "              \"shortDescription\": {{ \"text\": {} }}\n",
                    "            }}"
                ),
                json_escape(r.id),
                json_escape(r.name),
                json_escape(r.short_description),
            )
        })
        .collect();
    for gr in GENERATED_RULES {
        rules_json.push(format!(
            concat!(
                "            {{\n",
                "              \"id\": {},\n",
                "              \"name\": {},\n",
                "              \"shortDescription\": {{ \"text\": {} }}\n",
                "            }}"
            ),
            json_escape(gr.id),
            json_escape(gr.name),
            json_escape(gr.short_description),
        ));
    }
    for lr in live_rules {
        rules_json.push(format!(
            concat!(
                "            {{\n",
                "              \"id\": {},\n",
                "              \"name\": {},\n",
                "              \"shortDescription\": {{ \"text\": {} }}\n",
                "            }}"
            ),
            json_escape(&lr.id),
            json_escape(&lr.name),
            json_escape(&lr.short_description),
        ));
    }

    let results_json: Vec<String> = findings
        .iter()
        .map(|f| {
            let msg = format!("{} Remediation: {}", f.message, f.remediation);
            let pts = finding_points(&f.level);
            let cat = finding_category(&f.rule_id);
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
                    "          \"properties\": {{ \"points\": {}, \"category\": {} }}\n",
                    "        }}"
                ),
                json_escape(&f.rule_id),
                json_escape(&f.level),
                json_escape(&msg),
                uri_json,
                f.line.max(1),
                pts,
                json_escape(cat),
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
// Zero-dependency pure-Rust FIPS 180-4 SHA-256 / SHA-512 & RFC 8032 Ed25519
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
    let mut msg = Vec::with_capacity(data.len() + 72);
    msg.extend_from_slice(data);
    msg.push(0x80);
    while (msg.len() % 64) != 56 {
        msg.push(0);
    }
    let bit_len = (data.len() as u64) * 8;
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

const SHA512_K: [u64; 80] = [
    0x428a2f98d728ae22, 0x7137449123ef65cd, 0xb5c0fbcfec4d3b2f, 0xe9b5dba58189dbbc,
    0x3956c25bf348b538, 0x59f111f1b605d019, 0x923f82a4af194f9b, 0xab1c5ed5da6d8118,
    0xd807aa98a3030242, 0x12835b0145706fbe, 0x243185be4ee4b28c, 0x550c7dc3d5ffb4e2,
    0x72be5d74f27b896f, 0x80deb1fe3b1696b1, 0x9bdc06a725c71235, 0xc19bf174cf692694,
    0xe49b69c19ef14ad2, 0xefbe4786384f25e3, 0x0fc19dc68b8cd5b5, 0x240ca1cc77ac9c65,
    0x2de92c6f592b0275, 0x4a7484aa6ea6e483, 0x5cb0a9dcbd41fbd4, 0x76f988da831153b5,
    0x983e5152ee66dfab, 0xa831c66d2db43210, 0xb00327c898fb213f, 0xbf597fc7beef0ee4,
    0xc6e00bf33da88fc2, 0xd5a79147930aa725, 0x06ca6351e003826f, 0x142929670a0e6e70,
    0x27b70a8546d22ffc, 0x2e1b21385c26c926, 0x4d2c6dfc5ac42aed, 0x53380d139d95b3df,
    0x650a73548baf63de, 0x766a0abb3c77b2a8, 0x81c2c92e47edaee6, 0x92722c851482353b,
    0xa2bfe8a14cf10364, 0xa81a664bbc423001, 0xc24b8b70d0f89791, 0xc76c51a30654be30,
    0xd192e819d6ef5218, 0xd69906245565a910, 0xf40e35855771202a, 0x106aa07032bbd1b8,
    0x19a4c116b8d2d0c8, 0x1e376c085141ab53, 0x2748774cdf8eeb99, 0x34b0bcb5e19b48a8,
    0x391c0cb3c5c95a63, 0x4ed8aa4ae3418acb, 0x5b9cca4f7763e373, 0x682e6ff3d6b2b8a3,
    0x748f82ee5defb2fc, 0x78a5636f43172f60, 0x84c87814a1f0ab72, 0x8cc702081a6439ec,
    0x90befffa23631e28, 0xa4506cebde82bde9, 0xbef9a3f7b2c67915, 0xc67178f2e372532b,
    0xca273eceea26619c, 0xd186b8c721c0c207, 0xeada7dd6cde0eb1e, 0xf57d4f7fee6ed178,
    0x06f067aa72176fba, 0x0a637dc5a2c898a6, 0x113f9804bef90dae, 0x1b710b35131c471b,
    0x28db77f523047d84, 0x32caab7b40c72493, 0x3c9ebe0a15c9bebc, 0x431d67c49c100d4c,
    0x4cc5d4becb3e42b6, 0x597f299cfc657e2a, 0x5fcb6fab3ad6faec, 0x6c44198c4a475817,
];

fn sha512_bytes(data: &[u8]) -> [u8; 64] {
    let mut h: [u64; 8] = [
        0x6a09e667f3bcc908, 0xbb67ae8584caa73b, 0x3c6ef372fe94f82b, 0xa54ff53a5f1d36f1,
        0x510e527fade682d1, 0x9b05688c2b3e6c1f, 0x1f83d9abfb41bd6b, 0x5be0cd19137e2179,
    ];
    let mut msg = Vec::with_capacity(data.len() + 144);
    msg.extend_from_slice(data);
    msg.push(0x80);
    while (msg.len() % 128) != 112 {
        msg.push(0);
    }
    let bit_len = (data.len() as u128) * 8;
    msg.extend_from_slice(&bit_len.to_be_bytes());
    let mut w = [0u64; 80];
    #[allow(clippy::chunks_exact_to_as_chunks)]
    for chunk in msg.chunks_exact(128) {
        for (idx, word) in w.iter_mut().take(16).enumerate() {
            let b = idx * 8;
            *word = u64::from_be_bytes([
                chunk[b], chunk[b + 1], chunk[b + 2], chunk[b + 3],
                chunk[b + 4], chunk[b + 5], chunk[b + 6], chunk[b + 7],
            ]);
        }
        for i in 16..80 {
            let s0 = w[i - 15].rotate_right(1) ^ w[i - 15].rotate_right(8) ^ (w[i - 15] >> 7);
            let s1 = w[i - 2].rotate_right(19) ^ w[i - 2].rotate_right(61) ^ (w[i - 2] >> 6);
            w[i] = w[i - 16].wrapping_add(s0).wrapping_add(w[i - 7]).wrapping_add(s1);
        }
        let (mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh) =
            (h[0], h[1], h[2], h[3], h[4], h[5], h[6], h[7]);
        for i in 0..80 {
            let s1 = e.rotate_right(14) ^ e.rotate_right(18) ^ e.rotate_right(41);
            let ch = (e & f) ^ ((!e) & g);
            let t1 = hh.wrapping_add(s1).wrapping_add(ch).wrapping_add(SHA512_K[i]).wrapping_add(w[i]);
            let s0 = a.rotate_right(28) ^ a.rotate_right(34) ^ a.rotate_right(39);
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
    let mut out = [0u8; 64];
    for (i, val) in h.iter().enumerate() {
        out[i * 8..i * 8 + 8].copy_from_slice(&val.to_be_bytes());
    }
    out
}

type Gf = [i64; 16];

const GF_ZERO: Gf = [0; 16];
const GF_ONE: Gf = [1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
const GF_D2: Gf = [
    0xf159, 0x26b2, 0x9b94, 0xebd6, 0xb156, 0x8283, 0x149a, 0x00e0,
    0xd130, 0xeef3, 0x80f2, 0x198e, 0xfce7, 0x56df, 0xd9dc, 0x2406,
];
const GF_D: Gf = [
    0x78a3, 0x1359, 0x4dca, 0x75eb, 0xd8ab, 0x4141, 0x0a4d, 0x0070,
    0xe898, 0x7779, 0x4079, 0x8cc7, 0xfe73, 0x2b6f, 0x6cee, 0x5203,
];
const GF_I: Gf = [
    0xa0b0, 0x4a0e, 0x1b27, 0xc4ee, 0xe478, 0xad2f, 0x1806, 0x2f43,
    0xd7a7, 0x3dfb, 0x0099, 0x2b4d, 0xdf0b, 0x4fc1, 0x2480, 0x2b83,
];
const GF_BX: Gf = [
    0xd51a, 0x8f25, 0x2d60, 0xc956, 0xa7b2, 0x9525, 0xc760, 0x692c,
    0xdc5c, 0xfdd6, 0xe231, 0xc0a4, 0x53fe, 0xcd6e, 0x36d3, 0x2169,
];
const GF_BY: Gf = [
    0x6658, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666,
    0x6666, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666,
];
const ED25519_P_LE: [u8; 32] = [
    0xed, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x7f,
];
const ED25519_L_LE: [u8; 32] = [
    0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde, 0x14,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x10,
];

fn gf_car(o: &mut Gf) {
    for i in 0..16 {
        o[i] += 1i64 << 16;
        let c = o[i] >> 16;
        o[(i + 1) & 15] += c - 1 + if i == 15 { 37 * (c - 1) } else { 0 };
        o[i] -= c << 16;
    }
}

fn gf_add(a: &Gf, b: &Gf) -> Gf {
    let mut o = [0i64; 16];
    for i in 0..16 {
        o[i] = a[i] + b[i];
    }
    o
}

fn gf_sub(a: &Gf, b: &Gf) -> Gf {
    let mut o = [0i64; 16];
    for i in 0..16 {
        o[i] = a[i] - b[i];
    }
    o
}

fn gf_mul(a: &Gf, b: &Gf) -> Gf {
    let mut t = [0i64; 31];
    for i in 0..16 {
        for j in 0..16 {
            t[i + j] += a[i] * b[j];
        }
    }
    let mut o = [0i64; 16];
    for i in 0..15 {
        o[i] = t[i] + 38 * t[i + 16];
    }
    o[15] = t[15];
    gf_car(&mut o);
    gf_car(&mut o);
    o
}

fn gf_sq(a: &Gf) -> Gf {
    gf_mul(a, a)
}

fn gf_sel(p: &mut Gf, q: &Gf, b: i64) {
    let mask = !(b - 1);
    for i in 0..16 {
        let t = mask & (p[i] ^ q[i]);
        p[i] ^= t;
    }
}

fn gf_pack(n: &Gf) -> [u8; 32] {
    let mut t = *n;
    gf_car(&mut t);
    gf_car(&mut t);
    gf_car(&mut t);
    for _ in 0..2 {
        let mut m = [0i64; 16];
        m[0] = t[0] - 0xffed;
        for i in 1..15 {
            m[i] = t[i] - 0xffff - ((m[i - 1] >> 16) & 1);
            m[i - 1] &= 0xffff;
        }
        m[15] = t[15] - 0x7fff - ((m[14] >> 16) & 1);
        let b = (m[15] >> 16) & 1;
        m[14] &= 0xffff;
        gf_sel(&mut t, &m, 1 - b);
    }
    let mut o = [0u8; 32];
    for i in 0..16 {
        o[2 * i] = (t[i] & 0xff) as u8;
        o[2 * i + 1] = ((t[i] >> 8) & 0xff) as u8;
    }
    o
}

fn gf_unpack(s: &[u8; 32]) -> Gf {
    let mut o = [0i64; 16];
    for i in 0..16 {
        o[i] = (s[2 * i] as i64) + ((s[2 * i + 1] as i64) << 8);
    }
    o[15] &= 0x7fff;
    o
}

fn gf_pow2523(i: &Gf) -> Gf {
    let mut c = *i;
    for a in (0..=250).rev() {
        c = gf_sq(&c);
        if a != 1 {
            c = gf_mul(&c, i);
        }
    }
    c
}

fn gf_inv(i: &Gf) -> Gf {
    let mut c = *i;
    for a in (0..=253).rev() {
        c = gf_sq(&c);
        if a != 2 && a != 4 {
            c = gf_mul(&c, i);
        }
    }
    c
}

fn gf_is_zero(a: &Gf) -> bool {
    gf_pack(a) == [0u8; 32]
}

fn le_lt_32(a: &[u8; 32], b: &[u8; 32]) -> bool {
    for i in (0..32).rev() {
        if a[i] != b[i] {
            return a[i] < b[i];
        }
    }
    false
}

fn ed_point_add(p: &[Gf; 4], q: &[Gf; 4]) -> [Gf; 4] {
    let a = gf_mul(&gf_sub(&p[1], &p[0]), &gf_sub(&q[1], &q[0]));
    let b = gf_mul(&gf_add(&p[1], &p[0]), &gf_add(&q[1], &q[0]));
    let c = gf_mul(&gf_mul(&p[3], &q[3]), &GF_D2);
    let d = gf_mul(&gf_add(&p[2], &p[2]), &q[2]);
    let e = gf_sub(&b, &a);
    let f = gf_sub(&d, &c);
    let g = gf_add(&d, &c);
    let h = gf_add(&b, &a);
    [gf_mul(&e, &f), gf_mul(&g, &h), gf_mul(&f, &g), gf_mul(&e, &h)]
}

fn ed_point_mul(scalar_le: &[u8; 32], p: &[Gf; 4]) -> [Gf; 4] {
    let mut q = [GF_ZERO, GF_ONE, GF_ONE, GF_ZERO];
    for &byte in scalar_le.iter().rev() {
        for bit in (0..8).rev() {
            q = ed_point_add(&q, &q);
            if ((byte >> bit) & 1) == 1 {
                q = ed_point_add(&q, p);
            }
        }
    }
    q
}

fn ed_point_equal(p: &[Gf; 4], q: &[Gf; 4]) -> bool {
    let lx = gf_mul(&p[0], &q[2]);
    let rx = gf_mul(&q[0], &p[2]);
    let ly = gf_mul(&p[1], &q[2]);
    let ry = gf_mul(&q[1], &p[2]);
    gf_pack(&lx) == gf_pack(&rx) && gf_pack(&ly) == gf_pack(&ry)
}

fn ed_point_decompress(data: &[u8; 32]) -> Option<[Gf; 4]> {
    let sign = (data[31] >> 7) & 1;
    let mut y_bytes = *data;
    y_bytes[31] &= 0x7f;
    if !le_lt_32(&y_bytes, &ED25519_P_LE) {
        return None;
    }
    let y = gf_unpack(&y_bytes);
    let y2 = gf_sq(&y);
    let u = gf_sub(&y2, &GF_ONE);
    let v = gf_add(&gf_mul(&y2, &GF_D), &GF_ONE);
    let v_inv = gf_inv(&v);
    let x2 = gf_mul(&u, &v_inv);
    if gf_is_zero(&x2) {
        if sign != 0 {
            return None;
        }
        return Some([GF_ZERO, y, GF_ONE, GF_ZERO]);
    }
    let mut x = gf_mul(&x2, &gf_pow2523(&x2));
    // Wait: exact sqrt formula uses x2^((p+3)/8) = x2 * x2^((p-5)/8)
    let x_sq = gf_sq(&x);
    if gf_pack(&x_sq) != gf_pack(&x2) {
        x = gf_mul(&x, &GF_I);
    }
    if gf_pack(&gf_sq(&x)) != gf_pack(&x2) {
        return None;
    }
    let xp = gf_pack(&x);
    if (xp[0] & 1) != sign {
        x = gf_sub(&GF_ZERO, &x);
    }
    Some([x, y, GF_ONE, gf_mul(&x, &y)])
}

fn sc_reduce_mod_l(hash64_le: &[u8; 64]) -> [u8; 32] {
    let mut acc = [0u8; 33];
    for bit_idx in (0..512).rev() {
        let mut carry = ((hash64_le[bit_idx / 8] >> (bit_idx % 8)) & 1) as u16;
        for b in &mut acc {
            let v = ((*b as u16) << 1) | carry;
            *b = (v & 0xff) as u8;
            carry = v >> 8;
        }
        let mut ge = acc[32] != 0;
        if !ge {
            ge = true;
            for i in (0..32).rev() {
                if acc[i] != ED25519_L_LE[i] {
                    ge = acc[i] > ED25519_L_LE[i];
                    break;
                }
            }
        }
        if ge {
            let mut borrow = 0i16;
            for i in 0..32 {
                let v = (acc[i] as i16) - (ED25519_L_LE[i] as i16) - borrow;
                if v < 0 {
                    acc[i] = (v + 256) as u8;
                    borrow = 1;
                } else {
                    acc[i] = v as u8;
                    borrow = 0;
                }
            }
            acc[32] = ((acc[32] as i16) - borrow) as u8;
        }
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&acc[..32]);
    out
}

/// Strict RFC 8032 Ed25519 signature verification (zero crates, zero unsafe).
pub fn ed25519_verify(pubkey: &[u8; 32], msg: &[u8], sig: &[u8; 64]) -> bool {
    let Some(pt_a) = ed_point_decompress(pubkey) else {
        return false;
    };
    let eight = [8u8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
    let pt_id = [GF_ZERO, GF_ONE, GF_ONE, GF_ZERO];
    if ed_point_equal(&ed_point_mul(&eight, &pt_a), &pt_id) {
        return false;
    }
    let mut rs = [0u8; 32];
    rs.copy_from_slice(&sig[..32]);
    let Some(pt_r) = ed_point_decompress(&rs) else {
        return false;
    };
    let mut s_le = [0u8; 32];
    s_le.copy_from_slice(&sig[32..]);
    if !le_lt_32(&s_le, &ED25519_L_LE) {
        return false;
    }
    let mut k_in = Vec::with_capacity(64 + msg.len());
    k_in.extend_from_slice(&rs);
    k_in.extend_from_slice(pubkey);
    k_in.extend_from_slice(msg);
    let k_le = sc_reduce_mod_l(&sha512_bytes(&k_in));
    let pt_g = [GF_BX, GF_BY, GF_ONE, gf_mul(&GF_BX, &GF_BY)];
    let lhs = ed_point_mul(&s_le, &pt_g);
    let rhs = ed_point_add(&pt_r, &ed_point_mul(&k_le, &pt_a));
    ed_point_equal(&lhs, &rhs)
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
    buf.extend_from_slice(&(raw.len() as u32).to_be_bytes());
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
        lp_append(&mut buf, &r.monthly_savings_usd.to_string());
        lp_append(&mut buf, &r.source_url);
        lp_append(&mut buf, &r.observed_at);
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
    if s.contains("##[") || s.contains("::") || s.contains('`') {
        return true;
    }
    s.chars().any(|ch| {
        let code = ch as u32;
        code < 0x20 || (0x7F..=0x9F).contains(&code) || code == 0x2028 || code == 0x2029 || is_bidi_char(code)
    })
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
                    map.insert(k, v);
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
                while self.pos < self.bytes.len() && self.bytes[self.pos].is_ascii_digit() {
                    self.pos += 1;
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

/// Fail-closed parser and cryptographic verifier for SC-GUARD-LIVE-V1 JSON payloads.
pub fn verify_and_parse_live_rules_json(
    raw: &[u8],
    trusted_pubkeys_hex: &[String],
    require_signature: bool,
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
    if sig_alg != "ed25519" && sig_alg != "unsigned" {
        return Err("live_rules_bad_signature_alg".to_string());
    }
    let Some(LiveJsonVal::Arr(raw_rules)) = doc.get("live_rules") else {
        return Err("live_rules_missing_array".to_string());
    };
    if raw_rules.len() > LIVE_GUARD_MAX_RULES {
        return Err("live_rules_bad_count".to_string());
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
        let short_d = if live_str(rm, "short_description").is_empty() { msg } else { live_str(rm, "short_description") };
        let src_u = live_str(rm, "source_url");
        let obs = live_str(rm, "observed_at");
        let min_tail = live_int(rm, "min_tail").unwrap_or(0);
        let savings = live_int(rm, "monthly_savings_usd").unwrap_or(0);
        if !is_valid_live_rule_id(rid) || !seen_ids.insert(rid.to_string()) {
            return Err("live_rule_bad_id".to_string());
        }
        if !matches!(cat, "advisories" | "ai_cost_drift" | "eol_sunsets" | "iac_ci_security" | "secrets_credentials")
            || !matches!(scope, "manifest" | "dockerfile" | "workflow" | "iac" | "wrangler" | "code" | "env")
            || !matches!(mkind, "contains_ci" | "contains_ci_no_hash" | "secret_prefix")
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
        for txt_f in [name, msg, rem, obs] {
            if txt_f.len() > 512 || has_forbidden_live_chars(txt_f) {
                return Err("live_rule_bad_text".to_string());
            }
        }
        if !src_u.is_empty() && (!src_u.starts_with("https://") || src_u.len() > 256 || has_forbidden_live_chars(src_u) || src_u.chars().any(|c| c.is_whitespace())) {
            return Err("live_rule_bad_url".to_string());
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
            short_description: short_d.chars().take(512).collect(),
            monthly_savings_usd: savings,
            source_url: src_u.to_string(),
            observed_at: obs.to_string(),
        });
    }

    let calc_sha = compute_live_rules_sha256(&validated);
    if calc_sha != claimed_sha {
        return Err("live_rules_sha256_mismatch".to_string());
    }

    let mut trusted_set: BTreeSet<String> = BTreeSet::new();
    for k in TRUSTED_GUARD_PUBKEYS {
        if k.len() == 64 && k.bytes().all(|b| b.is_ascii_hexdigit()) {
            trusted_set.insert(k.to_ascii_lowercase());
        }
    }
    for k in trusted_pubkeys_hex {
        let kt = k.trim();
        if kt.len() == 64 && kt.bytes().all(|b| b.is_ascii_hexdigit()) {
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
    let sig_status = if sig_alg == "ed25519" {
        if sig_hex.len() != 128 || pub_hex.len() != 64 {
            return Err("live_rules_malformed_signature".to_string());
        }
        let pub_vec = hex_to_bytes_strict(pub_hex).ok_or_else(|| "live_rules_malformed_signature".to_string())?;
        let sig_vec = hex_to_bytes_strict(sig_hex).ok_or_else(|| "live_rules_malformed_signature".to_string())?;
        if !trusted_set.is_empty() && !trusted_set.contains(&pub_hex.to_ascii_lowercase()) {
            return Err("live_rules_untrusted_pubkey".to_string());
        }
        let mut pub_arr = [0u8; 32];
        pub_arr.copy_from_slice(&pub_vec);
        let mut sig_arr = [0u8; 64];
        sig_arr.copy_from_slice(&sig_vec);
        if !ed25519_verify(&pub_arr, &transcript, &sig_arr) {
            return Err("live_rules_invalid_signature".to_string());
        }
        if trusted_set.is_empty() { "valid_unpinned_key" } else { "verified_ed25519" }
    } else {
        if require_signature || !trusted_set.is_empty() {
            return Err("live_rules_signature_required".to_string());
        }
        "unsigned_tls_only"
    };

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
    fn rfc8032_ed25519_and_sha256_vectors_match() {
        let h_empty = bytes_to_hex_lower(&sha256_bytes(b""));
        assert_eq!(h_empty, "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
        let p1_v = hex_to_bytes_strict("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a").unwrap();
        let s1_v = hex_to_bytes_strict("e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b").unwrap();
        let p1: [u8; 32] = p1_v.try_into().unwrap();
        let s1: [u8; 64] = s1_v.try_into().unwrap();
        assert!(ed25519_verify(&p1, b"", &s1));
        assert!(!ed25519_verify(&p1, b"tampered", &s1));

        let p2_v = hex_to_bytes_strict("3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c").unwrap();
        let s2_v = hex_to_bytes_strict("92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00").unwrap();
        let p2: [u8; 32] = p2_v.try_into().unwrap();
        let s2: [u8; 64] = s2_v.try_into().unwrap();
        assert!(ed25519_verify(&p2, &[0x72], &s2));
        let mut s2_bad = s2;
        s2_bad[0] ^= 0x01;
        assert!(!ed25519_verify(&p2, &[0x72], &s2_bad));
    }
}
