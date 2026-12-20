//! StackCaliper zero-dependency static repository scanner for PR gates and local CLI checks.
//!
//! SCRIPT_VERSION = "1.23.0"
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

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::fs::{self, OpenOptions};
use std::io::{self, Read};
use std::path::{Component, Path, PathBuf};

pub const SCRIPT_VERSION: &str = "1.23.0";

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
const MAX_FINDINGS: usize = 50_000;
const MAX_MARKDOWN_FINDINGS: usize = 200;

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
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(OS_O_NOFOLLOW);
    }
    let file = opts.open(path)?;
    if !file.metadata()?.file_type().is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "Refusing to read non-regular file: {}",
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
        } else if b == b'#' && (i == 0 || bytes[i - 1].is_ascii_whitespace()) {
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
    out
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
    if rule_id.starts_with("SC-ADV-") || rule_id.starts_with("SC-CVE-") {
        "advisories"
    } else if rule_id.starts_with("SC-EOL-")
        || rule_id.starts_with("SC-PY-")
        || rule_id.starts_with("SC-NODE-")
        || rule_id.starts_with("SC-PAY-")
    {
        "eol_sunsets"
    } else if rule_id.starts_with("SC-MODEL-") || rule_id.starts_with("SC-AI-") {
        "ai_cost_drift"
    } else if rule_id.starts_with("SC-CRED-") || rule_id.starts_with("SC-SEC-") {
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
    let is_eol = rule_id.starts_with("SC-EOL-");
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

fn parse_pep508_spec(raw: &str, line: usize, deps: &mut Vec<DepEntry>) {
    let no_cmt = strip_hash_comment_outside_quotes(raw);
    let s = no_cmt.split(';').next().unwrap_or("").trim();
    if s.is_empty()
        || s.starts_with('-')
        || s.starts_with("git+")
        || s.starts_with("http://")
        || s.starts_with("https://")
    {
        return;
    }
    let bytes = s.as_bytes();
    if !bytes[0].is_ascii_alphanumeric() {
        return;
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
            return;
        }
    }
    let mut rest = s[i..].trim();
    if let Some(inner) = rest.strip_prefix('(').and_then(|r| r.strip_suffix(')')) {
        rest = inner.trim();
    }
    if rest.is_empty() {
        return;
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
        deps.push(DepEntry {
            pkg: pkg.clone(),
            version: ver,
            op: op.to_string(),
            line,
        });
    }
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
}

impl<'a> LineJsonParser<'a> {
    fn new(src: &'a str) -> Self {
        Self {
            bytes: src.as_bytes(),
            pos: 0,
            line: 1,
            depth: 0,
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
                        if let Some(ch) = char::from_u32(cp) {
                            out.push(ch);
                        }
                        self.pos += 4;
                    }
                    _ => out.push(esc as char),
                }
                plain_start = self.pos;
            } else {
                if b == b'\n' {
                    self.line += 1;
                }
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
                while self.pos < self.bytes.len()
                    && matches!(
                        self.bytes[self.pos],
                        b'0'..=b'9' | b'.' | b'-' | b'+' | b'e' | b'E'
                    )
                {
                    self.pos += 1;
                }
                Ok((LineJsonVal::Other, ln))
            }
            _ => Err(()),
        }
    }
}

fn add_npm_dep(raw_pkg: &str, raw_spec: &str, line: usize, deps: &mut Vec<DepEntry>) {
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
        return;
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
        deps.push(DepEntry {
            pkg: normalize_pkg(pkg),
            version: ver_clean.to_ascii_lowercase(),
            op: op.to_string(),
            line,
        });
    }
}

fn walk_json_dep_map(items: &[(String, usize, LineJsonVal, usize)], deps: &mut Vec<DepEntry>) {
    for (k, kline, v, _) in items {
        match v {
            LineJsonVal::Str(s) => add_npm_dep(k, s, *kline, deps),
            LineJsonVal::Obj(nested) => walk_json_dep_map(nested, deps),
            _ => {}
        }
    }
}

fn walk_lock_v1_deps(items: &[(String, usize, LineJsonVal, usize)], deps: &mut Vec<DepEntry>) {
    for (k, _, v, _) in items {
        if let LineJsonVal::Obj(sub) = v {
            for (sk, sline, sv, _) in sub {
                if sk == "version" {
                    if let LineJsonVal::Str(s) = sv {
                        add_npm_dep(k, s, *sline, deps);
                    }
                } else if sk == "dependencies" {
                    if let LineJsonVal::Obj(nested) = sv {
                        walk_lock_v1_deps(nested, deps);
                    }
                }
            }
        }
    }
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

fn extract_json_deps(fname_low: &str, text: &str) -> Vec<DepEntry> {
    let mut deps = Vec::new();
    let (root, _) = match LineJsonParser::new(text).parse_root() {
        Ok(r) => r,
        Err(()) => return deps,
    };
    let root_items = match root {
        LineJsonVal::Obj(items) => items,
        _ => return deps,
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
                                        walk_json_dep_map(dm, &mut deps);
                                    }
                                }
                            }
                        } else {
                            let pkg_name = pk.rsplit("node_modules/").next().unwrap_or(pk);
                            for (rk, rline, rv, _) in pitems {
                                if rk == "version" {
                                    if let LineJsonVal::Str(s) = rv {
                                        add_npm_dep(pkg_name, s, *rline, &mut deps);
                                    }
                                }
                            }
                        }
                    }
                }
            }
        } else if fname_low == "package-lock.json" && kl == "dependencies" {
            if let LineJsonVal::Obj(dm) = v {
                walk_lock_v1_deps(dm, &mut deps);
            }
        } else if fname_low == "pipfile.lock" && matches!(kl.as_str(), "default" | "develop") {
            if let LineJsonVal::Obj(pkgs) = v {
                for (pk, _, pv, _) in pkgs {
                    if let LineJsonVal::Obj(pitems) = pv {
                        for (rk, rline, rv, _) in pitems {
                            if rk == "version" {
                                if let LineJsonVal::Str(s) = rv {
                                    add_npm_dep(pk, s, *rline, &mut deps);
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
                            add_npm_dep(nm, vr, vline, &mut deps);
                        }
                    }
                }
            }
        } else if is_json_dep_key(&kl) {
            if let LineJsonVal::Obj(dm) = v {
                walk_json_dep_map(dm, &mut deps);
            }
        }
    }
    deps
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

fn extract_toml_deps(fname_low: &str, text: &str) -> Vec<DepEntry> {
    let mut deps = Vec::new();
    let mut section = String::new();
    let mut lock_pkg = String::new();
    let mut in_pep621_list = false;
    let mut in_inline_key = String::new();
    let mut in_inline_pkg = String::new();
    let mut in_inline_line = 1usize;
    let mut in_inline_buf = String::new();

    let flush_inline = |key: &mut String,
                        pkg: &mut String,
                        buf: &mut String,
                        line: usize,
                        out: &mut Vec<DepEntry>| {
        if key.is_empty() {
            return;
        }
        if let Some(ver_raw) = extract_inline_toml_field(buf, "version") {
            let pkg_name = extract_inline_toml_field(buf, "package")
                .unwrap_or_else(|| pkg.clone());
            let (op, ver) = split_version_op(&ver_raw);
            if !ver.is_empty() && !matches!(op, "!=" | ">" | "<" | ">=") {
                out.push(DepEntry {
                    pkg: normalize_pkg(&pkg_name),
                    version: ver.to_ascii_lowercase(),
                    op: op.to_string(),
                    line,
                });
            }
        }
        key.clear();
        pkg.clear();
        buf.clear();
    };

    for (i, raw_line) in split_universal_lines(text).iter().enumerate() {
        let idx = i + 1;
        let code = strip_hash_comment_outside_quotes(raw_line).trim();
        if code.is_empty() {
            continue;
        }
        if !in_inline_key.is_empty() {
            if in_inline_buf.len() + 1 + code.len() > MAX_MANIFEST_SPEC_BYTES {
                flush_inline(
                    &mut in_inline_key,
                    &mut in_inline_pkg,
                    &mut in_inline_buf,
                    in_inline_line,
                    &mut deps,
                );
                continue;
            }
            in_inline_buf.push(' ');
            in_inline_buf.push_str(code);
            if code.contains('}') {
                flush_inline(
                    &mut in_inline_key,
                    &mut in_inline_pkg,
                    &mut in_inline_buf,
                    in_inline_line,
                    &mut deps,
                );
            }
            continue;
        }
        if in_pep621_list {
            for item in extract_quoted_strings(code) {
                parse_pep508_spec(&item, idx, &mut deps);
            }
            if code.contains(']') {
                in_pep621_list = false;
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
                    deps.push(DepEntry {
                        pkg: normalize_pkg(&lock_pkg),
                        version: vm.trim_start_matches(['v', 'V']).to_ascii_lowercase(),
                        op: "==".to_string(),
                        line: idx,
                    });
                }
            }
            continue;
        }
        if let Some(sec_pkg) = match_toml_dep_subsection(&section) {
            if let Some(vm) = extract_key_quoted_eq(code, "version") {
                let (op, ver) = split_version_op(&vm);
                if !ver.is_empty() && !matches!(op, "!=" | ">" | "<" | ">=") {
                    deps.push(DepEntry {
                        pkg: normalize_pkg(sec_pkg),
                        version: ver.to_ascii_lowercase(),
                        op: op.to_string(),
                        line: idx,
                    });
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
                            parse_pep508_spec(&item, idx, &mut deps);
                        }
                        if !rhs.contains(']') {
                            in_pep621_list = true;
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
                    if rhs_s.contains('}') {
                        flush_inline(
                            &mut in_inline_key,
                            &mut in_inline_pkg,
                            &mut in_inline_buf,
                            in_inline_line,
                            &mut deps,
                        );
                    }
                } else if let Some(val) = extract_first_quoted_value(rhs_s) {
                    let (op, ver) = split_version_op(&val);
                    if !ver.is_empty() && !matches!(op, "!=" | ">" | "<" | ">=") {
                        deps.push(DepEntry {
                            pkg: normalize_pkg(pkg),
                            version: ver.to_ascii_lowercase(),
                            op: op.to_string(),
                            line: idx,
                        });
                    }
                }
            }
        }
    }
    deps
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

fn extract_manifest_dependencies(fname_low: &str, ext_low: &str, text: &str) -> Vec<DepEntry> {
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
    let lines = split_universal_lines(text);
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
                    parse_pep508_spec(&buf, buf_line, &mut deps);
                    buf.clear();
                    open_parens = 0;
                }
                continue;
            }
            if buf.is_empty() {
                buf_line = idx;
            }
            if buf.len() + stripped.len() + 1 > MAX_MANIFEST_SPEC_BYTES {
                if !buf.is_empty() {
                    parse_pep508_spec(&buf, buf_line, &mut deps);
                }
                buf.clear();
                open_parens = 0;
                continue;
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
            parse_pep508_spec(&buf, buf_line, &mut deps);
            buf.clear();
            open_parens = 0;
        }
        if !buf.is_empty() {
            parse_pep508_spec(&buf, buf_line, &mut deps);
        }
        return deps;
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
                    parse_pep508_spec(qs, i + 1, &mut deps);
                }
            }
        }
        return deps;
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
                        deps.push(DepEntry {
                            pkg: normalize_pkg(&artifact),
                            version: version.trim_start_matches(['v', 'V']).to_ascii_lowercase(),
                            op: "==".to_string(),
                            line: vline,
                        });
                    }
                    in_dep = false;
                    artifact.clear();
                    version.clear();
                }
            }
        }
        return deps;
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
                        deps.push(DepEntry {
                            pkg: normalize_pkg(parts[1]),
                            version: ver.to_ascii_lowercase(),
                            op: "==".to_string(),
                            line: idx,
                        });
                    }
                }
            }
            if let (Some(nm), Some(vr)) = (
                extract_gradle_map_field(code, "name"),
                extract_gradle_map_field(code, "version"),
            ) {
                let ver = vr.trim_start_matches(['v', 'V']).trim();
                if ver.as_bytes().first().is_some_and(u8::is_ascii_digit) {
                    deps.push(DepEntry {
                        pkg: normalize_pkg(&nm),
                        version: ver.to_ascii_lowercase(),
                        op: "==".to_string(),
                        line: idx,
                    });
                }
            }
        }
        return deps;
    }
    if ext_low == "csproj" || matches!(fname_low, "directory.packages.props" | "packages.config") {
        let mut tag_buf = String::new();
        let mut tag_line = 1usize;
        let mut cur_pkg = String::new();
        for (i, raw) in lines.iter().enumerate() {
            let idx = i + 1;
            let s = raw.trim();
            let sl = s.to_ascii_lowercase();
            if !cur_pkg.is_empty() {
                if let Some(vr) = extract_xml_element_text(s, "version") {
                    let ver = vr.trim_start_matches(['v', 'V']).trim();
                    if !ver.is_empty() && !ver.starts_with('$') {
                        deps.push(DepEntry {
                            pkg: normalize_pkg(&cur_pkg),
                            version: ver.to_ascii_lowercase(),
                            op: "==".to_string(),
                            line: idx,
                        });
                    }
                    cur_pkg.clear();
                }
                if sl.contains("</packagereference>") || sl.contains("</packageversion>") {
                    cur_pkg.clear();
                }
            }
            if !tag_buf.is_empty() {
                if tag_buf.len() + 1 + s.len() > 4096 {
                    tag_buf.clear();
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
                                deps.push(DepEntry {
                                    pkg: normalize_pkg(im),
                                    version: ver.to_ascii_lowercase(),
                                    op: "==".to_string(),
                                    line: tag_line,
                                });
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
                                deps.push(DepEntry {
                                    pkg: normalize_pkg(im),
                                    version: ver.to_ascii_lowercase(),
                                    op: "==".to_string(),
                                    line: idx,
                                });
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
        return deps;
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
                        deps.push(DepEntry {
                            pkg: p.to_ascii_lowercase(),
                            version: ver,
                            op: "==".to_string(),
                            line: idx,
                        });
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
                    deps.push(DepEntry {
                        pkg: p.to_ascii_lowercase(),
                        version: ver,
                        op: "==".to_string(),
                        line: idx,
                    });
                }
            }
        }
        return deps;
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
                deps.push(DepEntry {
                    pkg: p.to_ascii_lowercase(),
                    version: ver,
                    op: "==".to_string(),
                    line: i + 1,
                });
            }
        }
        return deps;
    }
    if fname_low == "gemfile" {
        for (i, raw) in lines.iter().enumerate() {
            let code = strip_hash_comment_outside_quotes(raw).trim();
            if let Some((p, v)) = match_gem_line(code) {
                let (op, ver) = split_version_op(&v);
                if !ver.is_empty() && !matches!(op, "!=" | ">" | "<" | ">=") {
                    deps.push(DepEntry {
                        pkg: normalize_pkg(&p),
                        version: ver.to_ascii_lowercase(),
                        op: op.to_string(),
                        line: i + 1,
                    });
                }
            }
        }
        return deps;
    }
    if fname_low == "gemfile.lock" {
        for (i, raw) in lines.iter().enumerate() {
            if let Some((p, v)) = match_gemlock_line(raw) {
                deps.push(DepEntry {
                    pkg: normalize_pkg(&p),
                    version: v.trim_start_matches(['v', 'V']).to_ascii_lowercase(),
                    op: "==".to_string(),
                    line: i + 1,
                });
            }
        }
        return deps;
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
                    deps.push(DepEntry {
                        pkg: normalize_pkg(&cur_pkg),
                        version: ver,
                        op: "==".to_string(),
                        line: i + 1,
                    });
                    cur_pkg.clear();
                }
            }
        }
        return deps;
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
            if lead != 2 {
                continue;
            }
            let mut key = s
                .trim_end_matches(':')
                .trim()
                .trim_matches(['\'', '"']);
            if key.is_empty() {
                continue;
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
                deps.push(DepEntry {
                    pkg: normalize_pkg(pkg),
                    version: ver.to_ascii_lowercase(),
                    op: "==".to_string(),
                    line: i + 1,
                });
            }
        }
        return deps;
    }
    deps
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
        let step = needle.chars().next().map_or(1, char::len_utf8);
        start = idx + step;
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
) {
    if GENERATED_RULES.is_empty() {
        return;
    }
    let active_rules: Vec<&CompiledRule> = GENERATED_RULES
        .iter()
        .filter(|r| rule_matches_file_scope(path, is_workflow_target, r.scope))
        .collect();
    if active_rules.is_empty() {
        return;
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
        owned_deps = extract_manifest_dependencies(&fname.to_ascii_lowercase(), &ext_low, text);
        &owned_deps
    } else {
        &[]
    };

    let mut line_rules = Vec::new();
    for &rule in &active_rules {
        if is_manifest_file && rule.scope == "manifest" && rule.match_kind != "secret_prefix" {
            if let Some(parsed_n) = parse_manifest_rule_needle(rule.id, rule.needle) {
                let mut hit_any = false;
                for dep in deps {
                    if dep_matches_pin(dep, &parsed_n) {
                        findings.push(GuardFinding {
                            rule_id: rule.id.to_string(),
                            level: rule.level.to_string(),
                            file_path: rel.to_string(),
                            line: dep.line,
                            message: rule.message.to_string(),
                            remediation: rule.remediation.to_string(),
                            estimated_monthly_savings_usd: if rule.monthly_savings_usd > 0 {
                                Some(rule.monthly_savings_usd)
                            } else {
                                None
                            },
                        });
                        hit_any = true;
                    }
                }
                if !hit_any && parsed_n.is_colon_fb {
                    line_rules.push(rule);
                }
                continue;
            }
        }
        line_rules.push(rule);
    }

    if line_rules.is_empty() {
        return;
    }
    let mut block_indent: Option<usize> = None;
    for (idx, raw_line) in split_universal_lines(text).iter().enumerate() {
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
        let lower_line = code_line.to_ascii_lowercase();
        let lineno = idx + 1;
        for &rule in &line_rules {
            let matched = if rule.match_kind == "secret_prefix" {
                has_secret_prefix_match(raw_line, rule.needle, rule.min_tail)
            } else {
                !is_comment_only && lower_line.contains(rule.needle)
            };
            if matched {
                findings.push(GuardFinding {
                    rule_id: rule.id.to_string(),
                    level: rule.level.to_string(),
                    file_path: rel.to_string(),
                    line: lineno,
                    message: rule.message.to_string(),
                    remediation: rule.remediation.to_string(),
                    estimated_monthly_savings_usd: if rule.monthly_savings_usd > 0 {
                        Some(rule.monthly_savings_usd)
                    } else {
                        None
                    },
                });
            }
        }
    }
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
            while i < n {
                if i + 1 < n && bytes[i] == b'*' && bytes[i + 1] == b'/' {
                    i += 2;
                    closed = true;
                    break;
                }
                if bytes[i] == b'\n' {
                    no_comments.push(b'\n');
                }
                i += 1;
            }
            if !closed {
                no_comments.extend_from_slice(b"/*");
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
}

impl<'a> JsonParser<'a> {
    fn new(src: &'a str) -> Self {
        Self {
            bytes: src.as_bytes(),
            pos: 0,
            line: 1,
            depth: 0,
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
) {
    let fname_cow = path
        .file_name()
        .map(|s| s.to_string_lossy())
        .unwrap_or_default();
    let fname = fname_cow.as_ref();
    let fname_low = fname.to_ascii_lowercase();
    let lossy_raw = decode_scannable_bytes(raw_bytes);
    for (s_idx, s_line) in split_universal_lines(&lossy_raw).iter().enumerate() {
        if has_live_secret_pattern(s_line) {
            findings.push(GuardFinding {
                rule_id: "SC-SEC-001".to_string(),
                level: "error".to_string(),
                file_path: rel.to_string(),
                line: s_idx + 1,
                message: "Hardcoded credential pattern detected in wrangler config.".to_string(),
                remediation: "Move secrets to encrypted Worker secret bindings and rotate immediately.".to_string(),
                estimated_monthly_savings_usd: None,
            });
        }
    }
    if fname_low == "wrangler.toml" {
        findings.push(GuardFinding {
            rule_id: "SC-CF-001".to_string(),
            level: "warning".to_string(),
            file_path: rel.to_string(),
            line: 1,
            message: "Legacy wrangler.toml configuration detected; Worker schemas target wrangler.jsonc.".to_string(),
            remediation: "Migrate wrangler.toml to wrangler.jsonc with observability.traces.enabled=true and limits.cpu_ms.".to_string(),
            estimated_monthly_savings_usd: None,
        });
        return;
    }
    if fname_low != "wrangler.jsonc" && fname_low != "wrangler.json" {
        return;
    }
    let no_bom = raw_bytes
        .strip_prefix(&[0xEF, 0xBB, 0xBF])
        .unwrap_or(raw_bytes);
    let raw = match std::str::from_utf8(no_bom) {
        Ok(s) => s.to_string(),
        Err(_) => {
            findings.push(GuardFinding {
                rule_id: "SC-CF-002".to_string(),
                level: "error".to_string(),
                file_path: rel.to_string(),
                line: 1,
                message: format!("Invalid UTF-8 encoding in wrangler config {fname}."),
                remediation: "Re-encode wrangler configuration as valid UTF-8 JSON/JSONC.".to_string(),
                estimated_monthly_savings_usd: None,
            });
            return;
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
            findings.push(GuardFinding {
                rule_id: "SC-CF-002".to_string(),
                level: "error".to_string(),
                file_path: rel.to_string(),
                line: err.line.max(1),
                message: format!("Invalid JSON/JSONC syntax in {fname}: {}", err.msg),
                remediation: "Fix malformed JSONC syntax and validate against Wrangler configuration schema.".to_string(),
                estimated_monthly_savings_usd: None,
            });
            return;
        }
    };

    let obj = match parsed {
        JsonVal::Obj(m) => m,
        _ => {
            findings.push(GuardFinding {
                rule_id: "SC-CF-002".to_string(),
                level: "error".to_string(),
                file_path: rel.to_string(),
                line: 1,
                message: format!("{fname} root must be a JSON object."),
                remediation: "Replace top-level config with a JSON object.".to_string(),
                estimated_monthly_savings_usd: None,
            });
            return;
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
        findings.push(GuardFinding {
            rule_id: "SC-CF-002".to_string(),
            level: "warning".to_string(),
            file_path: rel.to_string(),
            line: 1,
            message: "Workers observability.enabled and observability.traces.enabled must both be true.".to_string(),
            remediation: "Set observability.enabled=true and observability.traces.enabled=true in wrangler.jsonc.".to_string(),
            estimated_monthly_savings_usd: None,
        });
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
        findings.push(GuardFinding {
            rule_id: "SC-CF-002".to_string(),
            level: "warning".to_string(),
            file_path: rel.to_string(),
            line: 1,
            message: "Missing or invalid limits.cpu_ms integer cap (1-30000) exposes Worker to runaway CPU billing loops.".to_string(),
            remediation: "Set limits.cpu_ms (for example 500) in wrangler.jsonc.".to_string(),
            estimated_monthly_savings_usd: None,
        });
    }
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

fn check_workflow_file(rel: &str, text: &str, findings: &mut Vec<GuardFinding>) {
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
    for (idx, line) in split_universal_lines(text).iter().enumerate() {
        let lineno = idx + 1;
        let (code_part, next_block) = strip_workflow_yaml_comment(line, block_indent);
        block_indent = next_block;
        if has_live_secret_pattern(line) {
            findings.push(GuardFinding {
                rule_id: "SC-SEC-001".to_string(),
                level: "error".to_string(),
                file_path: rel.to_string(),
                line: lineno,
                message: "Hardcoded credential pattern detected in workflow file.".to_string(),
                remediation: "Move secrets into GitHub Repository Secrets and reference via ${{ secrets.* }}.".to_string(),
                estimated_monthly_savings_usd: None,
            });
        }
        if code_part.trim().is_empty() {
            continue;
        }
        let code_low = code_part.to_ascii_lowercase();
        if legacy_runners.iter().any(|r| code_low.contains(r)) {
            findings.push(GuardFinding {
                rule_id: "SC-CI-001".to_string(),
                level: "error".to_string(),
                file_path: rel.to_string(),
                line: lineno,
                message: "Retired GitHub runner image detected (ubuntu-18.04, ubuntu-20.04, or macos-12).".to_string(),
                remediation: "Upgrade runs-on to ubuntu-24.04.".to_string(),
                estimated_monthly_savings_usd: None,
            });
        }
        if let Some(rt) = using_node_runtime(code_part) {
            if matches!(rt, "node12" | "node16") {
                findings.push(GuardFinding {
                    rule_id: "SC-CI-001".to_string(),
                    level: "warning".to_string(),
                    file_path: rel.to_string(),
                    line: lineno,
                    message: "Deprecated legacy GitHub Action runtime detected (using: node12/node16).".to_string(),
                    remediation: "Upgrade action runtime to using: node24 or composite.".to_string(),
                    estimated_monthly_savings_usd: None,
                });
            } else {
                findings.push(GuardFinding {
                    rule_id: "SC-CI-002".to_string(),
                    level: "warning".to_string(),
                    file_path: rel.to_string(),
                    line: lineno,
                    message: "Deprecated Node-20 GitHub Action runtime detected (using: node20).".to_string(),
                    remediation: "Upgrade action runtime to using: node24 or composite ahead of runner sunset.".to_string(),
                    estimated_monthly_savings_usd: None,
                });
            }
        }
        if legacy_actions.iter().any(|a| code_low.contains(a.as_str())) {
            findings.push(GuardFinding {
                rule_id: "SC-CI-001".to_string(),
                level: "warning".to_string(),
                file_path: rel.to_string(),
                line: lineno,
                message: "Deprecated legacy GitHub Action pin detected (Node 12/16 runtime sunset).".to_string(),
                remediation: "Upgrade to v4+ action tags or pinned commit SHAs.".to_string(),
                estimated_monthly_savings_usd: None,
            });
        } else if contains_uses_key(&code_low)
            && node20_actions.iter().any(|a| code_low.contains(a.as_str()))
        {
            findings.push(GuardFinding {
                rule_id: "SC-CI-002".to_string(),
                level: "warning".to_string(),
                file_path: rel.to_string(),
                line: lineno,
                message: "Deprecated Node-20 GitHub Action pin detected ahead of runner sunset.".to_string(),
                remediation: "Pin Node-24 compatible v7 action commit SHAs ahead of the Node-20 runner sunset.".to_string(),
                estimated_monthly_savings_usd: None,
            });
        }
        if has_workflow_eol_python(code_part) {
            findings.push(GuardFinding {
                rule_id: "SC-PY-001".to_string(),
                level: "warning".to_string(),
                file_path: rel.to_string(),
                line: lineno,
                message: "End-of-life Python version (<3.10) configured in GitHub workflow.".to_string(),
                remediation: "Upgrade python-version to '3.14' or '3.13'.".to_string(),
                estimated_monthly_savings_usd: None,
            });
        }
        if contains_eol_node_ver(code_part) {
            findings.push(GuardFinding {
                rule_id: "SC-NODE-001".to_string(),
                level: "warning".to_string(),
                file_path: rel.to_string(),
                line: lineno,
                message: "End-of-life Node.js version configured in GitHub workflow.".to_string(),
                remediation: "Upgrade node-version to '22' or '24'.".to_string(),
                estimated_monthly_savings_usd: None,
            });
        }
    }
}

fn check_manifest_or_code_file(
    path: &Path,
    rel: &str,
    text: &str,
    findings: &mut Vec<GuardFinding>,
    manifest_deps: Option<&[DepEntry]>,
) {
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
        return;
    }

    let lines = split_universal_lines(text);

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
                owned = extract_manifest_dependencies(&fname_low, &ext_low, text);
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
                        findings.push(GuardFinding {
                            rule_id: "SC-CVE-001".to_string(),
                            level: "error".to_string(),
                            file_path: rel.to_string(),
                            line: dep.line,
                            message: format!("Actively exploited dependency pin detected ({pin_label})."),
                            remediation: (*cve_fix).to_string(),
                            estimated_monthly_savings_usd: None,
                        });
                        break;
                    }
                }
            }
        }
        for (idx, line) in lines.iter().enumerate() {
            let lineno = idx + 1;
            let lower = line.to_ascii_lowercase();
            if lower.contains(&legacy_mor_pkg) {
                findings.push(GuardFinding {
                    rule_id: "SC-PAY-001".to_string(),
                    level: "error".to_string(),
                    file_path: rel.to_string(),
                    line: lineno,
                    message: "Sunsetting Merchant of Record dependency detected (terminates March 31, 2027).".to_string(),
                    remediation: "Migrate billing integration to Polar.sh or Stripe Managed Payments.".to_string(),
                    estimated_monthly_savings_usd: None,
                });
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
                            findings.push(GuardFinding {
                                rule_id: "SC-PY-001".to_string(),
                                level: "warning".to_string(),
                                file_path: rel.to_string(),
                                line: lineno,
                                message: "End-of-life Python floor (<3.10) declared in pyproject.toml.".to_string(),
                                remediation: "Raise requires-python to >=3.11.".to_string(),
                                estimated_monthly_savings_usd: None,
                            });
                            break;
                        }
                    }
                    rp_pos = pos + "requires-python".len();
                }
            }
            if fname_low.starts_with("requirements") && is_eol_python_requirements_line(&lower) {
                findings.push(GuardFinding {
                    rule_id: "SC-PY-001".to_string(),
                    level: "warning".to_string(),
                    file_path: rel.to_string(),
                    line: lineno,
                    message: "End-of-life Python pin (<3.10) declared in requirements.".to_string(),
                    remediation: "Upgrade Python target to >=3.11.".to_string(),
                    estimated_monthly_savings_usd: None,
                });
            }
            if (fname_low == ".python-version" && is_eol_python_version_file_line(line))
                || (is_dockerfile && contains_eol_python_prefix(&lower, "python:3"))
            {
                findings.push(GuardFinding {
                    rule_id: "SC-PY-001".to_string(),
                    level: "warning".to_string(),
                    file_path: rel.to_string(),
                    line: lineno,
                    message: "End-of-life Python floor (<3.10) declared in manifest.".to_string(),
                    remediation: "Raise Python version floor to >=3.11.".to_string(),
                    estimated_monthly_savings_usd: None,
                });
            }
            if (matches!(fname_low.as_str(), ".nvmrc" | ".node-version")
                && is_eol_node_file_line(line))
                || (is_dockerfile && contains_eol_node_ver(line))
            {
                findings.push(GuardFinding {
                    rule_id: "SC-NODE-001".to_string(),
                    level: "warning".to_string(),
                    file_path: rel.to_string(),
                    line: lineno,
                    message: "End-of-life Node.js runtime referenced in manifest.".to_string(),
                    remediation: "Upgrade Node.js runtime to active LTS (>=22).".to_string(),
                    estimated_monthly_savings_usd: None,
                });
            }
            if has_live_secret_pattern(line) {
                findings.push(GuardFinding {
                    rule_id: "SC-SEC-001".to_string(),
                    level: "error".to_string(),
                    file_path: rel.to_string(),
                    line: lineno,
                    message: "Hardcoded credential pattern detected in manifest.".to_string(),
                    remediation: "Remove secret from committed file and rotate immediately.".to_string(),
                    estimated_monthly_savings_usd: None,
                });
            }
        }
        if !is_code_target {
            return;
        }
    }

    if is_config_sec_target {
        for (idx, line) in lines.iter().enumerate() {
            if has_live_secret_pattern(line) {
                findings.push(GuardFinding {
                    rule_id: "SC-SEC-001".to_string(),
                    level: "error".to_string(),
                    file_path: rel.to_string(),
                    line: idx + 1,
                    message: "Hardcoded credential pattern detected in manifest.".to_string(),
                    remediation: "Remove secret from committed file and rotate immediately.".to_string(),
                    estimated_monthly_savings_usd: None,
                });
            }
        }
        return;
    }

    if is_code_target {
        for (idx, line) in lines.iter().enumerate() {
            let lineno = idx + 1;
            if has_live_secret_pattern(line) {
                findings.push(GuardFinding {
                    rule_id: "SC-SEC-001".to_string(),
                    level: "error".to_string(),
                    file_path: rel.to_string(),
                    line: lineno,
                    message: "Hardcoded credential pattern detected in source code.".to_string(),
                    remediation: "Load secrets exclusively from environment variables or Worker secret bindings.".to_string(),
                    estimated_monthly_savings_usd: None,
                });
            }
            if is_shell_sec_target
                || line_is_non_code_comment(line.trim_start(), fname, &ext_low)
            {
                continue;
            }
            let line_low = line.to_ascii_lowercase();
            if line_low.contains(&legacy_mor_host) {
                findings.push(GuardFinding {
                    rule_id: "SC-PAY-001".to_string(),
                    level: "error".to_string(),
                    file_path: rel.to_string(),
                    line: lineno,
                    message: "Sunsetting LemonSqueezy API endpoint referenced in code.".to_string(),
                    remediation: "Migrate billing API endpoints to Polar.sh or Stripe Managed Payments.".to_string(),
                    estimated_monthly_savings_usd: None,
                });
            }
            if retired_models.iter().any(|m| line_low.contains(m)) {
                findings.push(GuardFinding {
                    rule_id: "SC-AI-001".to_string(),
                    level: "error".to_string(),
                    file_path: rel.to_string(),
                    line: lineno,
                    message: "Retired or legacy high-cost AI model identifier referenced in code.".to_string(),
                    remediation: "Migrate to deepseek-v3, gpt-4.1-mini, or gemini-2.5-flash (see StackCaliper benchmarks).".to_string(),
                    estimated_monthly_savings_usd: Some(42),
                });
            }
        }
    }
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
                        let gd_meta = fs::symlink_metadata(&gd_abs).ok()?;
                        if gd_meta.file_type().is_symlink() || !gd_meta.file_type().is_dir() {
                            return None;
                        }
                        let resolved = gd_abs.canonicalize().ok()?;
                        return Some((cur, resolved));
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
    gi_cache: BTreeMap<String, Option<Vec<GitignoreRule>>>,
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
        })
    }

    fn load_rules_for_dir(&mut self, gi_dir_rel: &str) -> Option<&[GitignoreRule]> {
        if !self.gi_cache.contains_key(gi_dir_rel) {
            let gi_path = if gi_dir_rel.is_empty() {
                self.repo_root.join(".gitignore")
            } else {
                self.repo_root.join(gi_dir_rel).join(".gitignore")
            };
            let entry = match fs::symlink_metadata(&gi_path) {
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
                                Some(rules)
                            }
                        }
                        Err(_) => None,
                    }
                }
                _ => Some(Vec::new()),
            };
            self.gi_cache.insert(gi_dir_rel.to_string(), entry);
        }
        self.gi_cache.get(gi_dir_rel).and_then(|o| o.as_deref())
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
            let rules_owned: Vec<GitignoreRule> = match self.load_rules_for_dir(&gd) {
                Some(r) => r.to_vec(),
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
            for r in &rules_owned {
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
        let segs: Vec<&str> = repo_rel.split('/').collect();
        let mut acc = Vec::new();
        for seg in &segs[..segs.len().saturating_sub(1)] {
            acc.push(*seg);
            let parent_rel = acc.join("/");
            if self.is_ignored_exact(&parent_rel, true) {
                return true;
            }
        }
        self.is_ignored_exact(repo_rel, is_dir)
    }
}

fn scan_single_file(
    path: &Path,
    rel: &str,
    findings: &mut Vec<GuardFinding>,
    force_content_wf: bool,
) -> io::Result<()> {
    let raw_bytes = read_bounded_bytes(path, MAX_SCANNABLE_FILE_BYTES)?;
    let text = decode_scannable_bytes(&raw_bytes);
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
    if matches!(
        fname_low.as_str(),
        "wrangler.toml" | "wrangler.jsonc" | "wrangler.json"
    ) {
        check_wrangler_file(path, rel, &raw_bytes, findings);
        run_compiled_rules_on_file(path, rel, &text, false, findings, None);
        if findings.len() > MAX_FINDINGS {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("Guard findings exceed maximum safe limit ({MAX_FINDINGS})"),
            ));
        }
        return Ok(());
    }
    let mut is_wf = is_workflow_or_action_path(path);
    if !is_wf && force_content_wf && matches!(ext_low.as_str(), "yml" | "yaml") {
        is_wf = (text.contains("runs-on:") && text.contains("steps:"))
            || (text.contains("on:") && text.contains("jobs:"));
    }
    if is_wf {
        check_workflow_file(rel, &text, findings);
        run_compiled_rules_on_file(path, rel, &text, true, findings, None);
    } else {
        let deps = if is_manifest_filename(fname, &ext_low) {
            Some(extract_manifest_dependencies(&fname_low, &ext_low, &text))
        } else {
            None
        };
        check_manifest_or_code_file(path, rel, &text, findings, deps.as_deref());
        run_compiled_rules_on_file(path, rel, &text, false, findings, deps.as_deref());
    }
    if findings.len() > MAX_FINDINGS {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("Guard findings exceed maximum safe limit ({MAX_FINDINGS})"),
        ));
    }
    Ok(())
}

/// Scan a directory tree or single file cleanly and return sorted findings.
pub fn scan_repository(target: &Path) -> io::Result<Vec<GuardFinding>> {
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
        scan_single_file(&root, &rel, &mut findings, true)?;
    } else {
        let mut git_state = GitRepoState::load(&root);
        let mut candidates: Vec<(PathBuf, String)> = Vec::new();
        let mut stack: Vec<(PathBuf, usize, bool, bool)> = vec![(root.clone(), 0, false, false)];
        while let Some((current, depth, in_cache_subtree, in_nested_repo)) = stack.pop() {
            if depth > MAX_SCAN_DEPTH {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!(
                        "Directory nesting exceeds maximum scan depth ({MAX_SCAN_DEPTH}): {}",
                        sanitize_log_field(&current.to_string_lossy())
                    ),
                ));
            }
            let mut entries: Vec<PathBuf> = Vec::new();
            for entry_res in fs::read_dir(&current)? {
                entries.push(entry_res?.path());
            }
            entries.sort();
            for epath in entries {
                let ename = epath
                    .file_name()
                    .map(|s| s.to_string_lossy().into_owned())
                    .unwrap_or_default();
                if ename == ".git" {
                    continue;
                }
                let emeta = fs::symlink_metadata(&epath).map_err(|e| {
                    io::Error::new(
                        e.kind(),
                        format!(
                            "Failed reading metadata for {}: {}",
                            sanitize_log_field(&epath.to_string_lossy()),
                            sanitize_log_field(&e.to_string())
                        ),
                    )
                })?;
                let ft = emeta.file_type();
                if ft.is_symlink() {
                    continue;
                }
                let rel_path = match epath.strip_prefix(&root) {
                    Ok(r) => r,
                    Err(_) => continue,
                };
                let rel_posix = rel_path_to_posix(rel_path);
                if ft.is_dir() {
                    if depth + 1 > MAX_SCAN_DEPTH {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidInput,
                            format!(
                                "Directory nesting exceeds maximum scan depth ({MAX_SCAN_DEPTH}): {}",
                                sanitize_log_field(&epath.to_string_lossy())
                            ),
                        ));
                    }
                    let child_nested =
                        in_nested_repo || fs::symlink_metadata(epath.join(".git")).is_ok();
                    let next_cache =
                        in_cache_subtree || CANDIDATE_CACHE_DIRS.contains(&ename.as_str());
                    if next_cache && !child_nested {
                        if let Some(gs) = git_state.as_mut() {
                            if let Ok(resolved) = epath.canonicalize() {
                                if let Ok(rr) = resolved.strip_prefix(&gs.repo_root) {
                                    let repo_rel = rel_path_to_posix(rr);
                                    if !repo_rel.is_empty()
                                        && !gs.tracked_dirs.contains(&repo_rel)
                                        && gs.is_ignored(&repo_rel, true)
                                    {
                                        continue;
                                    }
                                }
                            }
                        }
                    }
                    stack.push((epath, depth + 1, next_cache, child_nested));
                } else if ft.is_file() {
                    if candidates.len() >= MAX_SCANNED_FILES {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidInput,
                            format!(
                                "Repository exceeds maximum scannable file limit ({MAX_SCANNED_FILES})"
                            ),
                        ));
                    }
                    if !in_nested_repo {
                        if let Some(gs) = git_state.as_mut() {
                            if let Ok(resolved) = epath.canonicalize() {
                                if let Ok(rr) = resolved.strip_prefix(&gs.repo_root) {
                                    let repo_rel = rel_path_to_posix(rr);
                                    if !repo_rel.is_empty() && !gs.tracked_files.contains(&repo_rel)
                                    {
                                        if in_cache_subtree && gs.is_ignored(&repo_rel, false) {
                                            continue;
                                        }
                                        let ename_low = ename.to_ascii_lowercase();
                                        if !LOCAL_ENV_TEMPLATES.contains(&ename_low.as_str())
                                            && is_dot_env_or_vars_file(&ename)
                                            && gs.is_ignored(&repo_rel, false)
                                        {
                                            continue;
                                        }
                                    }
                                }
                            }
                        }
                    }
                    candidates.push((epath, rel_posix));
                }
            }
        }
        candidates.sort_by(|a, b| a.1.cmp(&b.1));
        for (path, rel) in candidates {
            let is_wf = is_workflow_or_action_path(&path);
            if !is_scannable_file(&path, is_wf) {
                continue;
            }
            scan_single_file(&path, &rel, &mut findings, false)?;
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
    for ch in s.chars() {
        let code = ch as u32;
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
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
            || (f.rule_id.starts_with("SC-ADV-") && f.level == "error")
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
        active_rules_checked: RULE_DESCRIPTORS.len() + GENERATED_RULES.len(),
        formula: "min(100, errors * 25 + warnings * 10 + info * 3)",
        category_breakdown,
    }
}

pub fn findings_to_markdown(findings: &[GuardFinding]) -> String {
    let summary = compute_risk_summary(findings);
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
        out.push_str(&format!(
            "| `{} {}` | +{} | `{}` | `{}:{}` | {} | {} |\n",
            sev_tag,
            f.level.to_ascii_uppercase(),
            pts,
            f.rule_id,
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
            f.rule_id,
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
    let summary = compute_risk_summary(findings);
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn make_temp_dir(label: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock")
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("sc_rust_guard_{label}_{nanos}"));
        fs::create_dir_all(&dir).expect("mkdir");
        dir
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
}
