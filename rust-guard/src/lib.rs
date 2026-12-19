//! StackCaliper zero-dependency static repository scanner for PR gates and local CLI checks.
//!
//! SCRIPT_VERSION = "1.21.0"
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

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::fs;
use std::io;
use std::path::{Component, Path, PathBuf};

pub const SCRIPT_VERSION: &str = "1.21.0";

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

const MAX_SCAN_DEPTH: usize = 64;
const MAX_JSON_DEPTH: usize = 64;

fn is_dot_env_or_vars_file(fname: &str) -> bool {
    fname == ".env"
        || fname.starts_with(".env.")
        || fname.ends_with(".env")
        || fname == ".dev.vars"
        || fname.starts_with(".dev.vars.")
}

fn is_scannable_file(path: &Path, is_workflow_target: bool) -> bool {
    rule_matches_file_scope(path, is_workflow_target, "any_code_and_config")
}

fn read_scannable_text(path: &Path) -> io::Result<String> {
    let bytes = fs::read(path)?;
    Ok(String::from_utf8_lossy(&bytes).into_owned())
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
    if matches!(b[end - 1], b'1'..=b'9') {
        end -= 1;
    }
    if end > 0 && matches!(b[end - 1], b'+' | b'-') {
        end -= 1;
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
        || (before.ends_with(' ')
            && before.trim_end().ends_with([':', '-']))
}

fn encode_sarif_uri(file_path: &str) -> String {
    let mut out = String::with_capacity(file_path.len());
    for &b in file_path.as_bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~' | b'/') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

fn sanitize_md_cell(text: &str) -> String {
    text.replace('|', "\\|")
        .replace('`', "'")
        .replace(['\r', '\n'], " ")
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
    let fname = path.file_name().and_then(|s| s.to_str()).unwrap_or("");
    let ext = path
        .extension()
        .and_then(|s| s.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    let is_manifest = matches!(
        fname,
        "pyproject.toml"
            | "package.json"
            | "package-lock.json"
            | "pnpm-lock.yaml"
            | "yarn.lock"
            | "requirements.txt"
            | "requirements-dev.txt"
            | "requirements-prod.txt"
            | "Pipfile"
            | "Pipfile.lock"
            | "poetry.lock"
            | "uv.lock"
            | "setup.py"
            | "setup.cfg"
            | "Cargo.toml"
            | "Cargo.lock"
            | "go.mod"
            | "go.sum"
            | "pom.xml"
            | "build.gradle"
            | "build.gradle.kts"
            | "Gemfile"
            | "Gemfile.lock"
            | "composer.json"
            | "composer.lock"
            | "packages.config"
            | "Directory.Packages.props"
    ) || ext == "csproj";
    let is_dockerfile = fname == "Dockerfile"
        || fname.starts_with("Dockerfile.")
        || ext == "dockerfile"
        || matches!(
            fname,
            "docker-compose.yml" | "docker-compose.yaml" | "compose.yml" | "compose.yaml"
        );
    let is_wrangler = matches!(fname, "wrangler.toml" | "wrangler.jsonc" | "wrangler.json");
    let is_iac = matches!(ext.as_str(), "tf" | "tfvars" | "hcl")
        || (matches!(ext.as_str(), "yml" | "yaml") && !is_workflow_target);
    let is_code = matches!(
        ext.as_str(),
        "py" | "js" | "mjs" | "ts" | "tsx" | "jsx" | "rs" | "go" | "rb" | "php" | "java" | "kt" | "cs" | "sh" | "bash" | "zsh"
    );
    let is_env = is_dot_env_or_vars_file(fname)
        || matches!(
            fname,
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

fn has_secret_prefix_match(line: &str, needle: &str, min_tail: usize) -> bool {
    if min_tail == 0 {
        return line.contains(needle);
    }
    let bytes = line.as_bytes();
    let n_bytes = needle.as_bytes();
    let n_len = n_bytes.len();
    if bytes.len() < n_len + min_tail {
        return false;
    }
    let uri_mode = needle.ends_with("://") || needle.ends_with(':');
    let mut i = 0usize;
    while i + n_len <= bytes.len() {
        if &bytes[i..i + n_len] == n_bytes {
            let prev_ok = i == 0 || !(bytes[i - 1].is_ascii_alphanumeric() || bytes[i - 1] == b'_');
            if prev_ok {
                let mut t = i + n_len;
                let mut tail = 0usize;
                while t < bytes.len() {
                    let b = bytes[t];
                    let allowed = b.is_ascii_alphanumeric()
                        || b == b'_'
                        || b == b'-'
                        || b == b'/'
                        || (uri_mode && b == b':');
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
        }
        i += 1;
    }
    false
}

fn run_compiled_rules_on_file(
    path: &Path,
    rel: &str,
    text: &str,
    is_workflow_target: bool,
    findings: &mut Vec<GuardFinding>,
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
    let mut block_indent: Option<usize> = None;
    for (idx, raw_line) in text.lines().enumerate() {
        let code_line = if is_workflow_target {
            let (c, next_b) = strip_workflow_yaml_comment(raw_line, block_indent);
            block_indent = next_b;
            c
        } else {
            let trimmed = raw_line.trim_start();
            if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with("//") {
                continue;
            }
            raw_line
        };
        let lower_line = code_line.to_ascii_lowercase();
        let code_has_text = !code_line.trim().is_empty();
        let lineno = idx + 1;
        for rule in &active_rules {
            let matched = if rule.match_kind == "secret_prefix" {
                has_secret_prefix_match(raw_line, rule.needle, rule.min_tail)
            } else {
                code_has_text && lower_line.contains(rule.needle)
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

const SKIP_DIRS: &[&str] = &[
    ".git",
    "__pycache__",
    ".venv",
    "venv",
    "node_modules",
    "dist",
    "target",
    ".wrangler",
];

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
            while i < n && bytes[i] != b'\n' {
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
                b' ' | b'\t' | b'\r' => self.pos += 1,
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
            other => Err(JsonErr {
                line: self.line,
                msg: format!("Unexpected character '{}'", other as char),
            }),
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
                        if let Some(ch) = char::from_u32(cp) {
                            out.push(ch);
                        }
                        self.pos += 4;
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
    let fname = path.file_name().and_then(|s| s.to_str()).unwrap_or("");
    if fname == "wrangler.toml" {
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
    if fname != "wrangler.jsonc" && fname != "wrangler.json" {
        return;
    }
    let raw = match std::str::from_utf8(raw_bytes) {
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
    let clean = if fname.ends_with(".jsonc") {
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

fn strip_toml_inline_comment(line: &str) -> &str {
    let mut in_q: Option<char> = None;
    for (idx, ch) in line.char_indices() {
        if let Some(q) = in_q {
            if ch == q {
                in_q = None;
            }
        } else if ch == '\'' || ch == '"' {
            in_q = Some(ch);
        } else if ch == '#' {
            return &line[..idx];
        }
    }
    line
}

fn has_workflow_eol_python(code_part: &str) -> bool {
    if let Some(pos) = code_part.find("python-version") {
        let prev_ok = pos == 0 || code_part.as_bytes()[pos - 1].is_ascii_whitespace();
        if prev_ok {
            let after_key = code_part[pos + "python-version".len()..].trim_start();
            if let Some(val) = after_key.strip_prefix(':') {
                return contains_eol_python_ver(val);
            }
        }
    }
    false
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
                let prev_ok = i == 0 || !bytes[i - 1].is_ascii_alphanumeric();
                let next_ok = i + nb.len() == bytes.len() || !bytes[i + nb.len()].is_ascii_digit();
                if prev_ok && next_ok {
                    return true;
                }
            }
            i += 1;
        }
        let mut pos = 0;
        while let Some(rel_idx) = lower[pos..].find("node-version") {
            let start = pos + rel_idx;
            let prev_ok = start == 0 || !bytes[start - 1].is_ascii_alphanumeric();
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
                    let next_ok = j + vb.len() == bytes.len() || !bytes[j + vb.len()].is_ascii_digit();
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

fn contains_eol_python_prefix(lower: &str, prefix: &str) -> bool {
    let bytes = lower.as_bytes();
    let pb = prefix.as_bytes();
    let mut i = 0;
    while i + pb.len() + 2 <= bytes.len() {
        if &bytes[i..i + pb.len()] == pb {
            let prev_ok = i == 0 || !bytes[i - 1].is_ascii_alphanumeric();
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
    // Detect AWS key id, GitHub PAT, OpenAI project key, or PEM private key header without embedding literal secrets.
    let bytes = line.as_bytes();
    let aws_prefix = *b"AKIA";
    for win in bytes.windows(20) {
        if win[..4] == aws_prefix && win[4..].iter().all(|b| b.is_ascii_uppercase() || b.is_ascii_digit()) {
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
        if win[..8] == oai_prefix && win[8..].iter().all(|b| b.is_ascii_alphanumeric() || *b == b'-' || *b == b'_') {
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
    for (idx, line) in text.lines().enumerate() {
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
        if legacy_runners.iter().any(|r| code_part.contains(r)) {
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
        if legacy_actions.iter().any(|a| code_part.contains(a.as_str())) {
            findings.push(GuardFinding {
                rule_id: "SC-CI-001".to_string(),
                level: "warning".to_string(),
                file_path: rel.to_string(),
                line: lineno,
                message: "Deprecated legacy GitHub Action pin detected (Node 12/16 runtime sunset).".to_string(),
                remediation: "Upgrade to v4+ action tags or pinned commit SHAs.".to_string(),
                estimated_monthly_savings_usd: None,
            });
        } else if code_part.contains("uses:") && node20_actions.iter().any(|a| code_part.contains(a.as_str())) {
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

fn check_manifest_or_code_file(path: &Path, rel: &str, text: &str, findings: &mut Vec<GuardFinding>) {
    let fname = path.file_name().and_then(|s| s.to_str()).unwrap_or("");
    let ext = path
        .extension()
        .and_then(|s| s.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();

    let legacy_mor_pkg = ["lemon", "squeezy"].concat();
    let legacy_mor_host = ["api.", "lemonsqueezy.com"].concat();
    let retired_models = [
        ["gpt-", "3.5-turbo"].concat(),
        ["text-davinci-", "003"].concat(),
        ["claude-", "2.0"].concat(),
        ["claude-", "2.1"].concat(),
        ["claude-instant-", "1.2"].concat(),
    ];

    let is_manifest = matches!(
        fname,
        "pyproject.toml"
            | "package.json"
            | "requirements.txt"
            | "requirements-dev.txt"
            | "requirements-prod.txt"
            | "Cargo.toml"
            | ".python-version"
            | ".nvmrc"
            | "Dockerfile"
    );

    let exploited_cve_pins = [
        (["urllib3==", "1.26.4"].concat(), "Upgrade urllib3 to >=2.2.2 immediately (active CVE proxy header exposure)."),
        (["urllib3==", "2.0.2"].concat(), "Upgrade urllib3 to >=2.2.2 immediately (active CVE exposure)."),
        (["aiohttp==", "3.8.4"].concat(), "Upgrade aiohttp to >=3.10.11 (active request smuggling / path traversal CVEs)."),
        (["cryptography==", "41.0.1"].concat(), "Upgrade cryptography to >=43.0.1 (active OpenSSL / memory advisories)."),
        (["\"next\": \"", "14.1.0\""].concat(), "Upgrade next to >=14.2.35 immediately (active middleware auth bypass CVE-2025-29927)."),
        (["\"next\": \"", "15.0.0\""].concat(), "Upgrade next to >=15.2.3 immediately (active middleware auth bypass CVE-2025-29927)."),
        (["\"react-server-dom-webpack\": \"", "19.0.0\""].concat(), "Upgrade react-server-dom-webpack to >=19.0.1 immediately (CISA KEV RCE)."),
        (["langchain==", "0.0.200"].concat(), "Upgrade langchain to >=0.3.x immediately (critical deserialization CVEs)."),
    ];
    let is_cve_manifest = matches!(
        fname,
        "pyproject.toml" | "package.json" | "requirements.txt" | "requirements-dev.txt" | "requirements-prod.txt" | "Cargo.toml"
    );

    if is_manifest {
        for (idx, line) in text.lines().enumerate() {
            let lineno = idx + 1;
            let lower = line.to_ascii_lowercase();
            if is_cve_manifest {
                for (pin_pattern, cve_fix) in &exploited_cve_pins {
                    if lower.contains(pin_pattern.as_str()) {
                        findings.push(GuardFinding {
                            rule_id: "SC-CVE-001".to_string(),
                            level: "error".to_string(),
                            file_path: rel.to_string(),
                            line: lineno,
                            message: format!("Actively exploited dependency pin detected ({pin_pattern})."),
                            remediation: (*cve_fix).to_string(),
                            estimated_monthly_savings_usd: None,
                        });
                        break;
                    }
                }
            }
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
            if fname == "pyproject.toml" {
                let toml_code = strip_toml_inline_comment(line);
                let toml_low = toml_code.to_ascii_lowercase();
                if let Some(pos) = toml_low.find("requires-python") {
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
                        }
                    }
                }
            }
            if fname.starts_with("requirements") && is_eol_python_requirements_line(&lower) {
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
            if (fname == ".python-version" && is_eol_python_version_file_line(line))
                || (fname == "Dockerfile" && contains_eol_python_prefix(&lower, "python:3"))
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
            if (fname == ".nvmrc" && matches!(line.trim(), "14" | "16" | "18" | "21"))
                || (fname == "Dockerfile" && contains_eol_node_ver(line))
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
        return;
    }

    let is_config_sec_target = is_dot_env_or_vars_file(fname)
        || fname.starts_with("Dockerfile.")
        || matches!(ext.as_str(), "dockerfile" | "tf" | "tfvars" | "hcl" | "yml" | "yaml");
    let is_shell_sec_target = matches!(ext.as_str(), "sh" | "bash" | "zsh");

    if is_config_sec_target {
        for (idx, line) in text.lines().enumerate() {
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

    if matches!(ext.as_str(), "py" | "js" | "mjs" | "ts" | "tsx" | "jsx" | "rs" | "go")
        || is_shell_sec_target
    {
        for (idx, line) in text.lines().enumerate() {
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
            let trimmed = line.trim_start();
            if trimmed.starts_with('#') || trimmed.starts_with("//") || is_shell_sec_target {
                continue;
            }
            if line.to_ascii_lowercase().contains(&legacy_mor_host) {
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
            if retired_models.iter().any(|m| line.contains(m)) {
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

fn collect_files_sorted(root: &Path) -> io::Result<Vec<PathBuf>> {
    let mut out = Vec::new();
    let mut stack: Vec<(PathBuf, usize)> = vec![(root.to_path_buf(), 0)];
    while let Some((current, depth)) = stack.pop() {
        if depth > MAX_SCAN_DEPTH {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("Directory nesting exceeds maximum scan depth ({MAX_SCAN_DEPTH}): {}", current.display()),
            ));
        }
        let mut entries: Vec<PathBuf> = Vec::new();
        for entry_res in fs::read_dir(&current)? {
            let entry = entry_res?;
            entries.push(entry.path());
        }
        entries.sort();
        for path in entries {
            let rel = match path.strip_prefix(root) {
                Ok(r) => r,
                Err(_) => continue,
            };
            if rel.components().any(|c| {
                matches!(c, Component::Normal(s) if s.to_str().map(|n| SKIP_DIRS.contains(&n)).unwrap_or(false))
            }) {
                continue;
            }
            let ft = fs::symlink_metadata(&path)?.file_type();
            if ft.is_symlink() {
                continue;
            }
            if ft.is_dir() {
                if depth + 1 > MAX_SCAN_DEPTH {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        format!("Directory nesting exceeds maximum scan depth ({MAX_SCAN_DEPTH}): {}", path.display()),
                    ));
                }
                stack.push((path, depth + 1));
            } else if ft.is_file() {
                out.push(path);
            }
        }
    }
    out.sort();
    Ok(out)
}

fn find_git_repo_and_dir(start_dir: &Path) -> Option<(PathBuf, PathBuf)> {
    let mut cur = start_dir.canonicalize().ok()?;
    loop {
        let dot_git = cur.join(".git");
        if dot_git.is_dir() {
            return Some((cur, dot_git));
        }
        if dot_git.is_file() {
            let txt = fs::read_to_string(&dot_git).ok()?;
            for line in txt.lines() {
                if let Some(rest) = line.strip_prefix("gitdir:") {
                    let raw_gd = rest.trim();
                    if raw_gd.is_empty() {
                        return None;
                    }
                    let gd_path = Path::new(raw_gd);
                    let resolved = if gd_path.is_absolute() {
                        gd_path.to_path_buf()
                    } else {
                        cur.join(gd_path).canonicalize().ok()?
                    };
                    return Some((cur, resolved));
                }
            }
            return None;
        }
        if !cur.pop() {
            return None;
        }
    }
}

fn matches_gitignore_pattern(
    raw_line: &str,
    repo_rel: &str,
    fname: &str,
    gi_dir_rel: &str,
) -> Option<bool> {
    let mut s = raw_line.trim();
    if s.is_empty() || s.starts_with('#') {
        return None;
    }
    let mut negated = false;
    if let Some(rest) = s.strip_prefix('!') {
        negated = true;
        s = rest.trim();
    }
    if s.is_empty() {
        return None;
    }
    let rooted = s.starts_with('/');
    let pat = s.trim_start_matches('/');
    let local_rel = if gi_dir_rel.is_empty() {
        repo_rel
    } else {
        repo_rel
            .strip_prefix(gi_dir_rel)
            .and_then(|r| r.strip_prefix('/'))?
    };
    let matched = if rooted {
        local_rel == pat
            || (pat == ".env*" && !local_rel.contains('/') && local_rel.starts_with(".env"))
            || (pat == ".env.*" && !local_rel.contains('/') && local_rel.starts_with(".env."))
            || (pat == ".dev.vars*" && !local_rel.contains('/') && local_rel.starts_with(".dev.vars"))
            || (pat == ".dev.vars.*" && !local_rel.contains('/') && local_rel.starts_with(".dev.vars."))
    } else {
        fname == pat
            || local_rel == pat
            || (pat == ".env*" && fname.starts_with(".env"))
            || (pat == "*.env" && fname.ends_with(".env"))
            || (pat == ".env.*" && fname.starts_with(".env."))
            || (pat == ".dev.vars*" && fname.starts_with(".dev.vars"))
            || (pat == ".dev.vars.*" && fname.starts_with(".dev.vars."))
    };
    if matched {
        Some(!negated)
    } else {
        None
    }
}

fn git_index_contains_path(index_path: &Path, repo_rel: &str) -> Option<bool> {
    let idx = fs::read(index_path).ok()?;
    if idx.len() < 32 || &idx[0..4] != b"DIRC" {
        return None;
    }
    let version = u32::from_be_bytes([idx[4], idx[5], idx[6], idx[7]]);
    if !matches!(version, 2 | 3) {
        return None;
    }
    let entry_count = u32::from_be_bytes([idx[8], idx[9], idx[10], idx[11]]) as usize;
    let target = repo_rel.as_bytes();
    let end_limit = idx.len().checked_sub(20)?;
    let mut offset = 12usize;
    for _ in 0..entry_count {
        if offset.checked_add(62)? > end_limit {
            return None;
        }
        let flags = u16::from_be_bytes([idx[offset + 60], idx[offset + 61]]);
        let hdr_len = if version >= 3 && (flags & 0x4000) != 0 { 64 } else { 62 };
        let name_start = offset.checked_add(hdr_len)?;
        if name_start >= end_limit {
            return None;
        }
        let nul_rel = idx[name_start..end_limit].iter().position(|b| *b == 0)?;
        let nul_pos = name_start + nul_rel;
        if &idx[name_start..nul_pos] == target {
            return Some(true);
        }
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
        if sig == b"link" {
            return None;
        }
        offset = offset.checked_add(8)?.checked_add(ext_sz)?;
        if offset > end_limit {
            return None;
        }
    }
    Some(false)
}

fn is_gitignored_local_env(root: &Path, rel: &str) -> bool {
    let fname = rel.rsplit('/').next().unwrap_or(rel);
    if matches!(
        fname,
        ".env.example"
            | ".env.sample"
            | ".env.template"
            | ".dev.vars.example"
            | ".dev.vars.sample"
            | ".dev.vars.template"
    ) {
        return false;
    }
    if !is_dot_env_or_vars_file(fname) {
        return false;
    }
    let (repo_root, gitdir) = match find_git_repo_and_dir(root) {
        Some(v) => v,
        None => return false,
    };
    let full_path = match root.join(rel).canonicalize() {
        Ok(p) => p,
        Err(_) => return false,
    };
    let repo_rel = match full_path.strip_prefix(&repo_root) {
        Ok(r) => rel_path_to_posix(r),
        Err(_) => return false,
    };
    let mut ignored = false;
    let segs: Vec<&str> = repo_rel.split('/').collect();
    let mut gi_dirs = vec![String::new()];
    let mut acc = Vec::new();
    for seg in &segs[..segs.len().saturating_sub(1)] {
        acc.push(*seg);
        gi_dirs.push(acc.join("/"));
    }
    for gd in gi_dirs {
        let gi_path = if gd.is_empty() {
            repo_root.join(".gitignore")
        } else {
            repo_root.join(&gd).join(".gitignore")
        };
        if !gi_path.is_file() {
            continue;
        }
        let raw_gi = match fs::read_to_string(&gi_path) {
            Ok(s) => s,
            Err(_) => return false,
        };
        for raw_line in raw_gi.lines() {
            if let Some(new_state) = matches_gitignore_pattern(raw_line, &repo_rel, fname, &gd) {
                ignored = new_state;
            }
        }
    }
    if !ignored {
        return false;
    }
    matches!(git_index_contains_path(&gitdir.join("index"), &repo_rel), Some(false))
}

/// Scan a directory tree or single file cleanly and return sorted findings.
pub fn scan_repository(target: &Path) -> io::Result<Vec<GuardFinding>> {
    if !target.exists() {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            format!("Guard target path does not exist: {}", target.display()),
        ));
    }
    let root = target.canonicalize()?;
    let mut findings = Vec::new();

    if root.is_file() {
        let rel = root.file_name().and_then(|s| s.to_str()).unwrap_or("target");
        let ext = root.extension().and_then(|s| s.to_str()).unwrap_or("");
        let raw_bytes = fs::read(&root)?;
        let text_single = String::from_utf8_lossy(&raw_bytes).into_owned();
        if matches!(rel, "wrangler.toml" | "wrangler.jsonc" | "wrangler.json") {
            check_wrangler_file(&root, rel, &raw_bytes, &mut findings);
            run_compiled_rules_on_file(&root, rel, &text_single, false, &mut findings);
        } else if matches!(ext, "yml" | "yaml") {
            let is_wf_yaml = matches!(rel, "action.yml" | "action.yaml")
                || (text_single.contains("runs-on:") && text_single.contains("steps:"))
                || (text_single.contains("on:") && text_single.contains("jobs:"));
            if is_wf_yaml {
                check_workflow_file(rel, &text_single, &mut findings);
                run_compiled_rules_on_file(&root, rel, &text_single, true, &mut findings);
            } else {
                check_manifest_or_code_file(&root, rel, &text_single, &mut findings);
                run_compiled_rules_on_file(&root, rel, &text_single, false, &mut findings);
            }
        } else {
            check_manifest_or_code_file(&root, rel, &text_single, &mut findings);
            run_compiled_rules_on_file(&root, rel, &text_single, false, &mut findings);
        }
    } else {
        let files = collect_files_sorted(&root)?;
        for path in files {
            let rel_path = match path.strip_prefix(&root) {
                Ok(r) => r,
                Err(_) => continue,
            };
            let rel = rel_path_to_posix(rel_path);
            if is_gitignored_local_env(&root, &rel) {
                continue;
            }
            let fname = path.file_name().and_then(|s| s.to_str()).unwrap_or("");
            let ext = path.extension().and_then(|s| s.to_str()).unwrap_or("");
            let is_wf = (rel.starts_with(".github/workflows/") && matches!(ext, "yml" | "yaml"))
                || matches!(rel.as_str(), "action.yml" | "action.yaml");
            if !is_scannable_file(&path, is_wf) {
                continue;
            }
            if matches!(fname, "wrangler.toml" | "wrangler.jsonc" | "wrangler.json") {
                let raw_bytes = fs::read(&path)?;
                let text = String::from_utf8_lossy(&raw_bytes).into_owned();
                check_wrangler_file(&path, &rel, &raw_bytes, &mut findings);
                run_compiled_rules_on_file(&path, &rel, &text, false, &mut findings);
            } else if is_wf {
                let text = read_scannable_text(&path)?;
                check_workflow_file(&rel, &text, &mut findings);
                run_compiled_rules_on_file(&path, &rel, &text, true, &mut findings);
            } else {
                let text = read_scannable_text(&path)?;
                check_manifest_or_code_file(&path, &rel, &text, &mut findings);
                run_compiled_rules_on_file(&path, &rel, &text, false, &mut findings);
            }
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
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                out.push_str(&format!("\\u{:04x}", c as u32));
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
    let cap_label = if summary.capped_at_100 { "capped at 100" } else { "uncapped" };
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
            summary.risk_score, summary.risk_grade, summary.error_count, summary.warning_count, summary.remediation_sla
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
    for f in findings {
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
    out.push_str("\n### Remediation Diff Guide\n\n```diff\n");
    for f in findings.iter().take(8) {
        out.push_str(&format!(
            "- [{}] {}:{}: {}\n+ Fix: {}\n",
            f.rule_id,
            f.file_path.replace(['\r', '\n'], " "),
            f.line,
            f.message.replace(['\r', '\n'], " "),
            f.remediation.replace(['\r', '\n'], " ")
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
        let cat = finding_category(&f.rule_id);
        items.push(format!(
            concat!(
                "    {{\n",
                "      \"category\": {},\n",
                "      \"estimated_monthly_savings_usd\": {},\n",
                "      \"file_path\": {},\n",
                "      \"level\": {},\n",
                "      \"line\": {},\n",
                "      \"message\": {},\n",
                "      \"points\": {},\n",
                "      \"remediation\": {},\n",
                "      \"rule_id\": {}\n",
                "    }}"
            ),
            json_escape(cat),
            savings,
            json_escape(&f.file_path),
            json_escape(&f.level),
            f.line,
            json_escape(&f.message),
            pts,
            json_escape(&f.remediation),
            json_escape(&f.rule_id),
        ));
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
            format!(
                concat!(
                    "        {{\n",
                    "          \"ruleId\": {},\n",
                    "          \"level\": {},\n",
                    "          \"message\": {{ \"text\": {} }},\n",
                    "          \"locations\": [\n",
                    "            {{\n",
                    "              \"physicalLocation\": {{\n",
                    "                \"artifactLocation\": {{ \"uri\": {} }},\n",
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
                json_escape(&encode_sarif_uri(&f.file_path)),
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

        let deep = "[".repeat(80) + &"]".repeat(80);
        assert!(JsonParser::new(&deep).parse_root().is_err());

        let _ = fs::remove_dir_all(&dir);
    }
}
