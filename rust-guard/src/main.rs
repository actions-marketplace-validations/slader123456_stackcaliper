use std::env;
use std::fs;
use std::io::{self, IsTerminal, Write};
use std::path::{Component, Path, PathBuf};
use std::process;

use stackcaliper_guard::{
    compute_risk_summary, finding_points, findings_to_json, findings_to_markdown, findings_to_sarif,
    scan_repository, SCRIPT_VERSION,
};

fn sanitize_log_field(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for ch in text.chars() {
        let code = ch as u32;
        if ch == '\n' {
            out.push_str("\\n");
        } else if ch == '\r' {
            out.push_str("\\r");
        } else if code < 0x20 || code == 0x7F {
            out.push_str(&format!("\\x{code:02x}"));
        } else {
            out.push(ch);
        }
    }
    out
}

fn escape_gha_property(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for ch in text.chars() {
        let code = ch as u32;
        match ch {
            '%' => out.push_str("%25"),
            '\r' => out.push_str("%0D"),
            '\n' => out.push_str("%0A"),
            ':' => out.push_str("%3A"),
            ',' => out.push_str("%2C"),
            _ if code < 0x20 || code == 0x7F => out.push_str(&format!("%{code:02X}")),
            _ => out.push(ch),
        }
    }
    out
}

fn escape_gha_data(text: &str) -> String {
    text.replace('%', "%25")
        .replace('\r', "%0D")
        .replace('\n', "%0A")
}

fn clean_gh_output_value(val: &str) -> String {
    val.chars()
        .filter(|c| !matches!(*c, '\r' | '\n' | '\0'))
        .collect()
}

fn write_summary_markdown_safe(md_path: &Path, md: &str) -> io::Result<()> {
    let raw = md_path.to_string_lossy();
    if raw.chars().any(|c| matches!(c, '\0' | '\r' | '\n')) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Invalid control character in --summary-markdown path",
        ));
    }
    let mut cur = PathBuf::new();
    for comp in md_path.components() {
        cur.push(comp.as_os_str());
        if matches!(comp, Component::Normal(_)) {
            if let Ok(meta) = fs::symlink_metadata(&cur) {
                if meta.file_type().is_symlink() {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        format!("Refusing to follow symbolic link for --summary-markdown: {}", cur.display()),
                    ));
                }
            }
        }
    }
    if fs::read_to_string(md_path).ok().as_deref() == Some(md) {
        return Ok(());
    }
    if let Some(parent) = md_path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }
    let mut opts = fs::OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(0o400000); // O_NOFOLLOW on Linux (checked via symlink_metadata above too)
    }
    let mut fh = opts.open(md_path)?;
    fh.write_all(md.as_bytes())
}

fn print_help() {
    println!(
        "stackcaliper-guard {SCRIPT_VERSION}\nUsage: stackcaliper-guard <target-path> [--format text|json|sarif] [--strict] [--summary-markdown <path>] [--version]"
    );
}

fn main() {
    let args: Vec<String> = env::args().skip(1).collect();
    if args.iter().any(|a| a == "-h" || a == "--help") {
        print_help();
        return;
    }
    if args.iter().any(|a| a == "-V" || a == "--version") {
        println!("stackcaliper-guard {SCRIPT_VERSION}");
        return;
    }

    let mut target: Option<String> = None;
    let mut format = String::from("text");
    let mut summary_md: Option<PathBuf> = None;
    let mut strict = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--strict" => strict = true,
            "--format" => {
                i += 1;
                if i >= args.len() {
                    eprintln!("[ERROR] --format requires one of: text, json, sarif");
                    process::exit(2);
                }
                format = args[i].clone();
            }
            val if val.starts_with("--format=") => {
                format = val.trim_start_matches("--format=").to_string();
            }
            "--summary-markdown" => {
                i += 1;
                if i >= args.len() {
                    eprintln!("[ERROR] --summary-markdown requires a file path");
                    process::exit(2);
                }
                summary_md = Some(PathBuf::from(&args[i]));
            }
            val if val.starts_with("--summary-markdown=") => {
                summary_md = Some(PathBuf::from(val.trim_start_matches("--summary-markdown=")));
            }
            val if val.starts_with('-') => {
                eprintln!("[ERROR] Unknown flag: {val}");
                process::exit(2);
            }
            val => {
                if target.is_none() {
                    target = Some(val.to_string());
                } else {
                    eprintln!("[ERROR] Unexpected positional argument: {val}");
                    process::exit(2);
                }
            }
        }
        i += 1;
    }

    if !matches!(format.as_str(), "text" | "json" | "sarif") {
        eprintln!("[ERROR] Invalid format '{format}'. Expected text, json, or sarif.");
        process::exit(2);
    }

    let target_path = PathBuf::from(target.unwrap_or_else(|| ".".to_string()));
    let findings = match scan_repository(&target_path) {
        Ok(list) => list,
        Err(err) => {
            eprintln!("[ERROR] {err}");
            process::exit(2);
        }
    };

    if let Some(md_path) = summary_md {
        let md = findings_to_markdown(&findings);
        if let Err(err) = write_summary_markdown_safe(&md_path, &md) {
            eprintln!("[ERROR] Failed writing Markdown summary to {}: {err}", md_path.display());
            process::exit(2);
        }
    }

    let summary = compute_risk_summary(&findings);
    if let Ok(gh_out) = env::var("GITHUB_OUTPUT") {
        if !gh_out.trim().is_empty() {
            if let Ok(mut fh) = fs::OpenOptions::new().create(true).append(true).open(&gh_out) {
                let _ = write!(
                    fh,
                    "count={}\nrisk_score={}\nraw_risk_score={}\nrisk_grade={}\nremediation_sla={}\nactive_rules_checked={}\n",
                    summary.count,
                    summary.risk_score,
                    summary.raw_score,
                    clean_gh_output_value(summary.risk_grade),
                    clean_gh_output_value(summary.remediation_sla),
                    summary.active_rules_checked
                );
            }
        }
    }
    match format.as_str() {
        "sarif" => println!("{}", findings_to_sarif(&findings)),
        "json" => println!("{}", findings_to_json(&findings)),
        _ => {
            let in_gha = env::var("GITHUB_ACTIONS").ok().as_deref() == Some("true");
            let use_color = std::io::stdout().is_terminal()
                || in_gha
                || env::var("FORCE_COLOR").ok().as_deref() == Some("1");
            let (c_red, c_yel, c_grn, c_rst) = if use_color {
                ("\x1b[31;1m", "\x1b[33;1m", "\x1b[32;1m", "\x1b[0m")
            } else {
                ("", "", "", "")
            };
            if findings.is_empty() {
                println!(
                    "{c_grn}[PASS]{c_rst} StackCaliper Guard checked {} rules and found 0 issues. Risk Score: {}/100 (Raw: {}, Grade {}) | SLA: {}",
                    summary.active_rules_checked,
                    summary.risk_score,
                    summary.raw_score,
                    summary.risk_grade,
                    summary.remediation_sla
                );
            } else {
                for f in &findings {
                    let pts = finding_points(&f.level);
                    let col = if f.level == "error" { c_red } else { c_yel };
                    println!(
                        "{col}[{} +{}pts]{c_rst} {}:{} ({}) {} | Fix: {}",
                        f.level.to_ascii_uppercase(),
                        pts,
                        sanitize_log_field(&f.file_path),
                        f.line,
                        sanitize_log_field(&f.rule_id),
                        sanitize_log_field(&f.message),
                        sanitize_log_field(&f.remediation)
                    );
                    if in_gha {
                        let kind = if f.level == "error" { "error" } else { "warning" };
                        println!(
                            "::{kind} file={},line={},title={}::{}",
                            escape_gha_property(&f.file_path),
                            f.line.max(1),
                            escape_gha_property(&format!("{} (+{}pts)", f.rule_id, pts)),
                            escape_gha_data(&format!("{} | Fix: {}", f.message, f.remediation))
                        );
                    }
                }
                let s_col = if summary.error_count > 0 { c_red } else { c_yel };
                println!(
                    "{s_col}Summary:{c_rst} {} findings across {} rules | Risk Score: {}/100 (Raw: {}, Grade {}) | Formula: {} | Remediation SLA: {}",
                    summary.count,
                    summary.active_rules_checked,
                    summary.risk_score,
                    summary.raw_score,
                    summary.risk_grade,
                    summary.formula,
                    summary.remediation_sla
                );
            }
        }
    }

    if strict && !findings.is_empty() {
        process::exit(1);
    }
}
