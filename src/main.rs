mod counts;
mod detectors;
mod report;
mod walk;

use counts::Counts;
use detectors::{redact, RedactOptions, Redactor, Mode};
use report::{FileReport, Report};
use std::fs;
use std::io::{self, Read};
use std::path::PathBuf;
use walk::{is_binary, read_text, walk_files};

#[derive(Default)]
struct Args {
    path: Option<String>,
    in_place: bool,
    output: Option<String>,
    report: Option<String>,
    json: bool,
    backup: bool,
    help: bool,
    pseudonymize: bool,
    mode: Option<String>,
    salt: Option<String>,
    allow: Option<String>,
    exclude: Vec<String>,
}

fn parse_args() -> Args {
    let mut a = Args::default();
    let raw: Vec<String> = std::env::args().collect();
    let mut i = 1;
    while i < raw.len() {
        let t = raw[i].clone();
        match t.as_str() {
            "-h" | "--help" => a.help = true,
            "-i" | "--in-place" => a.in_place = true,
            "--backup" => a.backup = true,
            "--pseudonymize" => a.pseudonymize = true,
            "-o" | "--output" => { i += 1; if i < raw.len() { a.output = Some(raw[i].clone()); } }
            "-r" | "--report" => { i += 1; if i < raw.len() { a.report = Some(raw[i].clone()); } }
            "--json" => a.json = true,
            "--mode" => { i += 1; if i < raw.len() { a.mode = Some(raw[i].clone()); } }
            "--salt" => { i += 1; if i < raw.len() { a.salt = Some(raw[i].clone()); } }
            "--allow" => { i += 1; if i < raw.len() { a.allow = Some(raw[i].clone()); } }
            "--exclude" => { i += 1; if i < raw.len() { a.exclude.push(raw[i].clone()); } }
            _ => {
                if a.path.is_none() && !t.starts_with('-') {
                    a.path = Some(t);
                }
            }
        }
        i += 1;
    }
    if a.in_place { a.backup = true; }
    a
}

fn print_help() {
    println!("log-scrub - local-first privacy redactor for logs and support bundles");
    println!();
    println!("USAGE:");
    println!("  log-scrub <path> [--in-place] [--output <path>] [--report <json path>] [--json]");
    println!("  log-scrub -            # read stdin, write stdout");
    println!();
    println!("OPTIONS:");
    println!("  -i, --in-place     Overwrite input file(s) (creates .bak backup)");
    println!("  -o, --output PATH  Write redacted output to file/dir");
    println!("  -r, --report PATH  Write JSON report to file");
    println!("  --json             Print JSON report to stdout");
    println!("  --pseudonymize     Use stable pseudonyms (EMAIL_a1b2c3) instead of placeholders");
    println!("  --mode MODE        redact (default) or pseudo");
    println!("  --salt STR         Salt for pseudonymization (default log-scrub)");
    println!("  --allow FILE       File with allowlist values/domains (one per line)");
    println!("  --exclude GLOB     Skip files matching glob");
    println!("  -h, --help         Show this help");
}

fn make_opts(args: &Args) -> RedactOptions {
    let mode = if args.pseudonymize || args.mode.as_deref() == Some("pseudo") {
        Mode::Pseudo
    } else {
        Mode::Redact
    };
    let salt = args.salt.clone().unwrap_or_else(|| "log-scrub".to_string());
    let mut allow = Vec::new();
    if let Some(f) = &args.allow {
        if let Ok(content) = std::fs::read_to_string(f) {
            for line in content.lines() {
                let t = line.trim();
                if t.is_empty() || t.starts_with('#') { continue; }
                allow.push(t.to_string());
            }
        }
    }
    RedactOptions { mode, salt, allow }
}

fn glob_match(pattern: &str, path: &std::path::Path) -> bool {
    let name = path.file_name().map(|n| n.to_string_lossy().to_string()).unwrap_or_default();
    let target = if pattern.contains('/') || pattern.contains('\\') {
        path.to_string_lossy().to_string()
    } else {
        name
    };
    // simple glob with * and ?
    let mut pi = 0;
    let p: Vec<char> = pattern.chars().collect();
    let t: Vec<char> = target.chars().collect();
    // dynamic programming
    let mut dp = vec![vec![false; t.len()+1]; p.len()+1];
    dp[0][0] = true;
    for i in 1..=p.len() {
        if p[i-1] == '*' { dp[i][0] = dp[i-1][0]; }
    }
    for i in 1..=p.len() {
        for j in 1..=t.len() {
            if p[i-1] == '*' {
                dp[i][j] = dp[i-1][j] || dp[i][j-1];
            } else if p[i-1] == '?' || p[i-1] == t[j-1] {
                dp[i][j] = dp[i-1][j-1];
            }
        }
    }
    dp[p.len()][t.len()]
}

fn process_text(content: &str, redactor: &mut Redactor) -> (String, Counts, usize) {
    let (redacted, counts) = redactor.redact(content);
    let mut changed = 0usize;
    let orig_lines: Vec<&str> = content.split('\n').collect();
    let new_lines: Vec<&str> = redacted.split('\n').collect();
    for (a, b) in orig_lines.iter().zip(new_lines.iter()) {
        if a != b { changed += 1; }
    }
    (redacted, counts, changed)
}

fn main() {
    let args = parse_args();
    if args.help {
        print_help();
        return;
    }

    let mut opts = make_opts(&args);
    // redactor created per run; but need mutable. We'll create here.
    // For stdin, create redactor
    if args.path.as_deref() == Some("-") || args.path.is_none() {
        let mut input = String::new();
        let _ = io::stdin().read_to_string(&mut input);
        let mut redactor = Redactor::new(opts);
        let (redacted, counts, changed) = process_text(&input, &mut redactor);
        let mut rep = Report::default();
        let mut fr = FileReport::default();
        fr.path = "<stdin>".to_string();
        fr.lines_changed = changed;
        fr.counts = counts;
        rep.add_file(fr);
        if args.json { println!("{}", rep.to_json()); } else { print!("{}", redacted); }
        if let Some(rpath) = &args.report { let _ = fs::write(rpath, rep.to_json()); }
        return;
    }

    let path = PathBuf::from(args.path.clone().unwrap());

    if path.is_file() {
        let content = match read_text(&path) {
            Some(c) => c,
            None => { eprintln!("skip binary or unreadable: {}", path.display()); return; }
        };
        let mut redactor = Redactor::new(opts);
        let (redacted, counts, changed) = process_text(&content, &mut redactor);
        let mut rep = Report::default();
        let mut fr = FileReport::default();
        fr.path = path.display().to_string();
        fr.lines_changed = changed;
        fr.counts = counts;
        rep.add_file(fr);

        if args.in_place {
            if args.backup {
                let bak = format!("{}.bak", path.display());
                let _ = fs::copy(&path, &bak);
            }
            let _ = fs::write(&path, &redacted);
        } else if let Some(out) = &args.output {
            let outp = PathBuf::from(out);
            if let Some(parent) = outp.parent() { let _ = fs::create_dir_all(parent); }
            let _ = fs::write(&outp, &redacted);
        } else {
            if args.json { println!("{}", rep.to_json()); } else { print!("{}", redacted); }
        }

        if args.json && (args.in_place || args.output.is_some()) { println!("{}", rep.to_json()); }
        if let Some(rpath) = &args.report { let _ = fs::write(rpath, rep.to_json()); }
        return;
    }

    if !path.is_dir() {
        eprintln!("path not found: {}", path.display());
        return;
    }

    let mut files = walk_files(&path);
    // exclude filter
    files.retain(|f| !args.exclude.iter().any(|pat| glob_match(pat, f)));

    let mut rep = Report::default();
    let out_root = args.output.as_ref().map(PathBuf::from);
    let mut redactor = Redactor::new(opts);

    for f in &files {
        let content = match read_text(f) {
            Some(c) => c,
            None => continue,
        };
        let (redacted, counts, changed) = process_text(&content, &mut redactor);
        let mut fr = FileReport::default();
        fr.path = f.display().to_string();
        fr.lines_changed = changed;
        fr.counts = counts;
        rep.add_file(fr);

        if args.in_place {
            if args.backup {
                let bak = format!("{}.bak", f.display());
                let _ = fs::copy(f, &bak);
            }
            let _ = fs::write(f, &redacted);
        } else if let Some(root) = &out_root {
            let rel = f.strip_prefix(&path).unwrap_or(f);
            let dest = root.join(rel);
            if let Some(parent) = dest.parent() { let _ = fs::create_dir_all(parent); }
            let _ = fs::write(&dest, &redacted);
        }
    }

    if args.json { println!("{}", rep.to_json()); }
    if let Some(rpath) = &args.report { let _ = fs::write(rpath, rep.to_json()); }

    if !args.in_place && args.output.is_none() && !args.json {
        eprintln!("directory mode requires --in-place or --output <dir>");
    }
}

#[allow(dead_code)]
fn _use_redact(r: &str) { let _ = redact(r); }
#[allow(dead_code)]
fn _use_is_binary(b: &[u8]) -> bool { is_binary(b) }