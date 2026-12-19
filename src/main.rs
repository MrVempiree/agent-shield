use agent_shield::{audit_tools, check_args, check_output, gate_tripped, json, load_tools, render_json, render_text, simulate, Finding, Severity, DEFAULT_SIM_OUTPUT};
use std::process::ExitCode;

const HELP: &str = "\
agent-shield (Rust edition) — AI agent / MCP tool-abuse tester

USAGE:
  agent-shield audit <tools.json> [--json] [--fail-on <level>]
  agent-shield check-args <calls.json> [--json] [--fail-on <level>]
  agent-shield check-output <output.txt> [--json] [--fail-on <level>]
  agent-shield simulate [--mode guarded|vulnerable] [--output-file <file>]

OPTIONS:
  --json            JSON output
  --fail-on <level> critical|high|medium|low|info|never (default high)
  -h, --help        This help

Exit codes: 0 = clean at threshold, 1 = gate tripped, 2 = usage/IO/parse error.
Authorised use only: audit agents/tools you own or have permission to test.";

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.is_empty() || args[0] == "-h" || args[0] == "--help" {
        println!("{}", HELP);
        return if args.is_empty() { ExitCode::from(2) } else { ExitCode::from(0) };
    }
    let cmd = args[0].as_str();
    let mut json_out = false;
    let mut fail_on: Option<Severity> = Some(Severity::High);
    let mut mode = "guarded".to_string();
    let mut output_file: Option<String> = None;
    let mut positional: Vec<String> = Vec::new();
    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--json" => json_out = true,
            "--fail-on" => {
                i += 1;
                match args.get(i).map(|s| Severity::parse(s)) {
                    Some(Some(v)) => fail_on = v,
                    _ => { eprintln!("error: --fail-on must be critical|high|medium|low|info|never"); return ExitCode::from(2); }
                }
            }
            "--mode" => {
                i += 1;
                match args.get(i).map(|s| s.as_str()) {
                    Some("guarded") => mode = "guarded".into(),
                    Some("vulnerable") => mode = "vulnerable".into(),
                    _ => { eprintln!("error: --mode must be guarded|vulnerable"); return ExitCode::from(2); }
                }
            }
            "--output-file" => {
                i += 1;
                output_file = args.get(i).cloned();
                if output_file.is_none() { eprintln!("error: --output-file needs a value"); return ExitCode::from(2); }
            }
            other if other.starts_with('-') => { eprintln!("error: unknown argument '{}'\n\n{}", other, HELP); return ExitCode::from(2); }
            other => positional.push(other.to_string()),
        }
        i += 1;
    }

    let findings: Vec<Finding> = match cmd {
        "audit" | "check-args" | "check-output" => {
            let path = match positional.first() {
                Some(p) => p.clone(),
                None => { eprintln!("error: {} needs a file argument\n\n{}", cmd, HELP); return ExitCode::from(2); }
            };
            let text = match std::fs::read_to_string(&path) {
                Ok(t) => t,
                Err(e) => { eprintln!("error: cannot read {}: {}", path, e); return ExitCode::from(2); }
            };
            if cmd == "check-output" {
                check_output(&text)
            } else {
                let doc = match json::parse(&text) {
                    Ok(d) => d,
                    Err(e) => { eprintln!("error: invalid JSON in {}: {}", path, e); return ExitCode::from(2); }
                };
                if cmd == "audit" { audit_tools(&load_tools(&doc)) } else { check_args(&doc) }
            }
        }
        "simulate" => {
            let text = match &output_file {
                Some(path) => match std::fs::read_to_string(path) {
                    Ok(t) => t,
                    Err(e) => { eprintln!("error: cannot read {}: {}", path, e); return ExitCode::from(2); }
                },
                None => DEFAULT_SIM_OUTPUT.to_string(),
            };
            simulate(&mode, &text)
        }
        other => { eprintln!("error: unknown subcommand '{}'\n\n{}", other, HELP); return ExitCode::from(2); }
    };

    let mut findings = findings;
    findings.sort_by(|a, b| b.severity.cmp(&a.severity).then(a.id.cmp(b.id)));
    if json_out { println!("{}", render_json(&findings)); } else { print!("{}", render_text(&findings)); }
    if gate_tripped(&findings, fail_on) { ExitCode::from(1) } else { ExitCode::from(0) }
}
