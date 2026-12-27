//! CLI: sevyn-license-scanner <path> [<path>...]
//! Exit 0 = clean, 1 = violations, 2 = usage error.
use std::path::Path;
use std::process::ExitCode;

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.is_empty() {
        eprintln!("usage: sevyn-license-scanner <path> [<path>...]");
        return ExitCode::from(2);
    }
    let mut all_clean = true;
    for arg in &args {
        let report = sevyn_license_scanner::scan(Path::new(arg));
        print!("{}", report.to_text());
        if !report.clean() {
            all_clean = false;
        }
    }
    if all_clean {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(1)
    }
}
