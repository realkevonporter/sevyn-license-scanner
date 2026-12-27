//! Sevyn License Scanner — first real increment.
//!
//! Compliance enforced by the build instead of by memory (docs/SPEC.md).
//! The scanner walks a tree and checks:
//!
//! - **LICENSE files**: classified by content markers (GPL/LGPL/AGPL, MIT,
//!   Apache-2.0, BSD, ISC, zlib, CC0, OFL, MPL, Unlicense, proprietary).
//! - **Cargo.toml / package.json**: declared `license` fields, parsed as
//!   SPDX-ish expressions (AND/OR/WITH, parentheses) and evaluated against
//!   the allowlist. `OR` passes if any branch is allowed (dual licensing);
//!   `AND` requires all branches allowed.
//! - **Asset provenance manifests** (`*.provenance.json` /
//!   `provenance.json`): every asset entry must name a source and an
//!   allowed license.
//! - **Binary blobs**: executable/library/font/media binaries with no
//!   provenance entry fail — a blob without provenance is exactly how a
//!   licensed SDK sneaks in.
//!
//! Policy (spec): allowlist MIT / Apache-2.0 / BSD / zlib / CC0 / OFL / ISC
//! / Unlicense / MPL-2.0, plus GPL family for Sevyn's own code.
//! Source-available-but-restricted fails. Unknown fails (named, so a human
//! can classify it deliberately — never silently passed).
//!
//! Honest limits: classification is marker-based, not legal advice; it does
//! not resolve transitive dependency trees from registries (it scans what
//! is in the tree: manifests + vendored code + assets), and SPDX parsing
//! covers the common expression grammar, not the full spec.

pub mod sweep;

use std::path::{Path, PathBuf};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LicenseClass {
    Gpl,
    Lgpl,
    Agpl,
    Mit,
    Apache2,
    Bsd,
    Isc,
    Zlib,
    Cc0,
    Ofl,
    Mpl2,
    Unlicense,
    Proprietary,
    Unknown,
}

impl LicenseClass {
    pub fn name(self) -> &'static str {
        match self {
            LicenseClass::Gpl => "GPL",
            LicenseClass::Lgpl => "LGPL",
            LicenseClass::Agpl => "AGPL",
            LicenseClass::Mit => "MIT",
            LicenseClass::Apache2 => "Apache-2.0",
            LicenseClass::Bsd => "BSD",
            LicenseClass::Isc => "ISC",
            LicenseClass::Zlib => "zlib",
            LicenseClass::Cc0 => "CC0-1.0",
            LicenseClass::Ofl => "OFL-1.1",
            LicenseClass::Mpl2 => "MPL-2.0",
            LicenseClass::Unlicense => "Unlicense",
            LicenseClass::Proprietary => "Proprietary",
            LicenseClass::Unknown => "Unknown",
        }
    }

    /// Allowed under Sevyn policy. GPL family allowed for Sevyn's own code
    /// (the stack is GPL); a GPL *dependency* in a shipped game is a
    /// deliberate decision the report surfaces, so it passes the scanner
    /// but is listed. Proprietary and Unknown never pass.
    pub fn allowed(self) -> bool {
        !matches!(self, LicenseClass::Proprietary | LicenseClass::Unknown)
    }
}

/// Classify license text by content markers. Order matters: LGPL/AGPL
/// texts contain "GNU GENERAL PUBLIC LICENSE" too.
pub fn classify_license_text(text: &str) -> LicenseClass {
    let t = text.to_ascii_uppercase();
    let has = |s: &str| t.contains(s);
    // GPL-3.0's own text mentions the Affero GPL in its preamble, so the
    // family is decided by the title block (first 120 chars), not by any
    // mention anywhere in the document.
    let title = &t[..t.len().min(120)];
    if title.contains("GNU AFFERO GENERAL PUBLIC LICENSE") {
        return LicenseClass::Agpl;
    }
    if title.contains("GNU LESSER GENERAL PUBLIC LICENSE")
        || title.contains("GNU LIBRARY GENERAL PUBLIC LICENSE")
    {
        return LicenseClass::Lgpl;
    }
    if has("GNU GENERAL PUBLIC LICENSE") {
        return LicenseClass::Gpl;
    }
    if has("APACHE LICENSE") && has("VERSION 2") {
        return LicenseClass::Apache2;
    }
    if has("MOZILLA PUBLIC LICENSE") {
        return LicenseClass::Mpl2;
    }
    if has("SIL OPEN FONT LICENSE") {
        return LicenseClass::Ofl;
    }
    if has("CC0") || has("CREATIVE COMMONS") && has("PUBLIC DOMAIN") {
        return LicenseClass::Cc0;
    }
    if has("THE UNLICENSE") || has("FREE AND UNENCUMBERED SOFTWARE RELEASED INTO THE PUBLIC DOMAIN")
    {
        return LicenseClass::Unlicense;
    }
    if has("PERMISSION TO USE, COPY, MODIFY, AND/OR DISTRIBUTE THIS SOFTWARE") && has("ISC") {
        return LicenseClass::Isc;
    }
    if has("ZLIB LICENSE") || has("THIS SOFTWARE IS PROVIDED 'AS-IS'") && has("JEAN-LOUP GAILLY") {
        return LicenseClass::Zlib;
    }
    if has("REDISTRIBUTION AND USE IN SOURCE AND BINARY FORMS") {
        return LicenseClass::Bsd;
    }
    if has("PERMISSION IS HEREBY GRANTED, FREE OF CHARGE") {
        return LicenseClass::Mit;
    }
    if has("ALL RIGHTS RESERVED")
        && (has("PROPRIETARY") || has("MAY NOT") || has("WITHOUT PRIOR WRITTEN"))
    {
        return LicenseClass::Proprietary;
    }
    LicenseClass::Unknown
}

/// Classify a single SPDX identifier.
pub fn classify_spdx_id(id: &str) -> LicenseClass {
    let id = id.trim().trim_end_matches('+');
    match id {
        "GPL-2.0" | "GPL-3.0" | "GPL-2.0-only" | "GPL-3.0-only" | "GPL-2.0-or-later"
        | "GPL-3.0-or-later" => LicenseClass::Gpl,
        "LGPL-2.1" | "LGPL-3.0" | "LGPL-2.1-only" | "LGPL-3.0-only" | "LGPL-2.1-or-later"
        | "LGPL-3.0-or-later" => LicenseClass::Lgpl,
        "AGPL-3.0" | "AGPL-3.0-only" | "AGPL-3.0-or-later" => LicenseClass::Agpl,
        "MIT" | "MIT-0" | "X11" => LicenseClass::Mit,
        "Apache-2.0" => LicenseClass::Apache2,
        "BSD-1-Clause" | "BSD-2-Clause" | "BSD-3-Clause" | "0BSD" => LicenseClass::Bsd,
        "ISC" => LicenseClass::Isc,
        "Zlib" => LicenseClass::Zlib,
        "CC0-1.0" => LicenseClass::Cc0,
        "OFL-1.1" => LicenseClass::Ofl,
        "MPL-2.0" => LicenseClass::Mpl2,
        "Unlicense" => LicenseClass::Unlicense,
        "LicenseRef-Proprietary" | "UNLICENSED" => LicenseClass::Proprietary,
        _ => LicenseClass::Unknown,
    }
}

/// Evaluate an SPDX expression against the allowlist.
/// Grammar: expr := or; or := and (OR and)*; and := atom (AND atom)*;
/// atom := '(' expr ')' | ID [WITH exception]. WITH exceptions (e.g.
/// Classpath) don't change allowlist status of the base license here.
pub fn spdx_allowed(expr: &str) -> Result<bool, String> {
    #[derive(Debug, Clone, PartialEq)]
    enum Tok {
        Id(String),
        And,
        Or,
        With,
        LParen,
        RParen,
    }
    let mut toks = Vec::new();
    let mut rest = expr;
    while !rest.trim().is_empty() {
        rest = rest.trim_start();
        if let Some(r) = rest.strip_prefix('(') {
            toks.push(Tok::LParen);
            rest = r;
        } else if let Some(r) = rest.strip_prefix(')') {
            toks.push(Tok::RParen);
            rest = r;
        } else {
            let end = rest
                .find(|c: char| c.is_whitespace() || c == '(' || c == ')')
                .unwrap_or(rest.len());
            let word = &rest[..end];
            match word {
                "AND" => toks.push(Tok::And),
                "OR" => toks.push(Tok::Or),
                "WITH" => toks.push(Tok::With),
                _ => toks.push(Tok::Id(word.to_string())),
            }
            rest = &rest[end..];
        }
    }
    struct P {
        toks: Vec<Tok>,
        pos: usize,
    }
    impl P {
        fn peek(&self) -> Option<&Tok> {
            self.toks.get(self.pos)
        }
        fn parse_or(&mut self) -> Result<bool, String> {
            let mut v = self.parse_and()?;
            while self.peek() == Some(&Tok::Or) {
                self.pos += 1;
                let rhs = self.parse_and()?;
                v = v || rhs;
            }
            Ok(v)
        }
        fn parse_and(&mut self) -> Result<bool, String> {
            let mut v = self.parse_atom()?;
            while self.peek() == Some(&Tok::And) {
                self.pos += 1;
                let rhs = self.parse_atom()?;
                v = v && rhs;
            }
            Ok(v)
        }
        fn parse_atom(&mut self) -> Result<bool, String> {
            match self.toks.get(self.pos).cloned() {
                Some(Tok::LParen) => {
                    self.pos += 1;
                    let v = self.parse_or()?;
                    if self.peek() != Some(&Tok::RParen) {
                        return Err("spdx: missing ')'".into());
                    }
                    self.pos += 1;
                    Ok(v)
                }
                Some(Tok::Id(id)) => {
                    self.pos += 1;
                    if self.peek() == Some(&Tok::With) {
                        self.pos += 1;
                        // Skip exception id.
                        if matches!(self.peek(), Some(Tok::Id(_))) {
                            self.pos += 1;
                        }
                    }
                    Ok(classify_spdx_id(&id).allowed())
                }
                other => Err(format!("spdx: unexpected token {other:?}")),
            }
        }
    }
    let mut p = P { toks, pos: 0 };
    let v = p.parse_or()?;
    if p.pos != p.toks.len() {
        return Err("spdx: trailing tokens".into());
    }
    Ok(v)
}

#[derive(Clone, Debug, Default)]
pub struct Finding {
    pub path: String,
    pub kind: String,
    pub detail: String,
    pub ok: bool,
}

#[derive(Clone, Debug, Default)]
pub struct ScanReport {
    pub root: String,
    pub findings: Vec<Finding>,
    pub files_scanned: usize,
}

impl ScanReport {
    pub fn violations(&self) -> Vec<&Finding> {
        self.findings.iter().filter(|f| !f.ok).collect()
    }
    pub fn clean(&self) -> bool {
        self.violations().is_empty()
    }
    pub fn to_text(&self) -> String {
        let mut s = format!(
            "license scan: {} ({} files)\n",
            self.root, self.files_scanned
        );
        for f in &self.findings {
            s.push_str(&format!(
                "  [{}] {} — {}: {}\n",
                if f.ok { "ok" } else { "FAIL" },
                f.path,
                f.kind,
                f.detail
            ));
        }
        let v = self.violations().len();
        if v == 0 {
            s.push_str("result: CLEAN\n");
        } else {
            s.push_str(&format!("result: {v} violation(s)\n"));
        }
        s
    }
}

const BLOB_EXTENSIONS: &[&str] = &[
    "so", "dll", "dylib", "a", "lib", "bin", "wasm", "ttf", "otf", "woff", "woff2", "png", "jpg",
    "jpeg", "webp", "mp3", "ogg", "opus", "wav", "mp4", "webm", "fbx", "blend",
];

fn is_license_file(name: &str) -> bool {
    let upper = name.to_ascii_uppercase();
    upper.starts_with("LICENSE")
        || upper.starts_with("LICENCE")
        || upper.starts_with("COPYING")
        || upper == "UNLICENSE"
}

/// Extract `"license": "..."` from package.json text (simple, declared).
fn package_json_license(text: &str) -> Option<String> {
    let idx = text.find("\"license\"")?;
    let rest = &text[idx + 9..];
    let colon = rest.find(':')?;
    let rest = rest[colon + 1..].trim_start();
    if let Some(stripped) = rest.strip_prefix('"') {
        let end = stripped.find('"')?;
        Some(stripped[..end].to_string())
    } else {
        None
    }
}

/// Extract `license = "..."` from Cargo.toml text.
fn cargo_toml_license(text: &str) -> Option<String> {
    for line in text.lines() {
        let line = line.trim();
        if let Some(rest) = line.strip_prefix("license") {
            let rest = rest.trim_start();
            if let Some(rest) = rest.strip_prefix('=') {
                let rest = rest.trim().trim_matches('"');
                return Some(rest.to_string());
            }
        }
    }
    None
}

/// Minimal provenance manifest parse: entries are objects with "path",
/// "source", "license" string fields. Returns (path, source, license).
fn parse_provenance(text: &str) -> Vec<(String, String, String)> {
    let mut entries = Vec::new();
    let mut current: (Option<String>, Option<String>, Option<String>) = (None, None, None);
    for line in text.lines() {
        for (key, slot) in [("\"path\"", 0), ("\"source\"", 1), ("\"license\"", 2)] {
            if let Some(idx) = line.find(key) {
                if let Some(colon) = line[idx..].find(':') {
                    let rest = line[idx + colon + 1..].trim();
                    if let Some(stripped) = rest.strip_prefix('"') {
                        if let Some(end) = stripped.find('"') {
                            let value = stripped[..end].to_string();
                            match slot {
                                0 => current.0 = Some(value),
                                1 => current.1 = Some(value),
                                _ => current.2 = Some(value),
                            }
                        }
                    }
                }
            }
        }
        if line.contains('}') {
            if let (Some(p), s, l) = (&current.0, &current.1, &current.2) {
                entries.push((
                    p.clone(),
                    s.clone().unwrap_or_default(),
                    l.clone().unwrap_or_default(),
                ));
            }
            current = (None, None, None);
        }
    }
    entries
}

/// Scan a directory tree.
pub fn scan(root: &Path) -> ScanReport {
    let mut report = ScanReport {
        root: root.display().to_string(),
        ..Default::default()
    };
    let mut files: Vec<PathBuf> = Vec::new();
    collect_files(root, &mut files);
    files.sort();
    report.files_scanned = files.len();

    // Provenance entries across the tree (paths relative to root).
    let mut provenanced: Vec<String> = Vec::new();
    for file in &files {
        let name = file.file_name().unwrap_or_default().to_string_lossy();
        if name.ends_with(".provenance.json") || name == "provenance.json" {
            if let Ok(text) = std::fs::read_to_string(file) {
                for (path, source, license) in parse_provenance(&text) {
                    let rel = relative(root, file);
                    let ok = !source.is_empty() && spdx_allowed(&license).unwrap_or(false);
                    report.findings.push(Finding {
                        path: format!("{rel} -> {path}"),
                        kind: "asset provenance".into(),
                        detail: if ok {
                            format!("{license} from {source}")
                        } else if source.is_empty() {
                            "missing source".into()
                        } else {
                            format!("license '{license}' not on allowlist")
                        },
                        ok,
                    });
                    if ok {
                        provenanced.push(path);
                    }
                }
            }
        }
    }

    for file in &files {
        let rel = relative(root, file);
        let name = file
            .file_name()
            .unwrap_or_default()
            .to_string_lossy()
            .to_string();
        if is_license_file(&name) {
            if let Ok(text) = std::fs::read_to_string(file) {
                let class = classify_license_text(&text);
                report.findings.push(Finding {
                    path: rel.clone(),
                    kind: "license file".into(),
                    detail: class.name().into(),
                    ok: class.allowed(),
                });
            }
            continue;
        }
        if name == "Cargo.toml" || name == "package.json" {
            if let Ok(text) = std::fs::read_to_string(file) {
                let declared = if name == "Cargo.toml" {
                    cargo_toml_license(&text)
                } else {
                    package_json_license(&text)
                };
                match declared {
                    Some(expr) => {
                        let ok = spdx_allowed(&expr).unwrap_or(false);
                        report.findings.push(Finding {
                            path: rel.clone(),
                            kind: "declared license".into(),
                            detail: expr,
                            ok,
                        });
                    }
                    None => {
                        // Workspace roots / private packages may omit it;
                        // flag only publishable-looking manifests.
                        if text.contains("[package]") || text.contains("\"name\"") {
                            report.findings.push(Finding {
                                path: rel.clone(),
                                kind: "declared license".into(),
                                detail: "no license declared".into(),
                                ok: false,
                            });
                        }
                    }
                }
            }
            continue;
        }
        // Binary blobs need provenance.
        let ext = file
            .extension()
            .map(|e| e.to_string_lossy().to_ascii_lowercase())
            .unwrap_or_default();
        if BLOB_EXTENSIONS.contains(&ext.as_str()) {
            let covered = provenanced
                .iter()
                .any(|p| rel == *p || rel.ends_with(&format!("/{p}")) || p.ends_with(&rel));
            report.findings.push(Finding {
                path: rel.clone(),
                kind: "binary blob".into(),
                detail: if covered {
                    "provenance on file".into()
                } else {
                    "no provenance entry".into()
                },
                ok: covered,
            });
        }
    }
    report
}

fn relative(root: &Path, file: &Path) -> String {
    file.strip_prefix(root)
        .unwrap_or(file)
        .display()
        .to_string()
}

fn collect_files(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let name = entry.file_name().to_string_lossy().to_string();
        if path.is_dir() {
            if matches!(
                name.as_str(),
                ".git" | "target" | "node_modules" | ".next" | "dist" | ".expo"
            ) {
                continue;
            }
            collect_files(&path, out);
        } else {
            out.push(path);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn classify_known_texts() {
        assert_eq!(
            classify_license_text("GNU GENERAL PUBLIC LICENSE\nVersion 3, 29 June 2007"),
            LicenseClass::Gpl
        );
        assert_eq!(
            classify_license_text("GNU LESSER GENERAL PUBLIC LICENSE\nVersion 3"),
            LicenseClass::Lgpl
        );
        // GPL-3.0 mentions AGPL in its preamble — must still classify GPL.
        assert_eq!(
            classify_license_text(
                "                    GNU GENERAL PUBLIC LICENSE\n                       Version 3, 29 June 2007\n\n Copyright (C) 2007 Free Software Foundation\n ...the GNU Affero General Public License...\n"
            ),
            LicenseClass::Gpl
        );
        assert_eq!(
            classify_license_text(
                "MIT License\nPermission is hereby granted, free of charge, to any person"
            ),
            LicenseClass::Mit
        );
        assert_eq!(
            classify_license_text("Apache License\nVersion 2.0, January 2004"),
            LicenseClass::Apache2
        );
        assert_eq!(
            classify_license_text("Redistribution and use in source and binary forms"),
            LicenseClass::Bsd
        );
        assert_eq!(
            classify_license_text("SIL OPEN FONT LICENSE Version 1.1"),
            LicenseClass::Ofl
        );
        assert_eq!(
            classify_license_text(
                "PROPRIETARY. All rights reserved. You may not copy this software."
            ),
            LicenseClass::Proprietary
        );
        assert_eq!(
            classify_license_text("some random text with no license"),
            LicenseClass::Unknown
        );
    }

    #[test]
    fn spdx_expressions() {
        assert!(spdx_allowed("MIT").unwrap());
        assert!(spdx_allowed("MIT OR Apache-2.0").unwrap());
        assert!(spdx_allowed("(MIT OR Apache-2.0) AND Zlib").unwrap());
        assert!(spdx_allowed("GPL-3.0-or-later").unwrap());
        assert!(!spdx_allowed("LicenseRef-Proprietary").unwrap());
        // Dual license with one open branch passes (choose the open one).
        assert!(spdx_allowed("MIT OR LicenseRef-Proprietary").unwrap());
        // AND with a proprietary part fails.
        assert!(!spdx_allowed("MIT AND LicenseRef-Proprietary").unwrap());
        // Unknown ids fail closed.
        assert!(!spdx_allowed("SomeMadeUpLicense-1.0").unwrap());
        assert!(spdx_allowed("Apache-2.0 WITH LLVM-exception").unwrap());
        assert!(spdx_allowed("MIT AND").is_err());
    }

    fn temp_tree(name: &str) -> PathBuf {
        let dir =
            std::env::temp_dir().join(format!("sevyn-license-test-{}-{name}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn seeded_violations_each_fail_named() {
        // 1. Non-open asset in provenance.
        let dir = temp_tree("asset");
        fs::write(
            dir.join("assets.provenance.json"),
            r#"[{"path": "hero.png", "source": "stock-site", "license": "LicenseRef-Proprietary"}]"#,
        )
        .unwrap();
        fs::write(dir.join("hero.png"), b"png").unwrap();
        let report = scan(&dir);
        assert!(!report.clean());
        assert!(report
            .violations()
            .iter()
            .any(|f| f.detail.contains("not on allowlist")));

        // 2. Restricted-license crate.
        let dir = temp_tree("crate");
        fs::write(
            dir.join("Cargo.toml"),
            "[package]\nname = \"x\"\nlicense = \"LicenseRef-Proprietary\"\n",
        )
        .unwrap();
        let report = scan(&dir);
        assert!(!report.clean());

        // 3. Binary blob without provenance.
        let dir = temp_tree("blob");
        fs::write(dir.join("mystery.so"), b"\x7fELF").unwrap();
        let report = scan(&dir);
        assert!(!report.clean());
        assert!(report
            .violations()
            .iter()
            .any(|f| f.path.contains("mystery.so")));

        // 4. Unknown license file fails closed.
        let dir = temp_tree("unknown");
        fs::write(dir.join("LICENSE"), "Do whatever, but pay us.").unwrap();
        assert!(!scan(&dir).clean());
    }

    #[test]
    fn clean_tree_passes() {
        let dir = temp_tree("clean");
        fs::write(
            dir.join("LICENSE"),
            "GNU GENERAL PUBLIC LICENSE\nVersion 3, 29 June 2007",
        )
        .unwrap();
        fs::write(
            dir.join("Cargo.toml"),
            "[package]\nname = \"x\"\nlicense = \"GPL-3.0-or-later\"\n",
        )
        .unwrap();
        fs::write(
            dir.join("package.json"),
            r#"{"name": "x", "license": "MIT"}"#,
        )
        .unwrap();
        fs::write(
            dir.join("assets.provenance.json"),
            r#"[{"path": "tree.png", "source": "polyhaven-cc0", "license": "CC0-1.0"}]"#,
        )
        .unwrap();
        fs::write(dir.join("tree.png"), b"png").unwrap();
        let report = scan(&dir);
        assert!(report.clean(), "{}", report.to_text());
    }
}
