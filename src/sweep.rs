//! Round 2: broader sweep — dependency inventories from lockfiles and
//! manifests across ecosystems, SPDX header scanning, policy profiles,
//! NOTICE generation, and a CycloneDX-flavoured SBOM.
//!
//! Round 1 scanned what is *in* the tree. Round 2 inventories what the
//! tree *depends on*: Cargo.lock, package.json dependencies, go.mod,
//! requirements.txt. A dependency with no declared license is a finding,
//! not a pass. Policy profiles make the GPL question explicit: Sevyn's
//! own GPL code is fine (`OwnCode`), a GPL dependency inside a shipped
//! closed game is a decision (`ShipGame` flags it), AGPL/proprietary/
//! unknown fail everywhere.

use crate::{classify_spdx_id, spdx_allowed, LicenseClass};
use std::path::Path;

#[derive(Clone, Debug, PartialEq)]
pub struct Dependency {
    pub name: String,
    pub version: String,
    pub ecosystem: String,
    /// Declared SPDX expression if the manifest carries one.
    pub license: Option<String>,
}

/// Parse Cargo.lock `[[package]]` entries (name/version; license is not in
/// the lockfile, so it stays None = must be resolved from the registry
/// metadata the build records — named, not assumed).
pub fn parse_cargo_lock(text: &str) -> Vec<Dependency> {
    let mut deps = Vec::new();
    let mut current: Option<Dependency> = None;
    for line in text.lines() {
        let line = line.trim();
        if line == "[[package]]" {
            if let Some(d) = current.take() {
                deps.push(d);
            }
            current = Some(Dependency {
                name: String::new(),
                version: String::new(),
                ecosystem: "cargo".into(),
                license: None,
            });
        } else if let Some(d) = current.as_mut() {
            if let Some(v) = line.strip_prefix("name = ") {
                d.name = v.trim_matches('"').to_string();
            } else if let Some(v) = line.strip_prefix("version = ") {
                d.version = v.trim_matches('"').to_string();
            } else if let Some(v) = line.strip_prefix("license = ") {
                d.license = Some(v.trim_matches('"').to_string());
            }
        }
    }
    if let Some(d) = current.take() {
        if !d.name.is_empty() {
            deps.push(d);
        }
    }
    deps
}

/// Parse package.json dependencies + devDependencies (name -> range).
pub fn parse_package_json_deps(text: &str) -> Vec<Dependency> {
    let mut deps = Vec::new();
    for section in ["\"dependencies\"", "\"devDependencies\""] {
        let Some(start) = text.find(section) else {
            continue;
        };
        let Some(brace) = text[start..].find('{') else {
            continue;
        };
        let body_start = start + brace + 1;
        let Some(end) = text[body_start..].find('}') else {
            continue;
        };
        let body = &text[body_start..body_start + end];
        for entry in body.split(',') {
            let parts: Vec<&str> = entry.split(':').collect();
            if parts.len() >= 2 {
                let name = parts[0].trim().trim_matches('"').to_string();
                let version = parts[1..].join(":").trim().trim_matches('"').to_string();
                if !name.is_empty() {
                    deps.push(Dependency {
                        name,
                        version,
                        ecosystem: "npm".into(),
                        license: None,
                    });
                }
            }
        }
    }
    deps
}

/// Parse go.mod require lines (single and block form).
pub fn parse_go_mod(text: &str) -> Vec<Dependency> {
    let mut deps = Vec::new();
    let mut in_block = false;
    for line in text.lines() {
        let line = line.trim();
        if line == "require (" {
            in_block = true;
            continue;
        }
        if in_block && line == ")" {
            in_block = false;
            continue;
        }
        let candidate = if in_block {
            Some(line)
        } else {
            line.strip_prefix("require ")
        };
        if let Some(rest) = candidate {
            let mut parts = rest.split_whitespace();
            if let (Some(name), Some(version)) = (parts.next(), parts.next()) {
                if name.contains('.') {
                    deps.push(Dependency {
                        name: name.to_string(),
                        version: version.to_string(),
                        ecosystem: "go".into(),
                        license: None,
                    });
                }
            }
        }
    }
    deps
}

/// Parse requirements.txt (name==version / name>=version / bare name).
pub fn parse_requirements(text: &str) -> Vec<Dependency> {
    let mut deps = Vec::new();
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with('-') {
            continue;
        }
        let line = line.split(';').next().unwrap_or(line).trim();
        let split_at = line.find(['=', '<', '>', '~', '!']);
        let (name, version) = match split_at {
            Some(i) => (
                line[..i].trim(),
                line[i..]
                    .trim_start_matches(['=', '<', '>', '~', '!'])
                    .trim(),
            ),
            None => (line, ""),
        };
        if !name.is_empty() {
            deps.push(Dependency {
                name: name.to_string(),
                version: version.to_string(),
                ecosystem: "pip".into(),
                license: None,
            });
        }
    }
    deps
}

/// Inventory every dependency manifest under a tree (one level of walk,
/// skipping target/node_modules/.git).
pub fn inventory_tree(root: &Path) -> Vec<Dependency> {
    let mut deps = Vec::new();
    fn walk(dir: &Path, deps: &mut Vec<Dependency>, depth: usize) {
        if depth > 6 {
            return;
        }
        let Ok(entries) = std::fs::read_dir(dir) else {
            return;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            let name = entry.file_name().to_string_lossy().to_string();
            if path.is_dir() {
                if !matches!(name.as_str(), "target" | "node_modules" | ".git") {
                    walk(&path, deps, depth + 1);
                }
            } else if let Ok(text) = std::fs::read_to_string(&path) {
                match name.as_str() {
                    "Cargo.lock" => deps.extend(parse_cargo_lock(&text)),
                    "package.json" => deps.extend(parse_package_json_deps(&text)),
                    "go.mod" => deps.extend(parse_go_mod(&text)),
                    "requirements.txt" => deps.extend(parse_requirements(&text)),
                    _ => {}
                }
            }
        }
    }
    walk(root, &mut deps, 0);
    deps.sort_by(|a, b| (&a.ecosystem, &a.name).cmp(&(&b.ecosystem, &b.name)));
    deps.dedup_by(|a, b| a.ecosystem == b.ecosystem && a.name == b.name && a.version == b.version);
    deps
}

// ------------------------------------------------------------ SPDX headers
/// Extract `SPDX-License-Identifier:` expressions from source text.
pub fn spdx_headers(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    for line in text.lines() {
        if let Some(idx) = line.find("SPDX-License-Identifier:") {
            let expr = line[idx + "SPDX-License-Identifier:".len()..]
                .trim()
                .trim_end_matches("*/")
                .trim()
                .to_string();
            if !expr.is_empty() && !out.contains(&expr) {
                out.push(expr);
            }
        }
    }
    out
}

/// Copyright holders named in source text (for NOTICE generation).
pub fn copyright_holders(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    for line in text.lines() {
        let lower = line.to_ascii_lowercase();
        if let Some(idx) = lower.find("copyright") {
            let rest = line[idx + "copyright".len()..]
                .trim()
                .trim_start_matches(['(', 'c', ')', '©', ' '])
                .trim();
            // Strip leading year(s).
            let rest =
                rest.trim_start_matches(|c: char| c.is_ascii_digit() || c == '-' || c == ' ');
            let holder = rest.trim_end_matches(['.', '*', '/']).trim().to_string();
            if holder.len() > 2 && !out.contains(&holder) {
                out.push(holder);
            }
        }
    }
    out
}

// ------------------------------------------------------------ policy profiles
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum PolicyProfile {
    /// Sevyn's own GPL stack: GPL family allowed.
    OwnCode,
    /// A shipped game: GPL/AGPL dependencies are violations (copyleft
    /// would reach the game), permissive + MPL/LGPL-dynamic allowed.
    ShipGame,
    /// Permissive only.
    PermissiveOnly,
}

pub fn class_allowed(profile: PolicyProfile, class: LicenseClass) -> bool {
    match profile {
        PolicyProfile::OwnCode => class.allowed(),
        PolicyProfile::ShipGame => !matches!(
            class,
            LicenseClass::Gpl
                | LicenseClass::Agpl
                | LicenseClass::Proprietary
                | LicenseClass::Unknown
        ),
        PolicyProfile::PermissiveOnly => matches!(
            class,
            LicenseClass::Mit
                | LicenseClass::Apache2
                | LicenseClass::Bsd
                | LicenseClass::Isc
                | LicenseClass::Zlib
                | LicenseClass::Cc0
                | LicenseClass::Ofl
                | LicenseClass::Unlicense
        ),
    }
}

#[derive(Clone, Debug)]
pub struct PolicyFinding {
    pub dependency: String,
    pub license: Option<String>,
    pub ok: bool,
    pub reason: String,
}

/// Evaluate an inventory against a profile. Unknown/missing license is a
/// violation with the reason named — the sweep's whole point.
pub fn evaluate_inventory(deps: &[Dependency], profile: PolicyProfile) -> Vec<PolicyFinding> {
    deps.iter()
        .map(|dep| {
            let (ok, reason) = match &dep.license {
                None => (
                    false,
                    "no declared license in manifest (resolve before shipping)".into(),
                ),
                Some(expr) => {
                    // Single-id fast path gives a precise reason; compound
                    // expressions fall back to round-1 evaluation.
                    let class = classify_spdx_id(expr);
                    if class != LicenseClass::Unknown {
                        if class_allowed(profile, class) {
                            (true, format!("{} allowed under {profile:?}", class.name()))
                        } else {
                            (
                                false,
                                format!("{} not allowed under {profile:?}", class.name()),
                            )
                        }
                    } else {
                        match spdx_allowed(expr) {
                            Ok(true) => (true, format!("expression {expr} allowed")),
                            Ok(false) => (false, format!("expression {expr} not allowed")),
                            Err(e) => (false, format!("unparseable license {expr}: {e}")),
                        }
                    }
                }
            };
            PolicyFinding {
                dependency: format!("{} {} ({})", dep.name, dep.version, dep.ecosystem),
                license: dep.license.clone(),
                ok,
                reason,
            }
        })
        .collect()
}

// ------------------------------------------------------------ NOTICE + SBOM
fn json_escape(s: &str) -> String {
    s.replace('\\', "\\\\").replace('"', "\\\"")
}

/// NOTICE file text: every dependency, its license, grouped and sorted.
pub fn generate_notice(product: &str, deps: &[Dependency]) -> String {
    let mut s = format!(
        "{product}\n{}\n\nThis product includes the following open-source components:\n\n",
        "=".repeat(product.len())
    );
    let mut sorted: Vec<&Dependency> = deps.iter().collect();
    sorted.sort_by(|a, b| a.name.cmp(&b.name));
    for dep in sorted {
        s.push_str(&format!(
            "- {} {} ({}) — {}\n",
            dep.name,
            dep.version,
            dep.ecosystem,
            dep.license.as_deref().unwrap_or("LICENSE UNRESOLVED")
        ));
    }
    s
}

/// CycloneDX-flavoured SBOM JSON (bomFormat/specVersion/components).
pub fn generate_sbom(product: &str, version: &str, deps: &[Dependency]) -> String {
    let mut s = String::from("{\n  \"bomFormat\": \"CycloneDX\",\n  \"specVersion\": \"1.5\",\n");
    s.push_str(&format!(
        "  \"metadata\": {{\"component\": {{\"type\": \"application\", \"name\": \"{}\", \"version\": \"{}\"}}}} ,\n  \"components\": [\n",
        json_escape(product),
        json_escape(version)
    ));
    for (i, dep) in deps.iter().enumerate() {
        let license = dep.license.as_deref().unwrap_or("NOASSERTION");
        s.push_str(&format!(
            "    {{\"type\": \"library\", \"name\": \"{}\", \"version\": \"{}\", \"purl\": \"pkg:{}//{}@{}\", \"licenses\": [{{\"expression\": \"{}\"}}]}}{}\n",
            json_escape(&dep.name),
            json_escape(&dep.version),
            dep.ecosystem,
            json_escape(&dep.name),
            json_escape(&dep.version),
            json_escape(license),
            if i + 1 < deps.len() { "," } else { "" }
        ));
    }
    s.push_str("  ]\n}\n");
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_all_ecosystems() {
        let cargo = "[[package]]\nname = \"serde\"\nversion = \"1.0.0\"\n\n[[package]]\nname = \"wgpu\"\nversion = \"22.0\"\nlicense = \"MIT OR Apache-2.0\"\n";
        let deps = parse_cargo_lock(cargo);
        assert_eq!(deps.len(), 2);
        assert_eq!(deps[1].license.as_deref(), Some("MIT OR Apache-2.0"));

        let npm = r#"{"name":"game","dependencies":{"react":"^19.0.0","three":"0.170.0"},"devDependencies":{"vite":"^6.0.0"}}"#;
        let deps = parse_package_json_deps(npm);
        assert_eq!(deps.len(), 3);
        assert!(deps.iter().any(|d| d.name == "three"));

        let go = "module example.com/game\n\ngo 1.22\n\nrequire github.com/foo/bar v1.2.3\n\nrequire (\n\tgithub.com/baz/qux v0.9.0 // indirect\n)\n";
        let deps = parse_go_mod(go);
        assert_eq!(deps.len(), 2);

        let pip = "# comment\nrequests==2.32.0\nnumpy>=1.26\nflask\n-r other.txt\n";
        let deps = parse_requirements(pip);
        assert_eq!(deps.len(), 3);
        assert_eq!(deps[0].version, "2.32.0");
    }

    #[test]
    fn policy_profiles_differ_on_gpl() {
        let dep = |name: &str, license: Option<&str>| Dependency {
            name: name.into(),
            version: "1.0".into(),
            ecosystem: "cargo".into(),
            license: license.map(|s| s.to_string()),
        };
        let deps = vec![
            dep("own", Some("GPL-3.0-or-later")),
            dep("permissive", Some("MIT")),
            dep("mystery", None),
            dep("closed", Some("LicenseRef-Proprietary")),
        ];
        let own = evaluate_inventory(&deps, PolicyProfile::OwnCode);
        assert!(own[0].ok && own[1].ok && !own[2].ok && !own[3].ok);
        let ship = evaluate_inventory(&deps, PolicyProfile::ShipGame);
        assert!(
            !ship[0].ok,
            "GPL dep must fail ShipGame: {}",
            ship[0].reason
        );
        assert!(ship[1].ok);
        let permissive = evaluate_inventory(
            &[dep("mpl", Some("MPL-2.0"))],
            PolicyProfile::PermissiveOnly,
        );
        assert!(!permissive[0].ok);
    }

    #[test]
    fn headers_holders_notice_sbom() {
        let src = "// SPDX-License-Identifier: MIT OR Apache-2.0\n// Copyright (c) 2026 Kevon Porter\nfn main() {}\n";
        assert_eq!(spdx_headers(src), vec!["MIT OR Apache-2.0".to_string()]);
        assert_eq!(copyright_holders(src), vec!["Kevon Porter".to_string()]);
        let deps = vec![Dependency {
            name: "wgpu".into(),
            version: "22.0".into(),
            ecosystem: "cargo".into(),
            license: Some("MIT OR Apache-2.0".into()),
        }];
        let notice = generate_notice("Sevyn Engine", &deps);
        assert!(notice.contains("wgpu 22.0 (cargo) — MIT OR Apache-2.0"));
        let sbom = generate_sbom("Sevyn Engine", "0.1.0", &deps);
        assert!(sbom.contains("\"bomFormat\": \"CycloneDX\""));
        assert!(sbom.contains("pkg:cargo//wgpu@22.0"));
    }

    #[test]
    fn inventory_walks_tree() {
        let dir = std::env::temp_dir().join(format!("sevyn-sweep-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("sub")).unwrap();
        std::fs::write(
            dir.join("Cargo.lock"),
            "[[package]]\nname = \"a\"\nversion = \"1\"\n",
        )
        .unwrap();
        std::fs::write(
            dir.join("sub/package.json"),
            r#"{"dependencies":{"b":"1.0"}}"#,
        )
        .unwrap();
        let deps = inventory_tree(&dir);
        assert_eq!(deps.len(), 2);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
