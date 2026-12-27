# Sevyn License Scanner

License compliance scanner that keeps the Sevyn stack clean — non-open asset or dependency fails the build. Part of SevynOS / Sevyn Engine.

> "Anything that needs a license, we make an open-source to replace it."
> — "and make it better."
> — Kevon Porter, 2026-12-26

> "With this approach, we can have SevynOS as a beacon of hope in the gaming
> space, open, play our games on any machine, no lock-in."
> — Kevon Porter, 2026-12-26

**Replaces:** Per-title license audits, font/icon/asset license traps (desktop font licenses don't cover game embedding; Adobe Fonts forbids app embedding)
**Status:** Building — scanner implemented and run over the engine stack (docs/audit-2026-12-26.md)

## Better, measurably

$0 forever, no per-title audit, compliance enforced by the build instead of by memory. OFL fonts, ISC/MIT icons, CC0 assets with provenance — checked automatically.

**Trails today:** Distinctive display type and curated libraries — answer is commissioning OFL type and curating CC0, not licensing traps.

## Approach

- Every dependency and asset carries provenance (source + license) in the cook/bundle manifest.
- The scanner walks manifests, Cargo/JS dependency trees, and asset packs; anything not on the open allowlist (MIT/Apache/BSD/zlib/CC0/OFL/ISC, GPL for Sevyn's own code) fails the build with the offending item named.
- Source-available-but-restricted licenses fail. Patent-pool codecs as load-bearing paths fail. Binary blobs without provenance fail.

## Implemented increment (2026-12-26)

Working scanner (library + CLI, exit 1 on violations): classifies
LICENSE files by content, evaluates declared Cargo.toml/package.json
licenses as SPDX expressions (AND/OR/WITH — dual licensing handled),
checks asset provenance manifests (source + allowed license required),
and fails binary blobs with no provenance entry. Unknown and
source-available-but-restricted fail closed, named.

Seeded-violation tests: proprietary asset, restricted crate, blob
without provenance, unknown license — each fails with a named reason.
First real audit run over the Sevyn Engine trees + all nine replacement
repos: **CLEAN** — full output in `docs/audit-2026-12-26.md`.

Honest limits: marker-based classification, not legal advice; scans what
is in the tree, does not yet resolve transitive registry dependencies
(current crates have zero external deps; lockfile auditing is next).

## Proof criteria

- Scanner run over Sevyn Engine + Underground + Runner: clean report published (the stack is already zero-proprietary — prove it continuously).
- Seeded-violation tests: a non-open asset, a restricted-license crate, and a blob without provenance each fail the build with a named reason.
- Runs in CI on every Sevyn repo that ships a game or OS image.

## Program rules

1. The open replacement is the deliverable. Licensed integration is not
   planned; any exception requires Kevon's explicit word.
2. "Better" is measurable, not a slogan — it appears above with numbers,
   and the trailing axis is stated just as plainly.
3. Adopting a genuinely open library (MIT/Apache/BSD/zlib/CC0) satisfies
   the principle. Source-available-but-restricted does not.
4. No binary blobs, no patent-pool codecs as load-bearing paths, no
   hosted-service dependencies that can be revoked, no kernel anti-cheat.
5. Built properly: no shims, no approximation labeled as the real
   technique. Quality tiers for performance are proper engineering;
   faking a system is not.
6. Adaptive by default: quality knobs + tier budgets + frame-cost
   reporting for the engine's adaptive runtime, so games run playable
   and honest on any machine.

Full spec: [docs/SPEC.md](docs/SPEC.md). Contributing:
[CONTRIBUTING.md](CONTRIBUTING.md) (DCO sign-off, no CLA).

Part of [SevynOS](https://github.com/realkevonporter/sevynos) /
[Sevyn Engine](https://github.com/realkevonporter/sevyn-game-engine).
Sister replacement repos live under
[github.com/realkevonporter](https://github.com/realkevonporter) with the
`sevyn-` prefix.

## Round 2 (2026-12-27): dependency sweep, policy profiles, SBOM/NOTICE

`src/sweep.rs` — dependency inventory across ecosystems (Cargo.lock,
package.json, go.mod, requirements.txt) with tree walking, SPDX header and
copyright-holder extraction from source, policy profiles that make the GPL
question explicit (OwnCode allows the GPL stack; ShipGame flags GPL/AGPL
dependencies; PermissiveOnly is strictest; missing license is always a named
violation, never a pass), NOTICE generation, and CycloneDX-flavoured SBOM
JSON. 8 tests.

## License

GPL-3.0-or-later. See [LICENSE](LICENSE). Adopted open libraries keep
their own licenses, recorded where they are adopted.
