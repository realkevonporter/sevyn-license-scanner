# Sevyn License Scanner — Specification

**Replaces:** Per-title license audits, font/icon/asset license traps (desktop font licenses don't cover game embedding; Adobe Fonts forbids app embedding)
**Status:** Planned — small, immediate, gates everything else
**Size:** S
**Sequence:** Immediate — adopt-now tier; gates all other replacements.

## Principle

> "Anything that needs a license, we make an open-source to replace it."
> — "and make it better." — Kevon Porter, 2026-12-26

The open replacement is the deliverable, never the licensed integration.
"Better" means measurably better on named axes in the proof criteria,
with the trailing axis stated honestly and a plan to close it.

## Better axis

$0 forever, no per-title audit, compliance enforced by the build instead of by memory. OFL fonts, ISC/MIT icons, CC0 assets with provenance — checked automatically.

## Trailing axis

Distinctive display type and curated libraries — answer is commissioning OFL type and curating CC0, not licensing traps.

## Approach

- Every dependency and asset carries provenance (source + license) in the cook/bundle manifest.
- The scanner walks manifests, Cargo/JS dependency trees, and asset packs; anything not on the open allowlist (MIT/Apache/BSD/zlib/CC0/OFL/ISC, GPL for Sevyn's own code) fails the build with the offending item named.
- Source-available-but-restricted licenses fail. Patent-pool codecs as load-bearing paths fail. Binary blobs without provenance fail.

## Proof criteria

- Scanner run over Sevyn Engine + Underground + Runner: clean report published (the stack is already zero-proprietary — prove it continuously).
- Seeded-violation tests: a non-open asset, a restricted-license crate, and a blob without provenance each fail the build with a named reason.
- Runs in CI on every Sevyn repo that ships a game or OS image.

## Refused shortcuts

- No licensed SDK, binary blob, or hosted service as a load-bearing path.
- No approximation labeled as the real technique; honest partials are
  labeled with their limits.
- No silent quality degradation: adaptive tiers are declared, measured,
  and published.
- No copied licensed code, assets, models, weights, or text. Original
  work and genuinely open libraries only, with provenance recorded.

## Relation to Sevyn Engine / SevynOS

This replacement serves the Sevyn Engine AAA roadmap (God of War /
GTA-class capability) and the adaptive-runtime commitment: same game
package, any machine, no lock-in, resolution and quality decided
automatically from measured device capability. A system is not done
until it exposes quality knobs to the adaptive layer and holds its tier
budgets on more than the reference machine.
