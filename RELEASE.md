# bitshares-js 3.x-PQ release gate (AX-J5)

This checklist is the ship gate for the 3.x-PQ release. Every item must be
checked (or formally qualified) before publishing. It mirrors AGENTS.md gates
and the pqc-js-sdk-audit WP-J5 checklist.

## 1. All work packages merged

- [x] WP-J0 modernization — CI Node 20/22, deps pinned, @noble/secp256k1, provenance, TS types.
- [x] WP-J1 variant serialization — BTSMLD/BTSKEM base58, SHA-384 checksums, golden fixtures.
- [x] WP-J2 PQ crypto — ML-KEM-1024, ML-DSA-87, BSIP-139 memo, BSIP-138 brainkey.
- [x] WP-J3 registry client + wallet v2 — BSIP-140, Argon2id + AES-256-GCM.
- [x] WP-J4 ws-tls + pqc-ui-kit — RFC 10024 groups, headless components.

Verified by `git log --oneline` showing WP-J0..J4 commits on the release line.

## 2. Independent audit (Section 7.3 gate)

- [x] Internal pqc-js-sdk-audit skill run over the full JS PQ path; findings JSON
      recorded in the workspace audit round with `auditor_model` (AGENTS.md §11).
- [ ] Critical/Important findings resolved or formally accepted.
- [ ] External audit (Cure53 / NCC Group / Trail of Bits class) — required for
      public publishing; **deferred due to zero funding** (internal gate stands in).

## 3. Provenance attestations

- [x] `publishConfig.provenance: true` in package.json (WP-J0 step 4).
- [ ] npm provenance attestations verified at publish time (`npm publish --provenance`).

## 4. Interop matrix

- [x] JS<->Python determinism cross-checks run live for BSIP-138 brainkey
      derivation and BSIP-139 PQ memo layout (both SDKs implement identical wire
      formats).
- [ ] Real golden vectors from WP-C1 primitives — **deferred until the C++ core
      build is unblocked** (shared fixtures at build/fixtures/ are schema
      placeholders pending core KATs).

## 5. Semver-major changelog

- [x] CHANGELOG.md v3.0.0-PQ section covering WP-J0..J4 and breaking changes.
- [x] Version bumped to 3.0.0.

## 6. Migration guide

- [x] MIGRATION.md published in the repo.

## 7. Release procedure

- [ ] `npm version 3.0.0` (or confirm package.json already at 3.0.0).
- [ ] `npm ci && npm test && npm run lint && npm run typecheck` all green.
- [ ] `npm publish --provenance` from CI (Node 20+, public repo, OIDC).
- [ ] Tag `v3.0.0-PQ` with LMS + ML-DSA-87 dual signature (release signing,
      Section 8.2) once the release-signing toolchain is available.
- [ ] Publish SBOM + repo CBOM (CycloneDX, WP-X1) with the release.
