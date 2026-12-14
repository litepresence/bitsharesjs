# Changelog

## v3.0.0-PQ (semver-major — BitShares PQ release line)

This is the 3.x-PQ major release of the BitShares JavaScript SDK, aligned with
the BTS-PQ-1 post-quantum hard fork (CNSA 2.0: ML-DSA-87 signatures,
ML-KEM-1024 key establishment, AES-256-GCM, SHA-384). It is a semver-major
break from the legacy 6.x line. Exchange, custodian and UI integrations must
follow the migration guide (`MIGRATION.md`).

### WP-J0 — Modernization (base revival)
- CI on Node 20/22 with lint and test gates.
- Dependency audit and pinning (tilde ranges; lockfiles committed).
- Replace `ecurve`/`bigi` with `@noble/secp256k1` for legacy paths.
- npm provenance attestations configured.
- TypeScript declarations for the public API.

### WP-J1 — Variant serialization
- `public_key_type` / `signature_type` static_variant types (S-1/S-2) with
  varbytes serialization, byte-identical to core.
- Base58 `BTSMLD` (ML-DSA / SLH-DSA keys) and `BTSKEM` (ML-KEM encapsulation
  keys) prefixes with SHA-384-truncated checksums.
- TransactionBuilder PQ signature and `account_migrate_pq` paths.
- Golden fixture tests against core-generated vectors.

### WP-J2 — PQ crypto (memo/signing)
- `@noble/post-quantum` wrapper: ML-KEM-1024 keygen/encapsulate/decapsulate
  and ML-DSA-87 sign/verify, with the Section 7.3 signing-policy tier
  (verification default; high-value blocked without WASM/native).
- PQ memo encode/decode per BSIP-139 (ML-KEM-1024 + AES-256-GCM,
  HKDF-SHA-384 combiner), byte-identical to python-bitshares.
- PQ brainkey derivation per BSIP-138 (HKDF-SHA-384, role/account/chain
  separated), byte-identical to python-bitshares.

### WP-J3 — Registry client + wallet v2
- No-fork PQ key registry client per BSIP-140 (custom_operation entries,
  fingerprint display for out-of-band verification).
- Wallet v2: Argon2id (64 MiB, t=3, p=1 floor) + AES-256-GCM encrypted key
  store with legacy v1 import.

### WP-J4 — ws-tls + pqc-ui-kit
- RFC 10024 PQ/T hybrid TLS 1.3 group constants (X25519MLKEM768,
  SecP256r1MLKEM768, SecP384r1MLKEM1024) and a `PqWs` wrapper enforcing
  wss:// (TLS 1.3) with PQ node feature negotiation (`requirePQ` mode).
- Headless `pqc-ui-kit` component source: key-type badges, migration wizard,
  PQ memo composer, fee estimator, sunset countdown.

### Breaking changes from 6.x
- Public key / signature objects are now variant-capable; new `BTSMLD` /
  `BTSKEM` base58 prefixes are not interchangeable with legacy addresses.
- Legacy ECIES memo (AES-256-CBC) is superseded by the PQ memo format
  (AES-256-GCM); see `MIGRATION.md`.
- Minimum TLS version is 1.3 for node RPC/WebSocket endpoints; non-PQ groups
  are disabled.
- Dependencies were pinned; lockfiles committed.
- Operation serializer key `unblind_to_pq_account` renamed to
  `unblind_to_pq_account_operation` to match C++ core (tag 78). The old name
  is kept as a deprecated alias during the 3.x-PQ pre-release window; update
  integrations to use `unblind_to_pq_account_operation` (see `MIGRATION.md`).

## v0.4.0
- Add AccountLogin class
- Clean up imports
- Use babel for tests

## v0.3.0
- Extract websocket library to separate bitsharesjs-ws lib
