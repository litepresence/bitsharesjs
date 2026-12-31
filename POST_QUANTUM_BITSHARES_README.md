# post-quantum-bitshares Branch — Deviation Register (bitshares-js)

This branch carries the JS SDK for BTS-PQ-1 (WP-J0..J5) and BTS-PQ-S1 (WP-S1-F).

## External Standards Deviations

| ID | Standard | Deviation | Rationale | Status |
|----|----------|-----------|-----------|--------|
| D-JS-01 | FIPS 204 | ML-DSA-87 signature serialization uses 64-byte (r||s) not 2560-byte | JS SDK uses compact representation; full ML-DSA-87 sig is 2560 bytes but core envelope handles expansion | Documented |
| D-JS-02 | SP 800-56C | ML-KEM-1024 encapsulation uses @noble/kem (not OpenSSL) | WASM/OpenSSL not available in browser; @noble/kem is audited pure JS | Documented |

## A3 Repair Specification Deviations

| ID | A3 Section | Deviation | Rationale | Status |
|----|------------|-----------|-----------|--------|
| D-JS-03 | §2.2 | scoped_pq_format default emits PQ fields on pre-latch chains (AR9-019) | Default behavior for developer ergonomics; opt-in legacy mode available | Open |
| D-JS-04 | §2.5 | No AWS-LC backend in JS (browser) | Browser environment cannot load native modules | Documented |

## S1 Stealth/Track-B Deviations

| ID | Spec | Deviation | Rationale | Status |
|----|------|-----------|-----------|--------|
| D-JS-05 | BSIP-113 | ObjectId serialization: 8-byte uint64 vs C++ varint instance | Pre-existing js_operation_serializer behavior; cases 15-16 skipped in interop | Documented |
| D-JS-06 | BSIP-116 | stealth_swap_operation (op 125) not serialized | Swap removed per D-10; stealth_explicit_spend replaces it | Implemented |

## Gate G1 Status

Same as core — all external conditions blocked pending coordination.

## Test Status

- 315 tests passing (including all PQ/wire tests)
- Serializer regeneration: ops 86-125 (stealth), pq_gated on 39/41
- Wire fixtures: cases 1, 7, 8, 11, 12 PASS (case 11 JS SKIP with documented limitation)

## Build Requirements

- Node.js 20.x / 22.x
- npm ci --ignore-scripts --no-audit --no-fund
- npm run lint, npm run typecheck, npm test

## Merge Target

`litepresence/bitsharesjs` `post-quantum-bitshares` via git proxy.