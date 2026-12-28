/**
 * SDK-1 — JS canonical hybrid digest + hybrid tag-3 signing path.
 *
 * Verifies the JS implementation against the C++ canonical construction:
 *   hybrid_leg_digest = SHA-384("BTS-PQ-HYBRID/v1" || chain_id(32) ||
 *                                tx_digest(32) || classical_sig(N) ||
 *                                key_ref(32))  -> 48 bytes
 *
 * And that `signTransactionHybrid` emits a tag-3 SignatureVariant envelope
 * [65-byte classical compact][4627-byte ML-DSA-87] = 4692 bytes.
 */

import "regenerator-runtime/runtime";
import {describe, it} from "mocha";
import assert from "assert";
import {
    hybridLegDigest,
    setPolicyTier,
    mldsa87KeygenFromSeed,
    mldsa87Verify,
} from "../lib/ecc/src/pq";
import {hash, PrivateKey, Signature} from "../lib/ecc";
import {signTransactionHybrid} from "../lib/chain/src/TransactionBuilder";

const CHAIN_ID = "aa".repeat(32); // 32-byte chain id as hex
const TX_DIGEST = "bb".repeat(32); // 32-byte tx digest as hex
const CLASSICAL_SIG = Buffer.alloc(65, 0xcc); // 65-byte classical compact sig
const KEY_REF = Buffer.alloc(32, 0xdd); // 32-byte key ref

// Canonical golden vector: SHA-384 over the 177-byte preimage below.
// Computed independently with Node crypto (tooling/compute_hybrid_golden.js).
const GOLDEN_HEX =
    "8d77b4cd0f036720cbbaad799d31507fb6894a0b69dd433649b8e27a6a90e2a33073bd3ae0cc567ef4b191eac5c973f0";

describe("SDK-1 JS canonical hybrid digest + tag-3 signing", function () {
    before(function () {
        // @noble/post-quantum signing is blocked in the default 'high-value'
        // tier; enable 'verification' tier for this test suite only.
        setPolicyTier("verification");
    });

    describe("hybridLegDigest", function () {
        it("returns a 48-byte digest (SHA-384 full output)", function () {
            const out = hybridLegDigest(
                CHAIN_ID,
                TX_DIGEST,
                CLASSICAL_SIG,
                KEY_REF
            );
            assert.equal(out.length, 48, "hybrid leg digest must be 48 bytes");
        });

        it("is deterministic (same inputs -> same digest)", function () {
            const a = hybridLegDigest(
                CHAIN_ID,
                TX_DIGEST,
                CLASSICAL_SIG,
                KEY_REF
            );
            const b = hybridLegDigest(
                CHAIN_ID,
                TX_DIGEST,
                CLASSICAL_SIG,
                KEY_REF
            );
            assert.deepEqual(
                a,
                b,
                "identical inputs must yield identical digest"
            );
        });

        it("binds the classical leg (different classical_sig -> different digest)", function () {
            const base = hybridLegDigest(
                CHAIN_ID,
                TX_DIGEST,
                CLASSICAL_SIG,
                KEY_REF
            );
            const otherSig = Buffer.alloc(65, 0xee);
            const other = hybridLegDigest(
                CHAIN_ID,
                TX_DIGEST,
                otherSig,
                KEY_REF
            );
            assert.ok(
                !base.equals(other),
                "changing the classical signature must change the digest"
            );
        });

        it("matches the canonical golden vector", function () {
            const out = hybridLegDigest(
                CHAIN_ID,
                TX_DIGEST,
                CLASSICAL_SIG,
                KEY_REF
            );
            assert.equal(
                out.toString("hex"),
                GOLDEN_HEX,
                "hybrid leg digest must match the canonical golden vector"
            );
        });
    });

    describe("signTransactionHybrid", function () {
        it("produces a tag-3 hybrid envelope of 4692 bytes", function () {
            const classicalKey = PrivateKey.fromSeed("sdk-1-classical-seed");
            return mldsa87KeygenFromSeed(Buffer.alloc(32, 0xee)).then(function (
                pq
            ) {
                const keyRef = hash
                    .sha384(Buffer.concat([Buffer.from([0]), pq.publicKey]))
                    .slice(0, 32);
                const txBytes = Buffer.from("deadbeef".repeat(16), "hex"); // serialized tx
                const chainIdBytes = Buffer.from(CHAIN_ID, "hex");
                const signingPreimage = Buffer.concat([chainIdBytes, txBytes]);
                const txDigest = hash.sha256(signingPreimage); // sig_digest(chain_id)
                const classicalSigBytes = Signature.signBuffer(
                    signingPreimage,
                    classicalKey
                ).toBuffer(); // 65 bytes

                const transaction = {
                    tr_buffer: txBytes,
                    signed: false,
                    signer_private_keys: [
                        [classicalKey, classicalKey.toPublicKey()],
                    ],
                    pq_signatures: [],
                    add_pq_signature(sig) {
                        this.pq_signatures.push(sig);
                    },
                };

                return signTransactionHybrid(
                    transaction,
                    {
                        classicalPrivateKey: classicalKey,
                        pqPrivateKey: pq.secretKey,
                        pqKeyRef: keyRef,
                    },
                    CHAIN_ID
                ).then(function (variant) {
                    assert.equal(
                        variant.type,
                        3,
                        "envelope tag must be 3 (Hybrid)"
                    );
                    assert.equal(
                        variant.sig.length,
                        4692,
                        "hybrid envelope must be 65 + 4627 = 4692 bytes"
                    );
                    assert.deepEqual(
                        variant.sig.slice(0, 65),
                        classicalSigBytes,
                        "first 65 bytes must be the classical compact signature"
                    );
                    assert.equal(
                        variant.sig.slice(65).length,
                        4627,
                        "last 4627 bytes must be the ML-DSA-87 signature"
                    );
                    const legDigest = hybridLegDigest(
                        CHAIN_ID,
                        txDigest.toString("hex"),
                        classicalSigBytes,
                        keyRef
                    );
                    assert.equal(
                        legDigest.length,
                        48,
                        "leg digest used for signing must be 48 bytes"
                    );
                    return mldsa87Verify(
                        pq.publicKey,
                        legDigest,
                        variant.sig.slice(65)
                    ).then(function (ok) {
                        assert.equal(
                            ok,
                            true,
                            "ML-DSA leg must verify over the leg digest"
                        );
                        assert.equal(
                            transaction.pq_signatures.length,
                            1,
                            "transaction must carry exactly one PQ signature"
                        );
                        assert.equal(
                            transaction.pq_signatures[0],
                            variant,
                            "stored PQ signature must be the returned variant"
                        );
                    });
                });
            });
        });

        it("throws when no PQ signing key is provided (no silent classical fallback)", function () {
            const classicalKey = PrivateKey.fromSeed("sdk-1-fallback-seed");
            const txBytes = Buffer.from("cafebabe".repeat(16), "hex");
            const transaction = {
                tr_buffer: txBytes,
                signed: false,
                signer_private_keys: [
                    [classicalKey, classicalKey.toPublicKey()],
                ],
                pq_signatures: [],
                add_pq_signature() {},
            };

            return assert
                .rejects(
                    signTransactionHybrid(
                        transaction,
                        {classicalPrivateKey: classicalKey}, // no pqPrivateKey/pqKeyRef
                        CHAIN_ID
                    ),
                    /No silent classical fallback for PQ keys/
                )
                .then(function () {
                    assert.equal(
                        transaction.pq_signatures.length,
                        0,
                        "no PQ signature may be attached when PQ signing is impossible"
                    );
                });
        });

        it("throws when already signed", function () {
            const classicalKey = PrivateKey.fromSeed(
                "sdk-1-already-signed-seed"
            );
            return mldsa87KeygenFromSeed(Buffer.alloc(32, 0x11)).then(function (
                pq
            ) {
                const keyRef = hash.sha384(pq.publicKey).slice(0, 32);
                const txBytes = Buffer.from("1234".repeat(16), "hex");
                const transaction = {
                    tr_buffer: txBytes,
                    signed: true, // already signed
                    signer_private_keys: [
                        [classicalKey, classicalKey.toPublicKey()],
                    ],
                    pq_signatures: [],
                    add_pq_signature() {},
                };

                return assert.rejects(
                    signTransactionHybrid(
                        transaction,
                        {
                            classicalPrivateKey: classicalKey,
                            pqPrivateKey: pq.secretKey,
                            pqKeyRef: keyRef,
                        },
                        CHAIN_ID
                    ),
                    /already signed/
                );
            });
        });
    });
});
