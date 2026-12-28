/**
 * EVID-9 — cross-repo golden wire vector for PQ digest.
 *
 * Loads the C++-produced fixture (vendored verbatim from
 * bitshares-core tests/fixtures/wire/pq_digest_golden.json) and asserts the
 * JS implementations match the committed bytes byte-for-byte. JS does not
 * re-derive; it calls its own library functions and compares to the fixture.
 *
 * Case A (tag 0, ML-DSA-87):
 *   per_key_digest = SHA-256(pqLegDigest(chain_id, tx_digest) || key_ref)
 *   asserted == fixture case_a_tag_0.per_key_digest_hex
 *   ML-DSA-87 signature self-verifies over per_key_digest.
 *
 * Case B (tag 3, Hybrid):
 *   hybridLegDigest(chain_id, tx_digest, classical_sig, key_ref)
 *   asserted == fixture case_b_tag_3.hybrid_leg_digest_hex
 *   ML-DSA-87 signature self-verifies over hybrid_leg_digest.
 */

import "regenerator-runtime/runtime";
import {describe, it} from "mocha";
import assert from "assert";
import fs from "fs";
import path from "path";
import {
    hybridLegDigest,
    pqLegDigest,
    setPolicyTier,
    mldsa87KeygenFromSeed,
    mldsa87Verify,
} from "../lib/ecc/src/pq";
import {sha256} from "../lib/ecc/src/hash";

const FIXTURE = JSON.parse(
    fs.readFileSync(
        path.join(__dirname, "fixtures", "pq_digest_golden.json"),
        "utf8"
    )
);

describe("EVID-9 cross-repo PQ digest golden wire vector", function () {
    before(function () {
        // @noble/post-quantum signing is blocked in the default 'high-value'
        // tier; enable 'verification' tier for this test suite only.
        setPolicyTier("verification");
    });

    it("fixture has the expected structure and sizes", function () {
        assert.equal(FIXTURE.evid, "EVID-9");
        assert.equal(FIXTURE.chain_id_hex.length, 64); // 32 bytes
        assert.equal(FIXTURE.tx_digest_hex.length, 64);
        assert.equal(FIXTURE.key_ref_hex.length, 64);
        assert.equal(
            FIXTURE.ml_dsa_public_key_hex.length,
            5184
        ); // 2592 bytes

        assert.equal(FIXTURE.case_a_tag_0.tag, 0);
        assert.equal(
            FIXTURE.case_a_tag_0.per_key_digest_hex.length,
            64
        ); // 32 bytes
        assert.equal(
            FIXTURE.case_a_tag_0.mldsa_signature_hex.length,
            9254
        ); // 4627 bytes

        assert.equal(FIXTURE.case_b_tag_3.tag, 3);
        assert.equal(
            FIXTURE.case_b_tag_3.classical_sig_hex.length,
            130
        ); // 65 bytes
        assert.equal(
            FIXTURE.case_b_tag_3.hybrid_leg_digest_hex.length,
            96
        ); // 48 bytes
        assert.equal(
            FIXTURE.case_b_tag_3.mldsa_signature_hex.length,
            9254
        ); // 4627 bytes
    });

    it("tag 0: per-key digest matches the C++ fixture", function () {
        const pqLeg = pqLegDigest(
            FIXTURE.chain_id_hex,
            FIXTURE.tx_digest_hex
        );
        assert.equal(pqLeg.length, 32);
        const perKeyDigest = sha256(
            Buffer.concat([
                pqLeg,
                Buffer.from(FIXTURE.key_ref_hex, "hex"),
            ])
        );
        assert.equal(perKeyDigest.length, 32);
        assert.equal(
            perKeyDigest.toString("hex"),
            FIXTURE.case_a_tag_0.per_key_digest_hex,
            "JS per-key digest must equal the C++ fixture (tag 0)"
        );
    });

    it("tag 3: hybrid leg digest matches the C++ fixture", function () {
        const classicalSig = Buffer.from(
            FIXTURE.case_b_tag_3.classical_sig_hex,
            "hex"
        );
        const keyRef = Buffer.from(FIXTURE.key_ref_hex, "hex");
        const out = hybridLegDigest(
            FIXTURE.chain_id_hex,
            FIXTURE.tx_digest_hex,
            classicalSig,
            keyRef
        );
        assert.equal(out.length, 48);
        assert.equal(
            out.toString("hex"),
            FIXTURE.case_b_tag_3.hybrid_leg_digest_hex,
            "JS hybrid leg digest must equal the C++ fixture (tag 3)"
        );
    });

    it("ML-DSA-87 signatures self-verify against the C++ fixture", function () {
        return mldsa87KeygenFromSeed(
            Buffer.from(FIXTURE.ml_dsa_seed_hex, "hex")
        ).then(function (pq) {
            // JS keygen from the fixture seed reproduces the C++ public key.
            assert.equal(
                pq.publicKey.toString("hex"),
                FIXTURE.ml_dsa_public_key_hex,
                "JS ML-DSA-87 public key from seed must match the C++ fixture"
            );

            // Case A: verify the C++ tag-0 ML-DSA-87 signature over the
            // per-key digest using the C++ public key.
            const pqLeg = pqLegDigest(
                FIXTURE.chain_id_hex,
                FIXTURE.tx_digest_hex
            );
            const perKeyDigest = sha256(
                Buffer.concat([
                    pqLeg,
                    Buffer.from(FIXTURE.key_ref_hex, "hex"),
                ])
            );
            return mldsa87Verify(
                pq.publicKey,
                perKeyDigest,
                Buffer.from(
                    FIXTURE.case_a_tag_0.mldsa_signature_hex,
                    "hex"
                )
            ).then(function (okA) {
                assert.equal(
                    okA,
                    true,
                    "tag 0 ML-DSA-87 signature must verify (C++ sig, JS verify)"
                );

                // Case B: verify the C++ tag-3 ML-DSA-87 signature over the
                // hybrid leg digest using the C++ public key.
                const classicalSig = Buffer.from(
                    FIXTURE.case_b_tag_3.classical_sig_hex,
                    "hex"
                );
                const keyRef = Buffer.from(FIXTURE.key_ref_hex, "hex");
                const hyb = hybridLegDigest(
                    FIXTURE.chain_id_hex,
                    FIXTURE.tx_digest_hex,
                    classicalSig,
                    keyRef
                );
                return mldsa87Verify(
                    pq.publicKey,
                    hyb,
                    Buffer.from(
                        FIXTURE.case_b_tag_3.mldsa_signature_hex,
                        "hex"
                    )
                ).then(function (okB) {
                    assert.equal(
                        okB,
                        true,
                        "tag 3 ML-DSA-87 signature must verify (C++ sig, JS verify)"
                    );
                });
            });
        });
    });
});
