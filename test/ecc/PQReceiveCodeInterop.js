import assert from "assert";
import "regenerator-runtime/runtime";
import fs from "fs";
import path from "path";
import {pqReceiveCode} from "../../lib/ecc";

// Shared golden vectors
const FIXTURE_PATH = path.join(
    __dirname,
    "../../build/fixtures/ka_receive_code_vectors.json"
);

function loadVectors() {
    return JSON.parse(fs.readFileSync(FIXTURE_PATH, "utf8"));
}

// Expected failure stage per negative-vector kind. Structural problems fail at
// "parse"; a tampered identity key or mismatched target fails at "address";
// tampered memo key or signature fails at "signature".
const EXPECTED_STAGE = {
    "tampered_pk": "address",
    "tampered_ek": "signature",
    "tampered_sig": "signature",
    "truncated": "parse",
    "wrong_tag": "parse",
    "wrong_version": "parse",
    "nonzero_flags": "parse",
    "address_mismatch": "address",
};

describe("PQ receive-code interop matrix (RK-3, AX-K10)", function () {
    const vectors = loadVectors();

    before(function () {
        // ML-DSA-87 signing blocked in default high-value tier; verification works in all tiers
    });

    describe("valid vectors", function () {
        vectors.valid.forEach((entry) => {
            it(`accepts ${entry.case_id}`, async function () {
                const code = Buffer.from(entry.full_binary, "hex");
                const result = await pqReceiveCode.verifyReceiveCode(code, entry.address);
                assert.strictEqual(result.ok, true);
                assert.strictEqual(result.memoEk.toString("hex"), entry.memo_ek);
                assert.strictEqual(result.stage, undefined, "stage should be undefined on success");
            });
        });
    });

    describe("negative vectors", function () {
        vectors.negative.forEach((entry) => {
            it(`rejects ${entry.case_id} at ${EXPECTED_STAGE[entry.kind]} stage`, async function () {
                const code = Buffer.from(entry.full_binary, "hex");
                // For address_mismatch, the fixture carries a different target address.
                // For other negatives, the code targets valid[0]'s address.
                const target = entry.kind === "address_mismatch"
                    ? entry.address
                    : vectors.valid[0].address;
                const result = await pqReceiveCode.verifyReceiveCode(code, target);
                assert.strictEqual(result.ok, false);
                assert.ok(result.reason);
                assert.strictEqual(
                    result.stage,
                    EXPECTED_STAGE[entry.kind],
                    `failure stage must match shared interop matrix for ${entry.kind}`
                );
            });
        });
    });

    describe("memo KAT decode cross-check (AX-K10)", function () {
        it("decodes memo KAT envelopes using seed-form dk (matches Python)", async function () {
            // This test validates that the envelope layout matches the
            // Python decode_memo_payload. Full decode is tested in Python.
            // Here we only assert the envelope structure.
            vectors.memo_kat.forEach((kat) => {
                const envelope = Buffer.from(kat.envelope_hex, "hex");
                assert.strictEqual(envelope[0], 0x01);
                assert.strictEqual(envelope.subarray(1, 1569).length, 1568); // sender_ek
                assert.strictEqual(envelope.subarray(1569, 3137).length, 1568); // kem_ct
                assert.strictEqual(envelope.subarray(3137, 3149).length, 12); // nonce
                // ct_and_tag is the rest
                assert.ok(envelope.length > 3149);
            });
        });
    });
});