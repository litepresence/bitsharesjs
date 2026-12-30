import assert from "assert";
import "regenerator-runtime/runtime";
import fs from "fs";
import path from "path";
import {pq, pqAddress} from "../../lib/ecc";
import {
    parseReceiveCode,
    verifyReceiveCode,
    exportReceiveCode,
    exportReceiveCodeText,
    importReceiveCodeText,
    RECEIVE_CODE_SIZE,
} from "../../lib/ecc/src/receiveCode";

// Shared golden vectors produced by tooling/gen_receive_code_vectors.py and
// consumed identically by the Python suite (AX-K1 shared-vector discipline).
const FIXTURE_PATH = path.join(
    __dirname,
    "../../build/fixtures/ka_receive_code_vectors.json"
);

function loadVectors() {
    return JSON.parse(fs.readFileSync(FIXTURE_PATH, "utf8"));
}

describe("PQ receive-code codec (RK-3, BTS-KA-RECEIVE/v1)", function () {
    const vectors = loadVectors();

    describe("parseReceiveCode", function () {
        it("parses a valid code into its fields", function () {
            const entry = vectors.valid[0];
            const code = Buffer.from(entry.full_binary, "hex");
            const parsed = parseReceiveCode(code);
            assert.strictEqual(parsed.version, 1);
            assert.strictEqual(parsed.flags, 0);
            assert.strictEqual(parsed.identityPk.toString("hex"), entry.identity_pk);
            assert.strictEqual(parsed.memoEk.toString("hex"), entry.memo_ek);
            assert.strictEqual(parsed.bindingSig.toString("hex"), entry.binding_sig);
            assert.strictEqual(parsed.address, entry.address);
        });

        it("rejects a code that is not exactly RECEIVE_CODE_SIZE bytes", function () {
            const code = Buffer.from(vectors.valid[0].full_binary, "hex");
            assert.throws(() => parseReceiveCode(code.subarray(0, -1)));
            assert.throws(() =>
                parseReceiveCode(Buffer.concat([code, Buffer.from([0])]))
            );
        });

        it("rejects a wrong version", function () {
            const bad = Buffer.from(
                vectors.negative.find((n) => n.kind === "wrong_version").full_binary,
                "hex"
            );
            assert.throws(() => parseReceiveCode(bad));
        });

        it("rejects nonzero flags", function () {
            const bad = Buffer.from(
                vectors.negative.find((n) => n.kind === "nonzero_flags").full_binary,
                "hex"
            );
            assert.throws(() => parseReceiveCode(bad));
        });

        it("rejects a wrong identity tag", function () {
            const bad = Buffer.from(
                vectors.negative.find((n) => n.kind === "wrong_tag").full_binary,
                "hex"
            );
            assert.throws(() => parseReceiveCode(bad));
        });
    });

    describe("verifyReceiveCode — positive", function () {
        for (let i = 0; i < vectors.valid.length; i += 1) {
            const entry = vectors.valid[i];
            it(`verifies ${entry.case_id} against its own address`, async function () {
                const code = Buffer.from(entry.full_binary, "hex");
                const result = await verifyReceiveCode(code, entry.address);
                assert.strictEqual(result.ok, true, `expected ok, got: ${result.reason}`);
                assert.strictEqual(result.memoEk.toString("hex"), entry.memo_ek);
            });
        }
    });

    describe("verifyReceiveCode — negative (fail closed)", function () {
        for (let i = 0; i < vectors.negative.length; i += 1) {
            const entry = vectors.negative[i];
            it(`rejects ${entry.case_id} (${entry.kind})`, async function () {
                const code = Buffer.from(entry.full_binary, "hex");
                // address_mismatch carries a different target address; every
                // other negative targets the address the code actually hashes to.
                const target =
                    entry.kind === "address_mismatch"
                        ? entry.address
                        : pqAddress.derivePqAddress(
                              Buffer.from(vectors.valid[0].identity_pk, "hex")
                          );
                const result = await verifyReceiveCode(code, target);
                assert.strictEqual(
                    result.ok,
                    false,
                    `expected rejection for ${entry.case_id}`
                );
                assert.ok(result.reason, "rejection must carry a reason");
            });
        }

        it("rejects when the target address belongs to a different key", async function () {
            const code = Buffer.from(vectors.valid[0].full_binary, "hex");
            const otherPk = Buffer.from(vectors.valid[1].identity_pk, "hex");
            const otherAddress = pqAddress.derivePqAddress(otherPk);
            const result = await verifyReceiveCode(code, otherAddress);
            assert.strictEqual(result.ok, false);
        });
    });

    describe("exportReceiveCode — round trip", function () {
        before(function () {
            // Generating a receive code requires ML-DSA-87 signing, which is
            // blocked in the default high-value tier. This test exercises the
            // low-value verification tier only.
            pq.setPolicyTier("verification");
        });

        after(function () {
            pq.setPolicyTier("high-value");
        });

        it("exports a code that verifies against the derived address", async function () {
            const identity = await pq.mldsa87KeygenFromSeed(Buffer.alloc(32, 0x11));
            const memo = await pq.mlkem1024Keygen();
            const code = await exportReceiveCode(identity.secretKey, memo.ek);
            assert.strictEqual(code.length, RECEIVE_CODE_SIZE);
            const address = pqAddress.derivePqAddress(identity.publicKey);
            const result = await verifyReceiveCode(code, address);
            assert.strictEqual(result.ok, true, `expected ok, got: ${result.reason}`);
            assert.strictEqual(result.memoEk.toString("hex"), memo.ek.toString("hex"));
        });

        it("round-trips through base64url text without padding", async function () {
            const identity = await pq.mldsa87KeygenFromSeed(Buffer.alloc(32, 0x22));
            const memo = await pq.mlkem1024Keygen();
            const code = await exportReceiveCode(identity.secretKey, memo.ek);
            const text = exportReceiveCodeText(code);
            assert.ok(!text.includes("="), "base64url must be unpadded");
            assert.ok(!text.includes("+") && !text.includes("/"), "must be url-safe");
            const restored = importReceiveCodeText(text);
            assert.deepStrictEqual(restored, code);
        });
    });
});