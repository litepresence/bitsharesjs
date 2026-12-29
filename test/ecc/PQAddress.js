import assert from "assert";
import {pqAddress} from "../../lib/ecc";

const {derivePqAddress, parsePqAddress} = pqAddress;

// ML-DSA-87 public key: 2592 bytes of 0x42 (deterministic test vector).
const PK_42 = Buffer.from("42".repeat(2592), "hex");
// Expected: bech32m("bts", SHA-384(0x00 || PK_42)[0:20])
const EXPECTED_ADDRESS = "bts1afv9q7evc57y47h0zs93sptj9wf7lw8kxmwkyf";
const EXPECTED_HASH20 = Buffer.from(
    "ea58507b2cc53c4afaef140b1805722b93efb8f6",
    "hex"
);

describe("PQ address codec (RK-3, spec §6.2)", function () {
    it("derives the bts1 address from an ML-DSA-87 public key", function () {
        assert.strictEqual(derivePqAddress(PK_42), EXPECTED_ADDRESS);
    });

    it("produces a 42-char bech32m address with HRP bts", function () {
        const addr = derivePqAddress(PK_42);
        assert.strictEqual(addr.length, 42);
        assert.strictEqual(addr.slice(0, 4), "bts1");
    });

    it("parses a valid address back to the 20-byte hash", function () {
        assert.deepStrictEqual(parsePqAddress(EXPECTED_ADDRESS), EXPECTED_HASH20);
    });

    it("round-trips derive then parse", function () {
        const addr = derivePqAddress(PK_42);
        assert.deepStrictEqual(parsePqAddress(addr), EXPECTED_HASH20);
    });

    it("rejects a wrong HRP", function () {
        assert.throws(() => parsePqAddress("bc1" + EXPECTED_ADDRESS.slice(4)));
    });

    it("rejects a wrong-length payload", function () {
        assert.throws(() => parsePqAddress("bts1" + "0".repeat(78)));
    });
});
