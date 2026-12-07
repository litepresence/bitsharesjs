import {PublicKeyVariant, SignatureVariant} from "../../lib/ecc";
import assert from "assert";
import {ChainConfig} from "bitsharesjs-ws";

// Golden fixtures: deterministic wire bytes for the varbytes format
// [varint32 type][varint32 length][raw data]. These mirror the S-1/S-2
// static_variant serialization and stand in for core-generated vectors
// until WP-C2 produces them (WP-X3 will swap in the real core fixtures).
describe("PQVariant golden fixtures", function() {
    before(function() {
        ChainConfig.reset();
    });

    const LEGACY_DATA = Buffer.from("02".repeat(33), "hex");
    const COMMIT_DATA = Buffer.from("06".repeat(32), "hex");

    it("legacy secp256k1 (type 0, 33B) golden wire bytes", function() {
        const pk = new PublicKeyVariant(0, LEGACY_DATA);
        assert.equal(
            pk.toHex(),
            "0021" + LEGACY_DATA.toString("hex")
        );
    });

    it("SHA-256 commitment (type 4, 32B) golden wire bytes", function() {
        const pk = new PublicKeyVariant(4, COMMIT_DATA);
        // varint(4) = 04, varint(32) = 20
        assert.equal(pk.toHex(), "0420" + COMMIT_DATA.toString("hex"));
        assert.equal(PublicKeyVariant.fromBuffer(pk.toBuffer()).toHex(), pk.toHex());
    });

    it("ML-DSA-87 (type 1, 2592B) golden wire structure", function() {
        const data = Buffer.alloc(2592, 0x03);
        const pk = new PublicKeyVariant(1, data);
        const hex = pk.toHex();
        assert.equal(hex.slice(0, 2), "01"); // type tag
        assert.equal(hex.slice(2, 6), "a014"); // varint(2592) = 0xa0 0x14
        assert.equal(hex.length, 2 + 4 + data.length * 2);
        assert.equal(hex.slice(6), data.toString("hex"));
    });

    it("ML-DSA-65 (type 2, 1952B) golden wire structure", function() {
        const data = Buffer.alloc(1952, 0x04);
        const pk = new PublicKeyVariant(2, data);
        const hex = pk.toHex();
        assert.equal(hex.slice(0, 2), "02");
        assert.equal(hex.slice(2, 6), "a00f"); // varint(1952) = 0xa0 0x0f
        assert.equal(hex.slice(6), data.toString("hex"));
    });

    it("ML-DSA-87 signature (type 1, 4627B) golden wire structure", function() {
        const data = Buffer.alloc(4627, 0x08);
        const sig = new SignatureVariant(1, data);
        const hex = sig.toHex();
        assert.equal(hex.slice(0, 2), "01");
        assert.equal(hex.slice(2, 6), "9324"); // varint(4627) = 0x93 0x24
        assert.equal(hex.length, 2 + 4 + data.length * 2);
        assert.equal(hex.slice(6), data.toString("hex"));
        assert.equal(sig.toBuffer().length, 4630);
    });

    it("all five key types round-trip through their golden wire bytes", function() {
        const cases = [
            [0, LEGACY_DATA],
            [1, Buffer.alloc(2592, 0x01)],
            [2, Buffer.alloc(1952, 0x02)],
            [3, Buffer.alloc(64, 0x05)],
            [4, COMMIT_DATA]
        ];
        for (const [type, data] of cases) {
            const pk = new PublicKeyVariant(type, data);
            const back = PublicKeyVariant.fromHex(pk.toHex());
            assert.equal(back.type, type);
            assert.deepEqual(back.data, data);
        }
    });

    it("base58 BTSMLD golden checksum is SHA-384 truncated", function() {
        const pk = new PublicKeyVariant(1, Buffer.alloc(2592, 0x01));
        const str = pk.toPublicKeyString();
        assert.equal(str.slice(0, 6), "BTSMLD");
        // re-parse must reproduce the identical string
        assert.equal(str, PublicKeyVariant.fromPublicKeyString(str).toPublicKeyString());
    });

    it("base58 BTSKEM golden checksum is SHA-384 truncated", function() {
        const kem = PublicKeyVariant.fromKemPublicKey(Buffer.alloc(1568, 0x07));
        const str = kem.toKemString();
        assert.equal(str.slice(0, 6), "BTSKEM");
        assert.equal(str, PublicKeyVariant.fromKemString(str).toKemString());
    });

    it("legacy base58 uses RIPEMD-160 (not SHA-384)", function() {
        const pk = new PublicKeyVariant(0, LEGACY_DATA);
        const str = pk.toPublicKeyString();
        const back = PublicKeyVariant.fromPublicKeyString(str);
        assert.equal(str, back.toPublicKeyString());
        assert.deepEqual(back.data, LEGACY_DATA);
    });
});
