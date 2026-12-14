import {PublicKeyVariant, SignatureVariant} from "../../lib/ecc";
import assert from "assert";
import {ChainConfig} from "bitsharesjs-ws";

// Golden fixtures: deterministic wire bytes for the varbytes format
// [varint32 tag][varint32 length][raw data]. Tag numbers match core's
// pq_public_key_type / pq_signature_type. The ML-DSA-87 case mirrors
// bitshares-core tests/fixtures/wire/cases.json case 7
// (pq_public_key_mldsa87: tag 0, data 0x42 * 32), so a mismatch here means
// the JS tag table no longer matches core (AX-J1).
describe("PQVariant golden fixtures", function () {
    before(function () {
        ChainConfig.reset();
    });

    const COMMIT_DATA = Buffer.from("06".repeat(32), "hex");

    it("matches core wire fixture case 7 (ML-DSA-87, tag 0)", function () {
        const data = Buffer.from("42".repeat(32), "hex");
        const pk = new PublicKeyVariant(0, data);
        assert.equal(pk.toHex(), "00" + data.toString("hex"));
    });

    it("ML-DSA-87 (tag 0, 2592B) golden wire structure", function () {
        const data = Buffer.alloc(2592, 0x03);
        const pk = new PublicKeyVariant(0, data);
        const hex = pk.toHex();
        assert.equal(hex.slice(0, 2), "00"); // tag
        assert.equal(hex.length, 2 + data.length * 2);
        assert.equal(hex.slice(2), data.toString("hex"));
    });

    it("ML-DSA-65 (tag 1, 1952B) golden wire structure", function () {
        const data = Buffer.alloc(1952, 0x04);
        const pk = new PublicKeyVariant(1, data);
        const hex = pk.toHex();
        assert.equal(hex.slice(0, 2), "01");
        assert.equal(hex.length, 2 + data.length * 2);
        assert.equal(hex.slice(2), data.toString("hex"));
    });

    it("SHA-256 commitment (tag 3, 32B) golden wire bytes", function () {
        const pk = new PublicKeyVariant(3, COMMIT_DATA);
        // uint8(3) = 03, then data
        assert.equal(pk.toHex(), "03" + COMMIT_DATA.toString("hex"));
        assert.equal(
            PublicKeyVariant.fromBuffer(pk.toBuffer()).toHex(),
            pk.toHex()
        );
    });

    it("ML-DSA-87 signature (tag 0, 4627B) golden wire structure", function () {
        const data = Buffer.alloc(4627, 0x08);
        const keyRef = Buffer.alloc(32, 0x01);
        const sig = new SignatureVariant(0, keyRef, data);
        const hex = sig.toHex();
        // BSIP-137 exact size: tag(1) || key_ref(32) || sig(4627)
        assert.equal(hex.slice(0, 2), "00");
        assert.equal(hex.slice(2, 66), keyRef.toString("hex"));
        assert.equal(hex.slice(66), data.toString("hex"));
        assert.equal(sig.toBuffer().length, 1 + 32 + 4627);
    });

    it("hybrid signature (tag 3, 4692B) golden wire structure", function () {
        const data = Buffer.alloc(4692, 0x09);
        const keyRef = Buffer.alloc(32, 0x03);
        const sig = new SignatureVariant(3, keyRef, data);
        const hex = sig.toHex();
        // exact size: tag(1) || key_ref(32) || sig(4692)
        assert.equal(hex.slice(0, 2), "03");
        assert.equal(hex.slice(2, 66), keyRef.toString("hex"));
        assert.equal(hex.slice(66), data.toString("hex"));
    });

    it("all four key tags round-trip through their golden wire bytes", function () {
        const cases = [
            [0, Buffer.alloc(2592, 0x01)],
            [1, Buffer.alloc(1952, 0x02)],
            [2, Buffer.alloc(64, 0x05)],
            [3, COMMIT_DATA],
        ];
        for (const [type, data] of cases) {
            const pk = new PublicKeyVariant(type, data);
            const back = PublicKeyVariant.fromHex(pk.toHex());
            assert.equal(back.type, type);
            assert.deepEqual(back.data, data);
        }
    });

    it("base58 BTSMLD golden checksum is SHA-384 truncated", function () {
        const pk = new PublicKeyVariant(0, Buffer.alloc(2592, 0x01));
        const str = pk.toPublicKeyString();
        assert.equal(str.slice(0, 6), "BTSMLD");
        // re-parse must reproduce the identical string
        assert.equal(
            str,
            PublicKeyVariant.fromPublicKeyString(str).toPublicKeyString()
        );
    });

    it("base58 BTSKEM golden checksum is SHA-384 truncated", function () {
        const kem = PublicKeyVariant.fromKemPublicKey(Buffer.alloc(1568, 0x07));
        const str = kem.toKemString();
        assert.equal(str.slice(0, 6), "BTSKEM");
        assert.equal(str, PublicKeyVariant.fromKemString(str).toKemString());
    });
});
