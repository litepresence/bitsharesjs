import {PublicKeyVariant, SignatureVariant} from "../../lib/ecc";
import assert from "assert";
import {ChainConfig} from "bitsharesjs-ws";

describe("PQVariant", function() {
    before(function() {
        ChainConfig.reset();
    });

    describe("PublicKeyVariant varbytes", function() {
        it("serializes legacy secp256k1 key [type][len][data]", function() {
            const data = Buffer.from("aa".repeat(33), "hex");
            const pk = new PublicKeyVariant(0, data);
            const buf = pk.toBuffer();
            assert.equal(buf.length, 1 + 1 + 33);
            assert.equal(buf.readUInt8(0), 0);
            assert.equal(buf.readUInt8(1), 33);
            assert.deepEqual(buf.slice(2), data);
        });

        it("serializes ML-DSA-87 key with 2-byte length varint", function() {
            const data = Buffer.alloc(2592, 0x01);
            const pk = new PublicKeyVariant(1, data);
            const buf = pk.toBuffer();
            assert.equal(buf.length, 1 + 2 + 2592); // varint(1)=1, varint(2592)=2
            assert.equal(buf.readUInt8(0), 1);
            assert.deepEqual(buf.slice(3), data);
        });

        it("round-trips through fromBuffer", function() {
            const cases = [
                [0, Buffer.from("ff".repeat(33), "hex")],
                [1, Buffer.alloc(2592, 0x02)],
                [2, Buffer.alloc(1952, 0x03)],
                [3, Buffer.alloc(64, 0x04)],
                [4, Buffer.alloc(32, 0x05)]
            ];
            for (const [type, data] of cases) {
                const pk = new PublicKeyVariant(type, data);
                const back = PublicKeyVariant.fromBuffer(pk.toBuffer());
                assert.equal(back.type, type);
                assert.deepEqual(back.data, data);
            }
        });

        it("round-trips through bytebuffer", function() {
            const ByteBuffer = require("bytebuffer");
            const b = new ByteBuffer(ByteBuffer.DEFAULT_CAPACITY, ByteBuffer.LITTLE_ENDIAN);
            const pk = new PublicKeyVariant(1, Buffer.alloc(2592, 0x09));
            pk.appendByteBuffer(b);
            const back = PublicKeyVariant.fromByteBuffer(b.copy(0, b.offset));
            assert.equal(back.type, 1);
            assert.deepEqual(back.data, pk.data);
        });

        it("rejects non-buffer data", function() {
            assert.throws(() => new PublicKeyVariant(1, "not-a-buffer"));
        });
    });

    describe("PublicKeyVariant base58 (BTSMLD / BTSKEM + SHA-384)", function() {
        it("encodes ML-DSA key with BTSMLD prefix and SHA-384 checksum", function() {
            const data = Buffer.alloc(2592, 0x01);
            const pk = new PublicKeyVariant(1, data);
            const str = pk.toPublicKeyString();
            assert.equal(str.slice(0, 6), "BTSMLD");
            const back = PublicKeyVariant.fromPublicKeyString(str);
            assert.equal(back.type, 1);
            assert.deepEqual(back.data, data);
            assert.equal(str, back.toPublicKeyString());
        });

        it("encodes legacy key with configured prefix and RIPEMD-160 checksum", function() {
            const data = Buffer.from("cc".repeat(33), "hex");
            const pk = new PublicKeyVariant(0, data);
            const str = pk.toPublicKeyString(); // ChainConfig default prefix
            const back = PublicKeyVariant.fromPublicKeyString(str);
            assert.equal(back.type, 0);
            assert.deepEqual(back.data, data);
        });

        it("encodes ML-KEM key with BTSKEM prefix", function() {
            const kem = PublicKeyVariant.fromKemPublicKey(Buffer.alloc(1568, 0x02));
            const str = kem.toKemString();
            assert.equal(str.slice(0, 6), "BTSKEM");
            const back = PublicKeyVariant.fromKemString(str);
            assert.deepEqual(back.data, kem.data);
            assert.equal(str, back.toKemString());
        });

        it("rejects wrong checksum", function() {
            const pk = new PublicKeyVariant(1, Buffer.alloc(2592, 0x01));
            const str = pk.toPublicKeyString();
            const corrupted = str.slice(0, -1) + (str.slice(-1) === "1" ? "2" : "1");
            assert.throws(() => PublicKeyVariant.fromPublicKeyString(corrupted), /Checksum/);
        });

        it("requires matching prefix", function() {
            const pk = new PublicKeyVariant(1, Buffer.alloc(2592, 0x01));
            const str = pk.toPublicKeyString("BTSMLD");
            assert.throws(() => PublicKeyVariant.fromPublicKeyString(str, "BTSKEM"));
        });
    });

    describe("SignatureVariant varbytes", function() {
        it("serializes legacy signature [type][len][data]", function() {
            const data = Buffer.alloc(65, 0x11);
            const sig = new SignatureVariant(0, data);
            const buf = sig.toBuffer();
            assert.equal(buf.length, 1 + 1 + 65);
            assert.equal(buf.readUInt8(0), 0);
            assert.equal(buf.readUInt8(1), 65);
            assert.deepEqual(buf.slice(2), data);
        });

        it("serializes ML-DSA-87 signature with 2-byte length varint", function() {
            const data = Buffer.alloc(4627, 0x05);
            const sig = new SignatureVariant(1, data);
            const buf = sig.toBuffer();
            assert.equal(buf.length, 1 + 2 + 4627);
            assert.equal(buf.readUInt8(0), 1);
            assert.deepEqual(buf.slice(3), data);
        });

        it("round-trips through fromBuffer", function() {
            const cases = [
                [0, Buffer.alloc(65, 0x11)],
                [1, Buffer.alloc(4627, 0x05)],
                [2, Buffer.alloc(3309, 0x06)],
                [4, Buffer.alloc(32, 0x07)]
            ];
            for (const [type, data] of cases) {
                const sig = new SignatureVariant(type, data);
                const back = SignatureVariant.fromBuffer(sig.toBuffer());
                assert.equal(back.type, type);
                assert.deepEqual(back.data, data);
            }
        });

        it("isPQ flags PQ types", function() {
            assert.equal(new SignatureVariant(0, Buffer.alloc(65)).isPQ(), false);
            assert.equal(new SignatureVariant(1, Buffer.alloc(4627)).isPQ(), true);
            assert.equal(new PublicKeyVariant(0, Buffer.alloc(33)).isPQ(), false);
            assert.equal(new PublicKeyVariant(1, Buffer.alloc(2592)).isPQ(), true);
        });
    });
});
