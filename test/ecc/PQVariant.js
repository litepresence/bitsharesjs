import {PublicKeyVariant, SignatureVariant} from "../../lib/ecc";
import assert from "assert";
import {ChainConfig} from "bitsharesjs-ws";
// Core-produced SLH-DSA-128s wire fixture: fc::raw::pack(pq_public_key_type)
// = tag 2 || FIPS 205 pset 0x03 || 32-byte public key. The key bytes are the
// NIST ACVP sample public key from
// build/fixtures/core/slhdsa128s-keygen.json (backend openssl-3.5).
const CORE_SLH128S_KEY_HEX =
    "0203" +
    "50DB57E8F03F02B7C670E4611F07C8CF3C91E93CD3E8586312337465D64B2056";

describe("PQVariant", function () {
    before(function () {
        ChainConfig.reset();
    });

    describe("PublicKeyVariant varbytes", function () {
        it("serializes ML-DSA-87 key with tag 0 || data (no length prefix)", function () {
            const data = Buffer.alloc(2592, 0x01);
            const pk = new PublicKeyVariant(0, data);
            const buf = pk.toBuffer();
            assert.equal(buf.length, 1 + 2592); // uint8(0)=1, data=2592
            assert.equal(buf.readUInt8(0), 0);
            assert.deepEqual(buf.slice(1), data);
        });

        it("round-trips every canonical key tag through fromBuffer", function () {
            const cases = [
                [0, Buffer.alloc(2592, 0x02)], // ML-DSA-87
                [2, Buffer.alloc(64, 0x04)], // SLH-DSA
                [3, Buffer.alloc(32, 0x05)], // SHA-256 commitment
            ];
            for (const [type, data] of cases) {
                const pk = new PublicKeyVariant(type, data);
                const back = PublicKeyVariant.fromBuffer(pk.toBuffer());
                assert.equal(back.type, type);
                assert.deepEqual(back.data, data);
            }
        });

        it("rejects reserved tag 1 (ML-DSA-65) fromBuffer", function () {
            const buf = Buffer.concat([
                Buffer.from([1]),
                Buffer.alloc(1952, 0x03),
            ]);
            assert.throws(() => PublicKeyVariant.fromBuffer(buf), /ML-DSA-65/);
        });

        it("does not reserve tag 0 for legacy secp256k1", function () {
            // Legacy secp256k1 is a fixed 33-byte type with no PQ tag. The
            // old JS tag table put legacy at 0 and shifted every PQ tag by
            // one; tag 0 now carries ML-DSA-87 data.
            const pk = new PublicKeyVariant(0, Buffer.alloc(2592, 0x02));
            assert.equal(pk.type, 0);
            assert.equal(
                PublicKeyVariant.fromBuffer(pk.toBuffer()).data.length,
                2592
            );
        });

        it("round-trips through bytebuffer", function () {
            const ByteBuffer = require("bytebuffer");
            const b = new ByteBuffer(
                ByteBuffer.DEFAULT_CAPACITY,
                ByteBuffer.LITTLE_ENDIAN
            );
            const pk = new PublicKeyVariant(0, Buffer.alloc(2592, 0x09));
            pk.appendByteBuffer(b);
            const back = PublicKeyVariant.fromByteBuffer(b.copy(0, b.offset));
            assert.equal(back.type, 0);
            assert.deepEqual(back.data, pk.data);
        });

        it("rejects non-buffer data", function () {
            assert.throws(() => new PublicKeyVariant(0, "not-a-buffer"));
        });

        it("serializes both SLH-DSA parameter sets with the spec pset bytes", function () {
            // FIPS 205 parameter-set bytes on the wire: 0x03 = SLH-DSA-128s
            // (32-byte key), 0x07 = SLH-DSA-256s (64-byte key).
            const slh128 = new PublicKeyVariant(2, Buffer.alloc(32, 0x04));
            const wire128 = slh128.toBuffer();
            assert.equal(wire128[0], 2);
            assert.equal(wire128[1], 0x03);
            assert.deepEqual(wire128.slice(2), slh128.data);
            assert.equal(wire128.length, 2 + 32);

            const slh256 = new PublicKeyVariant(2, Buffer.alloc(64, 0x04));
            const wire256 = slh256.toBuffer();
            assert.equal(wire256[0], 2);
            assert.equal(wire256[1], 0x07);
            assert.deepEqual(wire256.slice(2), slh256.data);
            assert.equal(wire256.length, 2 + 64);
        });

        it("decodes the core-produced SLH-DSA-128s key fixture and asserts pset 0x03", function () {
            const wire = Buffer.from(CORE_SLH128S_KEY_HEX, "hex");
            assert.equal(wire.length, 2 + 32);
            assert.equal(wire[0], 2); // SLH-DSA tag
            assert.equal(wire[1], 0x03); // SLH-DSA-128s parameter set
            const key = PublicKeyVariant.fromBuffer(wire);
            assert.equal(key.type, 2);
            assert.deepEqual(key.data, wire.slice(2));
            assert.equal(key.toHex(), CORE_SLH128S_KEY_HEX.toLowerCase());
        });

        it("round-trips two PQ keys together (authority pq_key_auths)", function () {
            // Simulate an authority's pq_key_auths array: [[key1, weight1], [key2, weight2]]
            const k1 = new PublicKeyVariant(0, Buffer.alloc(2592, 0x01)); // ML-DSA-87
            const k2 = new PublicKeyVariant(2, Buffer.alloc(64, 0x04));   // SLH-DSA-256s

            // Serialize both keys together as they would appear in authority pq_key_auths
            const wire = Buffer.concat([
                Buffer.from([k1.type]), k1.data,
                Buffer.from([k2.type]), Buffer.from([0x07]), k2.data, // pset 0x07 = SLH-DSA-256s (64-byte key)
            ]);

            // Deserialize both keys back
            const back1 = PublicKeyVariant.fromBuffer(
                wire.slice(0, 1 + k1.data.length)
            );
            const back2 = PublicKeyVariant.fromBuffer(
                wire.slice(1 + k1.data.length)
            );

            assert.equal(back1.type, 0);
            assert.deepEqual(back1.data, k1.data);
            assert.equal(back2.type, 2);
            assert.deepEqual(back2.data, k2.data);
        });
    });

    describe("PublicKeyVariant base58 (per-algorithm prefix + SHA-384)", function () {
        const cases = [
            ["BTSMLD", 0, Buffer.alloc(2592, 0x01)],
            ["BTSLHS", 2, Buffer.alloc(64, 0x03)],
            ["BTSCOM", 3, Buffer.alloc(32, 0x04)],
        ];

        for (const [prefix, type, data] of cases) {
            it(`encodes tag ${type} with the ${prefix} prefix and recovers the tag`, function () {
                const pk = new PublicKeyVariant(type, data);
                const str = pk.toPublicKeyString();
                assert.equal(str.slice(0, prefix.length), prefix);
                const back = PublicKeyVariant.fromPublicKeyString(str);
                assert.equal(back.type, type);
                assert.deepEqual(back.data, data);
                assert.equal(str, back.toPublicKeyString());
            });
        }

        it("rejects BTSMLD65 public key strings with a reserved, not implemented error", function () {
            // Tag 1 (ML-DSA-65) is recognized as reserved by the prefix table
            // but decoding must fail before returning a PublicKeyVariant.
            assert.throws(
                () => PublicKeyVariant.fromPublicKeyString("BTSMLD65" + "1111"),
                /reserved.*not implemented/i
            );
            assert.throws(
                () => new PublicKeyVariant(1, Buffer.alloc(1952, 0x02)),
                /reserved.*not implemented/i
            );
        });

        it("encodes ML-KEM key with BTSKEM prefix", function () {
            const kem = PublicKeyVariant.fromKemPublicKey(
                Buffer.alloc(1568, 0x02)
            );
            const str = kem.toKemString();
            assert.equal(str.slice(0, 6), "BTSKEM");
            const back = PublicKeyVariant.fromKemString(str);
            assert.deepEqual(back.data, kem.data);
            assert.equal(str, back.toKemString());
        });

        it("rejects an unknown prefix", function () {
            assert.throws(
                () =>
                    PublicKeyVariant.fromPublicKeyString(
                        "BTS1111111111111111111111"
                    ),
                /PQ key prefix/
            );
        });

        it("rejects wrong checksum", function () {
            const pk = new PublicKeyVariant(0, Buffer.alloc(2592, 0x01));
            const str = pk.toPublicKeyString();
            const corrupted =
                str.slice(0, -1) + (str.slice(-1) === "1" ? "2" : "1");
            assert.throws(
                () => PublicKeyVariant.fromPublicKeyString(corrupted),
                /Checksum/
            );
        });

        it("requires matching prefix", function () {
            const pk = new PublicKeyVariant(0, Buffer.alloc(2592, 0x01));
            const str = pk.toPublicKeyString("BTSMLD");
            assert.throws(() =>
                PublicKeyVariant.fromPublicKeyString(str, "BTSKEM")
            );
        });
    });

    describe("SignatureVariant exact-size encoding", function () {
        it("serializes ML-DSA-87 signature with tag 0 || key_ref(32) || sig", function () {
            const keyRef = Buffer.alloc(32, 0x01);
            const data = Buffer.alloc(4627, 0x05);
            const sig = new SignatureVariant(0, keyRef, data);
            const buf = sig.toBuffer();
            // BSIP-137: tag(1) || key_ref(32) || sig(4627), no length prefix
            assert.equal(buf.length, 1 + 32 + 4627);
            assert.equal(buf.readUInt8(0), 0);
            assert.deepEqual(buf.slice(1), Buffer.concat([keyRef, data]));
        });

        it("round-trips every canonical signature tag through fromBuffer", function () {
            const slh = Buffer.alloc(7856, 0x00);
            slh[0] = 0x03; // SLH-DSA-128s parameter set
            const cases = [
                [0, Buffer.alloc(4627, 0x05)], // ML-DSA-87
                [2, slh], // SLH-DSA-128s
                [3, Buffer.alloc(4692, 0x08)], // Hybrid
            ];
            for (const [type, data] of cases) {
                const keyRef = Buffer.alloc(32, type);
                const sig = new SignatureVariant(type, keyRef, data);
                const back = SignatureVariant.fromBuffer(sig.toBuffer());
                assert.equal(back.type, type);
                assert.deepEqual(back.sig, data);
            }
        });

        it("rejects reserved tag 1 (ML-DSA-65) fromBuffer", function () {
            const keyRef = Buffer.alloc(32, 0x01);
            const sig = Buffer.alloc(3309, 0x06);
            const buf = Buffer.concat([
                Buffer.from([1]),
                keyRef,
                sig,
            ]);
            assert.throws(() => SignatureVariant.fromBuffer(buf), /ML-DSA-65/);
        });

        it("constructor rejects signatures whose length does not match the tag", function () {
            const keyRef = Buffer.alloc(32, 0x01);
            // ML-DSA-87 requires exactly 4627 bytes.
            assert.throws(
                () => new SignatureVariant(0, keyRef, Buffer.alloc(10)),
                /4627/
            );
            assert.throws(
                () => new SignatureVariant(0, keyRef, Buffer.alloc(0)),
                /4627/
            );
            assert.throws(
                () => new SignatureVariant(3, keyRef, Buffer.alloc(10)),
                /4692/
            );
            // Absent signature requires empty bytes, and non-empty absent data fails.
            assert.doesNotThrow(
                () => new SignatureVariant(0xff, keyRef, Buffer.alloc(0))
            );
            assert.throws(
                () => new SignatureVariant(0xff, keyRef, Buffer.alloc(1)),
                /empty/
            );
            // Unknown/reserved tags are rejected.
            assert.throws(
                () => new SignatureVariant(4, keyRef, Buffer.alloc(10)),
                /unknown|unsupported/
            );
            assert.throws(
                () => new SignatureVariant(1, keyRef, Buffer.alloc(3309)),
                /reserved/
            );
        });

        it("constructor validates SLH-DSA signature length against the pset byte", function () {
            const keyRef = Buffer.alloc(32, 0x01);
            // Valid SLH-DSA-128s (pset 0x03, total 7856) and SLH-DSA-256s
            // (pset 0x07, total 29792).
            const slh128 = Buffer.alloc(7856, 0x00);
            slh128[0] = 0x03;
            assert.doesNotThrow(
                () => new SignatureVariant(2, keyRef, slh128)
            );
            const slh256 = Buffer.alloc(29792, 0x00);
            slh256[0] = 0x07;
            assert.doesNotThrow(
                () => new SignatureVariant(2, keyRef, slh256)
            );

            // Pset/length mismatches and unsupported psets are rejected.
            const badPset = Buffer.alloc(7856, 0x00);
            badPset[0] = 0x05;
            assert.throws(
                () => new SignatureVariant(2, keyRef, badPset),
                /SLH-DSA|parameter set|pset/
            );
            const badPset256 = Buffer.alloc(29792, 0x00);
            badPset256[0] = 0x06;
            assert.throws(
                () => new SignatureVariant(2, keyRef, badPset256),
                /SLH-DSA|parameter set|pset/
            );
            assert.throws(
                () => new SignatureVariant(2, keyRef, Buffer.alloc(29792, 0x03)),
                /expects 7856|29792/
            );
            assert.throws(
                () => new SignatureVariant(2, keyRef, slh256.slice(0, 7856)),
                /SLH-DSA|7856|29792|parameter set/
            );
            assert.throws(
                () => new SignatureVariant(2, keyRef, Buffer.alloc(0)),
                /SLH-DSA|parameter set|empty/
            );
        });

        it("fromBuffer agrees with constructor validation for SLH-DSA and absent tags", function () {
            const keyRef = Buffer.alloc(32, 0x01);
            const slh = Buffer.alloc(7856, 0x00);
            slh[0] = 0x03;
            const wire = Buffer.concat([Buffer.from([2]), keyRef, slh]);
            const back = SignatureVariant.fromBuffer(wire);
            assert.equal(back.type, 2);
            assert.deepEqual(back.sig, slh);

            const bad = Buffer.concat([
                Buffer.from([2]),
                keyRef,
                Buffer.concat([Buffer.from([0x04]), Buffer.alloc(7855, 0x00)]),
            ]);
            assert.throws(() => SignatureVariant.fromBuffer(bad));
        });

        it("isPQ flags PQ types", function () {
            assert.equal(
                new SignatureVariant(
                    0,
                    Buffer.alloc(32),
                    Buffer.alloc(4627)
                ).isPQ(),
                true
            );
            assert.equal(
                new PublicKeyVariant(0, Buffer.alloc(2592)).isPQ(),
                true
            );
        });
    });
});
