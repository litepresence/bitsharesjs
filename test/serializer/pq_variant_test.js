import {types, Serializer} from "../../lib";
import {PublicKeyVariant, SignatureVariant} from "../../lib/ecc";
import assert from "assert";
import {ChainConfig} from "bitsharesjs-ws";

describe("PQ variant serializer types", function () {
    before(function () {
        ChainConfig.reset();
    });

    describe("Types.public_key_variant", function () {
        it("serializes [tag][len][data] matching PublicKeyVariant.toBuffer", function () {
            const data = Buffer.alloc(2592, 0x01);
            const pk = new PublicKeyVariant(0, data);
            const expected = pk.toBuffer();
            const ser = new Serializer("test_pk", {
                key: types.public_key_variant,
            });
            const obj = ser.fromObject({key: [0, data]});
            assert.deepEqual(obj.key, [0, data]);
            const hex = ser.toHex({key: [0, data]});
            assert.equal(hex, expected.toString("hex"));
            const back = ser.fromHex(hex);
            assert.deepEqual(back.key, [0, data]);
            assert.equal(back.key[0], 0);
            assert.deepEqual(Buffer.from(back.key[1]), data);
        });

        it("defaults to tag 0 ML-DSA-87 key", function () {
            const ser = new Serializer("test_pk", {
                key: types.public_key_variant,
            });
            const def = ser.toObject({}, {use_default: true});
            assert.deepEqual(def.key, [
                0,
                types.public_key_variant.st_operations[0].toObject(undefined, {
                    use_default: true,
                }),
            ]);
        });

        it("accepts every canonical PQ key tag", function () {
            const cases = [
                [0, Buffer.alloc(2592, 0x01)], // ML-DSA-87
                [1, Buffer.alloc(1952, 0x02)], // ML-DSA-65
                // SLH-DSA: parameter-set byte 0x00 (128s) then 32 bytes
                [
                    2,
                    Buffer.concat([
                        Buffer.from([0x00]),
                        Buffer.alloc(32, 0x03),
                    ]),
                ],
                [3, Buffer.alloc(32, 0x04)], // SHA-256 commitment
            ];
            const ser = new Serializer("test_pk", {
                key: types.public_key_variant,
            });
            for (const [tag, data] of cases) {
                const back = ser.fromHex(ser.toHex({key: [tag, data]}));
                assert.equal(back.key[0], tag);
                assert.deepEqual(Buffer.from(back.key[1]), data);
            }
        });

        it("round-trips authority with two PQ keys byte-identically (Deepseek JS-03)", function () {
            // Two ML-DSA-87 keys (same tag 0, different data) in pq_key_auths map.
            // The map validate must not treat same-tag entries as duplicates.
            // Runs under current PQ format since pq_key_auths is a gated field.
            const pk1 = Buffer.alloc(2592, 0x01);
            const pk2 = Buffer.alloc(2592, 0x02);
            const authSer = new Serializer("test_auth", {
                weight_threshold: types.uint64,
                account_auths: types.map(types.protocol_id_type("account"), types.uint64),
                key_auths: types.map(types.public_key, types.uint64),
                address_auths: types.map(types.address, types.uint64),
                pq_key_auths: types.pq_gated(types.map(types.public_key_variant, types.uint16)),
            });
            const obj = {
                weight_threshold: 1,
                account_auths: [],
                key_auths: [],
                address_auths: [],
                pq_key_auths: [
                    [[0, pk1], 10],
                    [[0, pk2], 20],
                ],
            };
            const hex = types.scoped_pq_format("current", () => authSer.toHex(obj));
            const back = types.scoped_pq_format("current", () => authSer.fromHex(hex));
            assert.equal(back.pq_key_auths.length, 2);
            assert.deepEqual(back.pq_key_auths[0][0], [0, pk1]);
            assert.deepEqual(back.pq_key_auths[0][1], 10);
            assert.deepEqual(back.pq_key_auths[1][0], [0, pk2]);
            assert.deepEqual(back.pq_key_auths[1][1], 20);
            // Re-serializing must produce byte-identical output
            assert.equal(types.scoped_pq_format("current", () => authSer.toHex(back)), hex);
        });

        it("rejects wrong-size PQ key data (bounded codec)", function () {
            const ser = new Serializer("test_pk", {
                key: types.public_key_variant,
            });
            // ML-DSA-87 requires exactly 2592 bytes; 100 bytes must be rejected
            assert.throws(() =>
                ser.toHex({key: [0, Buffer.alloc(100, 0x01)]})
            );
            // SHA-256 commitment requires exactly 32 bytes; 64 bytes must be rejected
            assert.throws(() =>
                ser.toHex({key: [3, Buffer.alloc(64, 0x01)]})
            );
        });
    });

    describe("Types.signature_variant", function () {
        it("serializes [tag][key_ref][sig] matching SignatureVariant.toBuffer", function () {
            const keyRef = Buffer.alloc(32, 0x01);
            const data = Buffer.alloc(4627, 0x05);
            const sig = new SignatureVariant(0, keyRef, data);
            const expected = sig.toBuffer();
            const ser = new Serializer("test_sig", {
                sig: types.signature_variant,
            });
            const hex = ser.toHex({sig: [0, keyRef, data]});
            assert.equal(hex, expected.toString("hex"));
            const back = ser.fromHex(hex);
            assert.equal(back.sig[0], 0);
            assert.deepEqual(Buffer.from(back.sig[1]), keyRef);
            assert.deepEqual(Buffer.from(back.sig[2]), data);
        });

        it("accepts the hybrid signature tag 3", function () {
            const keyRef = Buffer.alloc(32, 0x03);
            const data = Buffer.alloc(4692, 0x06);
            const ser = new Serializer("test_sig", {
                sig: types.signature_variant,
            });
            const back = ser.fromHex(ser.toHex({sig: [3, keyRef, data]}));
            assert.equal(back.sig[0], 3);
            assert.deepEqual(Buffer.from(back.sig[1]), keyRef);
            assert.deepEqual(Buffer.from(back.sig[2]), data);
        });

        it("rejects a wrong-size signature for the tag", function () {
            const ser = new Serializer("test_sig", {
                sig: types.signature_variant,
            });
            assert.throws(() =>
                ser.toHex({sig: [0, Buffer.alloc(32), Buffer.alloc(5)]})
            );
        });

        it("accepts absent signature tag 0xFF", function () {
            const ser = new Serializer("test_sig", {
                sig: types.signature_variant,
            });
            const keyRef = Buffer.alloc(32, 0x01);
            const hex = ser.toHex({sig: [0xFF, keyRef, Buffer.alloc(0)]});
            const back = ser.fromHex(hex);
            assert.equal(back.sig[0], 0xFF);
            assert.deepEqual(Buffer.from(back.sig[1]), keyRef);
            assert.deepEqual(Buffer.from(back.sig[2]), Buffer.alloc(0));
        });
    });
});
