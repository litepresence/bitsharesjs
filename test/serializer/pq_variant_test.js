import {types, Serializer} from "../../lib";
import {PublicKeyVariant, SignatureVariant} from "../../lib/ecc";
import assert from "assert";
import {ChainConfig} from "bitsharesjs-ws";

describe("PQ variant serializer types", function() {
    before(function() {
        ChainConfig.reset();
    });

    describe("Types.public_key_variant", function() {
        it("serializes [tag][len][data] matching PublicKeyVariant.toBuffer", function() {
            const data = Buffer.alloc(2592, 0x01);
            const pk = new PublicKeyVariant(1, data);
            const expected = pk.toBuffer();
            const ser = new Serializer("test_pk", {key: types.public_key_variant});
            const obj = ser.fromObject({key: [1, data]});
            assert.deepEqual(obj.key, [1, data]);
            const hex = ser.toHex({key: [1, data]});
            assert.equal(hex, expected.toString("hex"));
            const back = ser.fromHex(hex);
            assert.deepEqual(back.key, [1, data]);
            assert.equal(back.key[0], 1);
            assert.deepEqual(Buffer.from(back.key[1]), data);
        });

        it("defaults to tag 0 legacy key", function() {
            const ser = new Serializer("test_pk", {key: types.public_key_variant});
            const def = ser.toObject({}, {use_default: true});
            assert.deepEqual(def.key, [0, types.bytes().toObject(undefined, {use_default: true})]);
        });
    });

    describe("Types.signature_variant", function() {
        it("serializes [tag][len][data] matching SignatureVariant.toBuffer", function() {
            const data = Buffer.alloc(4627, 0x05);
            const sig = new SignatureVariant(1, data);
            const expected = sig.toBuffer();
            const ser = new Serializer("test_sig", {sig: types.signature_variant});
            const hex = ser.toHex({sig: [1, data]});
            assert.equal(hex, expected.toString("hex"));
            const back = ser.fromHex(hex);
            assert.deepEqual(back.sig, [1, data]);
        });
    });
});
