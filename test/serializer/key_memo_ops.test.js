import {ops, types} from "../../lib/serializer";
import assert from "assert";
import Convert from "../../lib/serializer/src/convert";

const optional = types.optional;

describe("key_memo_data op fields (WP-F2)", function () {
    const PQ_KEM_KEY_DATA = Buffer.alloc(1568, 0x42);
    const PQ_KEM_KEY = [0, PQ_KEM_KEY_DATA];
    const SENDER_EK = Buffer.alloc(1568, 0x43);
    const KEM_CT = Buffer.alloc(1568, 0x44);
    const NONCE = Buffer.alloc(12, 0x45);
    const AEAD_CT = Buffer.from([0x46, 0x47, 0x48]);

    const validKeyMemo = {
        version: 1,
        recipient_kem: PQ_KEM_KEY,
        sender_ek: SENDER_EK,
        kem_ct: KEM_CT,
        nonce: NONCE,
        aead_ct: AEAD_CT,
    };

    const validMemo = {
        from: "BTS" + Buffer.alloc(32, 0x42).toString("hex") + "5H",
        to: "BTS" + Buffer.alloc(32, 0x43).toString("hex") + "5H",
        nonce: 1,
        message: "test",
    };

    it("key_transfer round-trips with key_memo present", function () {
        const obj = {
            fee: {amount: 100000, asset_id: "1.3.0"},
            from: "1.2.1",
            to_key_hash: Buffer.alloc(20, 0x42).toString("hex"),
            amount: {amount: 5000, asset_id: "1.3.0"},
            key_memo: validKeyMemo,
            extensions: [],
        };
        const hex = Convert(ops.key_transfer).toHex(obj);
        const parsed = Convert(ops.key_transfer).fromHex(hex);
        assert.equal(parsed.key_memo.version, 1);
        assert.equal(parsed.key_memo.recipient_kem[0], 0);
        assert.equal(parsed.key_memo.sender_ek.length, 1568);
    });

    it("key_transfer round-trips with key_memo absent", function () {
        const obj = {
            fee: {amount: 100000, asset_id: "1.3.0"},
            from: "1.2.1",
            to_key_hash: Buffer.alloc(20, 0x42).toString("hex"),
            amount: {amount: 5000, asset_id: "1.3.0"},
            extensions: [],
        };
        const hex = Convert(ops.key_transfer).toHex(obj);
        const parsed = Convert(ops.key_transfer).fromHex(hex);
        assert.equal(parsed.key_memo, undefined);
    });

    it("optional(key_memo_data) serializes as 0x00 when absent", function () {
        const hex = Convert(optional(ops.key_memo_data)).toHex(undefined);
        assert.equal(hex, "00");
    });

    it("optional(key_memo_data) serializes as 0x01 + payload when present", function () {
        const payload = Convert(ops.key_memo_data).toHex(validKeyMemo);
        const hex = Convert(optional(ops.key_memo_data)).toHex(validKeyMemo);
        assert.equal(hex.slice(0, 2), "01");
        assert.equal(hex.slice(2), payload);
    });
});
