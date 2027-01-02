import {ops, types} from "../../lib/serializer";
import assert from "assert";
import Convert from "../../lib/serializer/src/convert";

const key_memo_data = ops.key_memo_data;
const optional = types.optional;

describe("key_memo_data (WP-F1)", function () {
    const PQ_KEM_KEY_DATA = Buffer.alloc(1568, 0x42);
    const PQ_KEM_KEY = [0, PQ_KEM_KEY_DATA]; // [tag, data] = pq_kem_key_type
    const SENDER_EK = Buffer.alloc(1568, 0x43);
    const KEM_CT = Buffer.alloc(1568, 0x44);
    const NONCE = Buffer.alloc(12, 0x45);
    const AEAD_CT = Buffer.from([0x46, 0x47, 0x48]);

    const validMemo = {
        version: 1,
        recipient_kem: PQ_KEM_KEY,
        sender_ek: SENDER_EK,
        kem_ct: KEM_CT,
        nonce: NONCE,
        aead_ct: AEAD_CT,
    };

    it("round-trips through serialize/deserialize", function () {
        const hex = Convert(key_memo_data).toHex(validMemo);
        const parsed = Convert(key_memo_data).fromHex(hex);
        assert.equal(parsed.version, 1);
        assert.equal(parsed.recipient_kem[0], 0);
        assert.equal(parsed.recipient_kem[1].length, 1568);
        assert.equal(parsed.sender_ek.length, 1568);
        assert.equal(parsed.kem_ct.length, 1568);
        assert.equal(parsed.nonce.length, 12);
        assert.equal(parsed.aead_ct.length, 3);
    });

    it("produces wire layout matching fc::raw::pack (varint prefix on all vectors)", function () {
        const hex = Convert(key_memo_data).toHex(validMemo);
        const buf = Buffer.from(hex, "hex");

        // version byte
        assert.equal(buf[0], 1);

        // recipient_kem: tag(1) + data(1568) = 1569 bytes starting at offset 1
        assert.equal(buf[1], 0); // ML-KEM-1024 tag

        // sender_ek: varint32(1568) = 2 bytes (0xA0 0x0C) + 1568 data
        // starts at offset 1 + 1569 = 1570
        const senderEkVarintStart = 1570;
        assert.equal(buf[senderEkVarintStart], 0xa0); // varint byte 1
        assert.equal(buf[senderEkVarintStart + 1], 0x0c); // varint byte 2
        const senderEkStart = 1572;
        for (let i = 0; i < 1568; i++) {
            assert.equal(buf[senderEkStart + i], 0x43);
        }

        // kem_ct: varint32(1568) = 2 bytes + 1568 data
        // starts at offset 1572 + 1568 = 3140
        const kemCtVarintStart = 3140;
        assert.equal(buf[kemCtVarintStart], 0xa0);
        assert.equal(buf[kemCtVarintStart + 1], 0x0c);
        const kemCtStart = 3142;
        for (let i = 0; i < 1568; i++) {
            assert.equal(buf[kemCtStart + i], 0x44);
        }

        // nonce: exact 12 bytes at offset 3142 + 1568 = 4710
        const nonceStart = 4710;
        for (let i = 0; i < 12; i++) {
            assert.equal(buf[nonceStart + i], 0x45);
        }

        // aead_ct: varint32(3) = 1 byte (0x03) + 3 data bytes
        // starts at offset 4710 + 12 = 4722
        const aeadVarintStart = 4722;
        assert.equal(buf[aeadVarintStart], 0x03);
        const aeadStart = 4723;
        assert.equal(buf[aeadStart], 0x46);
        assert.equal(buf[aeadStart + 1], 0x47);
        assert.equal(buf[aeadStart + 2], 0x48);

        // Total: 1 + 1569 + 2 + 1568 + 2 + 1568 + 12 + 1 + 3 = 4726
        assert.equal(buf.length, 4726);
    });

    it("optional(key_memo_data) serializes as 0x00 when absent", function () {
        const hex = Convert(optional(key_memo_data)).toHex(undefined);
        assert.equal(hex, "00");
    });

    it("optional(key_memo_data) serializes as 0x01 + payload when present", function () {
        const payload = Convert(key_memo_data).toHex(validMemo);
        const hex = Convert(optional(key_memo_data)).toHex(validMemo);
        assert.equal(hex.slice(0, 2), "01");
        assert.equal(hex.slice(2), payload);
    });
});
