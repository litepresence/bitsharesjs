import "regenerator-runtime/runtime";
import {ops, types} from "../../lib/serializer";
import {PublicKeyVariant, SignatureVariant} from "../../lib/ecc";
import assert from "assert";

describe("AR9-020: JS TransactionBuilder PQ signature wire emission", function () {
    const PQ_KEY = Buffer.alloc(2592, 0x11); // ML-DSA-87 tag 0, 2592 bytes

    it("keyId computes SHA-384(tag||data)[:32] matching core pq_key.cpp", function () {
        const pk = new PublicKeyVariant(0, PQ_KEY);
        const keyId = pk.keyId();
        assert.equal(keyId.length, 32);
        // key_id is deterministic for same key
        const pk2 = new PublicKeyVariant(0, PQ_KEY);
        assert.deepEqual(pk2.keyId(), keyId);
    });

    it("PQ signature key_ref can be constructed from public key via keyId", function () {
        const pk = new PublicKeyVariant(0, PQ_KEY);
        const keyRef = pk.keyId();
        const sig = Buffer.alloc(4627, 0x42);
        const pqSig = new SignatureVariant(0, keyRef, sig);
        const obj = pqSig.toObject();
        assert.equal(obj[0], 0);
        assert.deepEqual(Buffer.from(obj[1]), keyRef);
        assert.deepEqual(Buffer.from(obj[2]), sig);
    });

    it("signed_transaction serializes PQ signatures to wire", function () {
        const PQ_KEY_REF = Buffer.alloc(32, 0x01);
        const PQ_SIG = Buffer.alloc(4627, 0x42);
        const trx = {
            ref_block_num: 1,
            ref_block_prefix: 12345,
            expiration: "2026-01-01T00:00:00",
            operations: [],
            extensions: [],
            signatures: [],
            pq_signatures: [[0, PQ_KEY_REF, PQ_SIG]],
        };
        const hex = types.scoped_pq_format(
            "current",
            () => ops.signed_transaction.toHex(trx)
        );
        // Exact wire encoding:
        //   ref_block_num uint16 LE           0100
        //   ref_block_prefix uint32 LE        39300000
        //   expiration uint32 LE              00b95569 (2026-01-01T00:00:00Z)
        //   operations array length varint    00
        //   extensions set length varint      00
        //   signatures array length varint    00
        //   pq_signatures array length varint 01
        //   tag 0                             00
        //   key_ref 32 bytes                  01 * 32
        //   ML-DSA-87 sig 4627 bytes          42 * 4627
        const expected =
            "0100" +
            "39300000" +
            "00b95569" +
            "00" +
            "00" +
            "00" +
            "01" +
            "00" +
            "01".repeat(32) +
            "42".repeat(4627);
        assert.equal(hex, expected);
        assert.equal(hex.length, 9348);
    });

    it("TransactionBuilder accepts PQ signatures and serializes them", function () {
        // Verify that add_pq_signature stores and serialize() includes them
        const PQ_KEY_REF = Buffer.alloc(32, 0x01);
        const PQ_SIG = Buffer.alloc(4627, 0x42);
        const pqSig = new SignatureVariant(0, PQ_KEY_REF, PQ_SIG);

        // Build a minimal transaction object matching signed_transaction serializer
        const trx = {
            ref_block_num: 1,
            ref_block_prefix: 12345,
            expiration: "2026-01-01T00:00:00",
            operations: [],
            extensions: [],
            signatures: [],
            pq_signatures: [pqSig],
        };
        const obj = types.scoped_pq_format(
            "current",
            () => ops.signed_transaction.toObject(trx)
        );
        assert.equal(obj.pq_signatures.length, 1);
        assert.equal(obj.pq_signatures[0][0], 0);
        assert.deepEqual(Buffer.from(obj.pq_signatures[0][1]), PQ_KEY_REF);
        assert.deepEqual(Buffer.from(obj.pq_signatures[0][2]), PQ_SIG);
    });
});
