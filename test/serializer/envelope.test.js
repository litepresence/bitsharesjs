import assert from "assert";
import {ops} from "../../lib/serializer";

describe("transaction envelope serialization", function () {
    it("serializes signed_transaction with PQ signatures", function () {
        const trx = {
            ref_block_num: 1,
            ref_block_prefix: 12345,
            expiration: "2026-01-01T00:00:00",
            operations: [],
            extensions: [],
            signatures: [],
            pq_signatures: [],
        };
        const obj = ops.signed_transaction.toObject(trx);
        assert.ok(Array.isArray(obj.pq_signatures));
        assert.equal(obj.pq_signatures.length, 0);
    });

    it("serializes signed_transaction with a PQ signature", function () {
        const PQ_KEY = Buffer.alloc(32, 0x11);
        const PQ_SIG = Buffer.alloc(4627, 0x42);
        const trx = {
            ref_block_num: 1,
            ref_block_prefix: 12345,
            expiration: "2026-01-01T00:00:00",
            operations: [],
            extensions: [],
            signatures: [],
            pq_signatures: [[0, PQ_KEY, PQ_SIG]],
        };
        const obj = ops.signed_transaction.toObject(trx);
        assert.equal(obj.pq_signatures.length, 1);
        assert.equal(obj.pq_signatures[0][0], 0);
        assert.equal(obj.pq_signatures[0][1].length, 32);
        assert.equal(obj.pq_signatures[0][2].length, 4627);
    });
});
