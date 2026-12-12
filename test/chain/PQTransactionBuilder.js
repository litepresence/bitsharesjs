import {TransactionBuilder} from "../../lib";
import {ops} from "../../lib/serializer";
import {PublicKeyVariant} from "../../lib/ecc";
import assert from "assert";
import ChainTypes from "../../lib/chain/src/ChainTypes";

describe("PQTransactionBuilder", function() {
    describe("operation registration", function() {
        it("unblind_to_pq_account_operation is registered in ChainTypes with id 78", function() {
            assert.equal(ChainTypes.operations.unblind_to_pq_account_operation, 78);
        });

        it("account_migrate_pq is registered in ChainTypes with id 79", function() {
            assert.equal(ChainTypes.operations.account_migrate_pq, 79);
        });

        it("account_migrate_pq is available in the serializer ops", function() {
            assert.ok(ops.account_migrate_pq);
            assert.equal(typeof ops.account_migrate_pq.toHex, "function");
        });

        it("unblind_to_pq_account_operation is available in the serializer ops", function() {
            assert.ok(ops.unblind_to_pq_account_operation);
            assert.equal(typeof ops.unblind_to_pq_account_operation.toHex, "function");
        });

        it("serializes account_migrate_pq with variant keys", function() {
            const ownerKey = new PublicKeyVariant(0, Buffer.alloc(2592, 0x01)); // ML-DSA-87
            const activeKey = new PublicKeyVariant(1, Buffer.alloc(1952, 0x02)); // ML-DSA-65
            const object = ops.account_migrate_pq.fromObject({
                fee: {amount: 0, asset_id: 0},
                account: "1.2.123",
                new_owner_threshold: 1,
                // map(key_type, uint16) entries are [key, weight] pairs
                new_owner_keys: [[[ownerKey.type, ownerKey.data], 1]],
                new_active_threshold: 1,
                new_active_keys: [[[activeKey.type, activeKey.data], 1]],
                extensions: []
            });
            const hex = ops.account_migrate_pq.toHex(object);
            const back = ops.account_migrate_pq.fromHex(hex);
            assert.equal(back.account, 123);
            assert.equal(back.new_owner_threshold, 1);
            assert.equal(back.new_active_threshold, 1);
            assert.deepEqual(
                back.new_owner_keys,
                [[[0, ownerKey.data], 1]]
            );
            assert.deepEqual(
                back.new_active_keys,
                [[[1, activeKey.data], 1]]
            );
            // round-trip through hex preserves the varbytes wire format
            assert.equal(ops.account_migrate_pq.toHex(back), hex);
        });

        it("serializes unblind_to_pq_account_operation", function() {
            const memoKey = new PublicKeyVariant(0, Buffer.alloc(2592, 0x03)); // ML-DSA-87
            const object = ops.unblind_to_pq_account_operation.fromObject({
                fee: {amount: 0, asset_id: 0},
                amount: {amount: 1000, asset_id: 0},
                inputs: [],
                to: "1.2.124",
                pq_memo_key: [memoKey.type, memoKey.data],
                blinding_factor: Buffer.alloc(32, 0x04),
                extensions: []
            });
            const hex = ops.unblind_to_pq_account_operation.toHex(object);
            const back = ops.unblind_to_pq_account_operation.fromHex(hex);
            assert.equal(back.to, 124);
            assert.deepEqual(back.blinding_factor, Buffer.alloc(32, 0x04));
            // round-trip through hex preserves the wire format
            assert.equal(ops.unblind_to_pq_account_operation.toHex(back), hex);
        });
    });

    describe("TransactionBuilder.add_account_migrate_pq_operation", function() {
        it("adds operation id 79 with a constructed instance", function() {
            const builder = new TransactionBuilder();
            const ownerKey = PublicKeyVariant.fromObject([0, Buffer.alloc(2592, 0x01).toString("hex")]);
            const activeKey = PublicKeyVariant.fromObject([1, Buffer.alloc(1952, 0x02).toString("hex")]);
            builder.add_account_migrate_pq_operation("1.2.123", {
                new_owner_threshold: 1,
                new_owner_keys: [ownerKey],
                new_active_threshold: 1,
                new_active_keys: [activeKey]
            });
            assert.equal(builder.operations.length, 1);
            assert.equal(builder.operations[0][0], 79);
            const op = builder.operations[0][1];
            assert.equal(op.account, 123);
            assert.equal(op.new_owner_threshold, 1);
            assert.equal(op.new_active_threshold, 1);
        });

        it("throws after finalize", function() {
            const builder = new TransactionBuilder();
            builder.tr_buffer = Buffer.alloc(0);
            assert.throws(() =>
                builder.add_account_migrate_pq_operation("1.2.123", {})
            );
        });
    });

    describe("TransactionBuilder.add_pq_signature", function() {
        it("stores a SignatureVariant", function() {
            const builder = new TransactionBuilder();
            const sig = new (require("../../lib/ecc/src/SignatureVariant").default)(
                0,
                Buffer.alloc(32),
                Buffer.alloc(4627, 0x05)
            );
            builder.add_pq_signature(sig);
            assert.equal(builder.pq_signatures.length, 1);
            assert.equal(builder.pq_signatures[0].type, 0);
            assert.deepEqual(builder.pq_signatures[0].sig, sig.sig);
        });

        it("rejects non-SignatureVariant", function() {
            const builder = new TransactionBuilder();
            assert.throws(() => builder.add_pq_signature({type: 0, data: Buffer.alloc(5)}));
        });

        it("throws after signed", function() {
            const builder = new TransactionBuilder();
            builder.signed = true;
            assert.throws(() => builder.add_pq_signature(new (require("../../lib/ecc/src/SignatureVariant").default)(1, Buffer.alloc(32), Buffer.alloc(5))));
        });
    });
});
