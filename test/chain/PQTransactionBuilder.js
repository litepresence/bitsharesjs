import {TransactionBuilder} from "../../lib";
import {ops, types} from "../../lib/serializer";
import {PublicKeyVariant} from "../../lib/ecc";
import {buildPqKeyAuths} from "../../lib/chain/pq-authority";
import assert from "assert";
import ChainTypes from "../../lib/chain/src/ChainTypes";

describe("PQTransactionBuilder", function () {
    describe("operation registration", function () {
        it("unblind_to_pq_account_operation is registered in ChainTypes with id 78", function () {
            assert.equal(
                ChainTypes.operations.unblind_to_pq_account_operation,
                78
            );
        });

        it("deprecated alias unblind_to_pq_account still resolves to id 78", function () {
            assert.equal(ChainTypes.operations.unblind_to_pq_account, 78);
        });

        it("account_migrate_pq is registered in ChainTypes with id 79", function () {
            assert.equal(ChainTypes.operations.account_migrate_pq, 79);
        });

        it("recovery_commitment is registered in ChainTypes with id 80", function () {
            assert.equal(ChainTypes.operations.recovery_commitment, 80);
        });

        it("account_migrate_pq is available in the serializer ops", function () {
            assert.ok(ops.account_migrate_pq);
            assert.equal(typeof ops.account_migrate_pq.toHex, "function");
        });

        it("unblind_to_pq_account_operation is available in the serializer ops", function () {
            assert.ok(ops.unblind_to_pq_account_operation);
            assert.equal(
                typeof ops.unblind_to_pq_account_operation.toHex,
                "function"
            );
        });

        it("deprecated alias unblind_to_pq_account resolves to the same serializer", function () {
            assert.equal(
                ops.unblind_to_pq_account,
                ops.unblind_to_pq_account_operation
            );
        });

        it("serializes account_migrate_pq with PQ authority keys", function () {
            const ownerKey = Buffer.alloc(2592, 0x01); // ML-DSA-87, tag 0
            const activeKey = Buffer.alloc(2592, 0x02); // ML-DSA-87, tag 0
            const memoKey = Buffer.alloc(1568, 0x03); // ML-KEM-1024 EK
            const object = types.scoped_pq_format("current", () => ops.account_migrate_pq.fromObject({
                fee: {amount: 0, asset_id: 0},
                account: "1.2.123",
                owner: {
                    weight_threshold: 1,
                    account_auths: [],
                    key_auths: [],
                    address_auths: [],
                    pq_key_auths: [[[0, ownerKey], 1]],
                },
                active: {
                    weight_threshold: 1,
                    account_auths: [],
                    key_auths: [],
                    address_auths: [],
                    pq_key_auths: [[[0, activeKey], 1]],
                },
                new_memo_key: [0, memoKey],
                migrate_address_auths: false,
                address_keys: [],
            }));
            const hex = types.scoped_pq_format(
                "current",
                () => ops.account_migrate_pq.toHex(object)
            );
            const back = types.scoped_pq_format("current", () => ops.account_migrate_pq.fromHex(hex));
            assert.equal(back.account, 123);
            assert.equal(back.owner.weight_threshold, 1);
            assert.equal(back.owner.pq_key_auths.length, 1);
            assert.deepEqual(back.owner.pq_key_auths[0][0][0], 0);
            assert.deepEqual(
                Buffer.from(back.owner.pq_key_auths[0][0][1]),
                ownerKey
            );
            assert.deepEqual(back.owner.pq_key_auths[0][1], 1);
            assert.deepEqual(back.new_memo_key[0], 0);
            assert.deepEqual(Buffer.from(back.new_memo_key[1]), memoKey);
            // round-trip through hex preserves the wire format
            assert.equal(
                types.scoped_pq_format("current", () => ops.account_migrate_pq.toHex(back)),
                hex
            );
        });

        it("serializes unblind_to_pq_account_operation", function () {
            const memoKey = Buffer.alloc(1568, 0x03); // ML-KEM-1024 EK
            const object = ops.unblind_to_pq_account_operation.fromObject({
                fee: {amount: 0, asset_id: 0},
                amount: {amount: 1000, asset_id: 0},
                inputs: [],
                to: "1.2.124",
                pq_memo_key: [0, memoKey],
                blinding_factor: Buffer.alloc(32, 0x04),
            });
            const hex = ops.unblind_to_pq_account_operation.toHex(object);
            const back = ops.unblind_to_pq_account_operation.fromHex(hex);
            assert.equal(back.to, 124);
            assert.deepEqual(back.blinding_factor, Buffer.alloc(32, 0x04));
            // round-trip through hex preserves the wire format
            assert.equal(ops.unblind_to_pq_account_operation.toHex(back), hex);
        });

        it("deprecated alias serializes identically", function () {
            const memoKey = Buffer.alloc(1568, 0x03); // ML-KEM-1024 EK
            const object = ops.unblind_to_pq_account.fromObject({
                fee: {amount: 0, asset_id: 0},
                amount: {amount: 1000, asset_id: 0},
                inputs: [],
                to: "1.2.124",
                pq_memo_key: [0, memoKey],
                blinding_factor: Buffer.alloc(32, 0x04),
            });
            assert.equal(
                ops.unblind_to_pq_account.toHex(object),
                ops.unblind_to_pq_account_operation.toHex(object)
            );
        });
    });

    describe("TransactionBuilder.add_account_migrate_pq_operation", function () {
        it("adds operation id 79 with a constructed instance", function () {
            const builder = new TransactionBuilder();
            const ownerKey = PublicKeyVariant.fromObject([
                0,
                Buffer.alloc(2592, 0x01).toString("hex"),
            ]);
            const memoKey = PublicKeyVariant.fromKemPublicKey(
                Buffer.alloc(1568, 0x03)
            );
            let op;
            types.scoped_pq_format("current", () => {
                builder.add_account_migrate_pq_operation("1.2.123", {
                    owner: {
                        weight_threshold: 1,
                        account_auths: [],
                        key_auths: [],
                        address_auths: [],
                        pq_key_auths: [[[ownerKey.type, ownerKey.data], 1]],
                    },
                    new_memo_key: memoKey,
                });
                op = builder.operations[0][1];
            });
            assert.equal(builder.operations.length, 1);
            assert.equal(builder.operations[0][0], 79);
            assert.equal(op.account, 123);
            assert.equal(op.owner.weight_threshold, 1);
            assert.equal(op.owner.pq_key_auths.length, 1);
            assert.deepEqual(op.new_memo_key[0], 0);
            assert.deepEqual(Buffer.from(op.new_memo_key[1]), memoKey.data);
        });

        it("throws after finalize", function () {
            const builder = new TransactionBuilder();
            builder.tr_buffer = Buffer.alloc(0);
            assert.throws(() =>
                builder.add_account_migrate_pq_operation("1.2.123", {})
            );
        });
    });

    describe("TransactionBuilder.add_pq_signature", function () {
        it("stores a SignatureVariant", function () {
            const builder = new TransactionBuilder();
            const sig =
                new (require("../../lib/ecc/src/SignatureVariant").default)(
                    0,
                    Buffer.alloc(32),
                    Buffer.alloc(4627, 0x05)
                );
            builder.add_pq_signature(sig);
            assert.equal(builder.pq_signatures.length, 1);
            assert.equal(builder.pq_signatures[0].type, 0);
            assert.deepEqual(builder.pq_signatures[0].sig, sig.sig);
        });

        it("rejects non-SignatureVariant", function () {
            const builder = new TransactionBuilder();
            assert.throws(() =>
                builder.add_pq_signature({type: 0, data: Buffer.alloc(5)})
            );
        });

        it("throws after signed", function () {
            const builder = new TransactionBuilder();
            builder.signed = true;
            assert.throws(() =>
                builder.add_pq_signature(
                    new (require("../../lib/ecc/src/SignatureVariant").default)(
                        1,
                        Buffer.alloc(32),
                        Buffer.alloc(5)
                    )
                )
            );
        });
    });

    describe("BLOCKER-8: broadcast includes PQ signatures", function () {
        it("serializes pq_signatures as [type, key_ref, sig] arrays under current format", function () {
            const builder = new TransactionBuilder();
            builder.expiration = 1600000000;
            builder.ref_block_num = 1;
            builder.ref_block_prefix = 0x01020304;
            builder.operations = [[0, {amount: {amount: 0, asset_id: 0}, fee: {amount: 0, asset_id: 0}, from: "1.2.0", to: "1.2.1"}]];

            const sig = new (require("../../lib/ecc/src/SignatureVariant").default)(
                0,
                Buffer.alloc(32, 0x42),
                Buffer.alloc(4627, 0x05)
            );
            builder.add_pq_signature(sig);

            const tr_object = types.scoped_pq_format("current", () =>
                builder.serialize()
            );

            assert.ok(tr_object.pq_signatures, "pq_signatures should be present");
            assert.equal(tr_object.pq_signatures.length, 1);
            const [type, key_ref, sig_bytes] = tr_object.pq_signatures[0];
            assert.equal(type, 0);
            assert.deepEqual(Buffer.from(key_ref), Buffer.alloc(32, 0x42));
            assert.deepEqual(Buffer.from(sig_bytes), Buffer.alloc(4627, 0x05));
        });

        it("legacy format returns raw SignatureVariant objects (no wire conversion)", function () {
            const builder = new TransactionBuilder();
            builder.expiration = 1600000000;
            builder.ref_block_num = 1;
            builder.ref_block_prefix = 0x01020304;
            builder.operations = [[0, {amount: {amount: 0, asset_id: 0}, fee: {amount: 0, asset_id: 0}, from: "1.2.0", to: "1.2.1"}]];

            const sig = new (require("../../lib/ecc/src/SignatureVariant").default)(
                0,
                Buffer.alloc(32, 0x42),
                Buffer.alloc(4627, 0x05)
            );
            builder.add_pq_signature(sig);

            const tr_object = builder.serialize();
            assert.ok(tr_object.pq_signatures);
            assert.equal(tr_object.pq_signatures.length, 1);
            assert.ok(tr_object.pq_signatures[0] instanceof require("../../lib/ecc/src/SignatureVariant").default);
        });
    });

    describe("buildPqKeyAuths", function () {
        const mldsaKey = PublicKeyVariant.fromObject([
            0,
            Buffer.alloc(2592, 0x01),
        ]);
        const slhdsaKey = PublicKeyVariant.fromObject([
            2,
            Buffer.alloc(32, 0x02),
        ]);

        it("builds [[tag, data], weight] pairs from PublicKeyVariant instances", function () {
            const auths = buildPqKeyAuths([mldsaKey], [1]);
            assert.deepEqual(auths, [[[0, Buffer.alloc(2592, 0x01)], 1]]);
        });

        it("builds multiple keys with different weights", function () {
            const auths = buildPqKeyAuths([mldsaKey, slhdsaKey], [1, 2]);
            assert.deepEqual(auths[0], [[0, Buffer.alloc(2592, 0x01)], 1]);
            assert.deepEqual(auths[1], [[2, Buffer.alloc(32, 0x02)], 2]);
        });

        it("accepts [tag, data] pairs instead of PublicKeyVariant", function () {
            const auths = buildPqKeyAuths([[0, Buffer.alloc(2592, 0x01)]], [5]);
            assert.deepEqual(auths, [[[0, Buffer.alloc(2592, 0x01)], 5]]);
        });

        it("uses zero weight for undefined weight", function () {
            const auths = buildPqKeyAuths([mldsaKey], [undefined]);
            assert.deepEqual(auths[0][1], 0);
        });

        it("throws when keys is not an array", function () {
            assert.throws(() => buildPqKeyAuths(null, []));
        });

        it("throws when weights is not an array", function () {
            assert.throws(() => buildPqKeyAuths([], null));
        });

        it("throws when keys and weights lengths differ", function () {
            assert.throws(() => buildPqKeyAuths([mldsaKey], [1, 2]));
        });
    });

    describe("TransactionBuilder.addPqKeyAuth", function () {
        it("collects PQ key auths", function () {
            const builder = new TransactionBuilder();
            const key = PublicKeyVariant.fromObject([
                0,
                Buffer.alloc(2592, 0x01),
            ]);
            builder.addPqKeyAuth(key, 5);
            const auths = builder.getPqKeyAuths();
            assert.equal(auths.length, 1);
            assert.equal(auths[0][0], key);
            assert.equal(auths[0][1], 5);
        });

        it("rejects non-PublicKeyVariant", function () {
            const builder = new TransactionBuilder();
            assert.throws(() =>
                builder.addPqKeyAuth({type: 0, data: Buffer.alloc(5)}, 1)
            );
        });

        it("rejects negative weight", function () {
            const builder = new TransactionBuilder();
            const key = PublicKeyVariant.fromObject([
                0,
                Buffer.alloc(2592, 0x01),
            ]);
            assert.throws(() => builder.addPqKeyAuth(key, -1));
        });
    });
});
