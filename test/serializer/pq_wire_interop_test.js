import {ops, types} from "../../lib/serializer";
import assert from "assert";
import fixtures from "../fixtures/pq_wire_interop.json";

// AX-J1: byte-identical wire format between core and the JS serializer.
//
// `test/fixtures/pq_wire_interop.json` is produced by
// tooling/build_pq_wire_interop.sh, which packs the same values with the C++
// protocol serializer in the current PQ format. A mismatch here means the
// generated operations.js or a hand-written PQ type no longer matches core.
//
// The default wire format is current (AR9-019): gated PQ fields serialize
// without a scope wrapper, while legacy is opted into per-scope for replay.
describe("core/JS PQ wire interop (AX-J1)", function () {
    const PQ_KEY = Buffer.alloc(2592, 0x11); // ML-DSA-87 tag 0 (2592 bytes)
    const PQ_KEM_KEY = Buffer.alloc(1568, 0x11); // ML-KEM-1024 tag 0 (1568 bytes)

    const authority = {
        weight_threshold: 1,
        account_auths: [],
        key_auths: [],
        address_auths: [],
        pq_key_auths: [[[0, PQ_KEY], 1]],
    };

    it("default format emits gated PQ fields matching the latched core fixture", function () {
        const hex = types.scoped_pq_format(
            "current",
            () => ops.authority.toHex(authority)
        );
        assert.equal(hex, fixtures.authority_pq);
    });

    it("authority with pq_key_auths matches core", function () {
        const hex = types.scoped_pq_format(
            "current",
            () => ops.authority.toHex(authority)
        );
        assert.equal(hex, fixtures.authority_pq);
    });

    it("signed_transaction with a PQ signature matches core", function () {
        const trx = {
            ref_block_num: 1,
            ref_block_prefix: 12345,
            expiration: new Date(1767225600 * 1000),
            operations: [],
            extensions: [],
            signatures: [],
            pq_signatures: [[0, Buffer.alloc(32), Buffer.alloc(4627, 0x42)]],
        };
        const hex = types.scoped_pq_format(
            "current",
            () => ops.signed_transaction.toHex(trx)
        );
        assert.equal(hex, fixtures.signed_transaction_pq);
    });

    it("unblind_to_pq_account_operation matches core", function () {
        const op = {
            fee: {amount: 0, asset_id: "1.3.0"},
            amount: {amount: 1000000, asset_id: "1.3.0"},
            inputs: [],
            to: "1.2.3",
            pq_memo_key: [0, PQ_KEM_KEY],
            blinding_factor: Buffer.alloc(32),
        };
        const hex = types.scoped_pq_format(
            "current",
            () => ops.unblind_to_pq_account_operation.toHex(op)
        );
        assert.equal(hex, fixtures.unblind_to_pq_account);
    });

    it("account_migrate_pq matches core", function () {
        const op = {
            fee: {amount: 0, asset_id: "1.3.0"},
            account: "1.2.3",
            owner: authority,
            active: authority,
            new_memo_key: [0, PQ_KEM_KEY],
            migrate_address_auths: false,
            address_keys: [],
        };
        const hex = types.scoped_pq_format(
            "current",
            () => ops.account_migrate_pq.toHex(op)
        );
        assert.equal(hex, fixtures.account_migrate_pq);
    });

    it("decodes the core fixture bytes back through the JS serializer", function () {
        const back = types.scoped_pq_format("current", () =>
            ops.account_migrate_pq.fromHex(fixtures.account_migrate_pq)
        );
        assert.equal(back.account, 3);
        assert.equal(back.owner.weight_threshold, 1);
        assert.deepEqual(Buffer.from(back.owner.pq_key_auths[0][0][1]), PQ_KEY);
        assert.deepEqual(Buffer.from(back.new_memo_key[1]), PQ_KEM_KEY);
    });
});
