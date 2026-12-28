/**
 * SDK-6: TransactionBuilder.get_potential_signatures_pq() must call the real
 * core RPC `get_potential_signatures_pq`, not silently delegate to the legacy
 * `get_potential_signatures` RPC.
 *
 * Core exposes `get_potential_signatures_pq` (database_api; reflected at
 * libraries/app/include/graphene/app/database_api.hpp:1316 / :1709), so the
 * JS SDK makes the real PQ discovery call and returns {pubkeys, addys} with
 * addys always empty (PQ keys have no classical address).
 */

import "regenerator-runtime/runtime";
import {describe, it, before, after} from "mocha";
import assert from "assert";
import TransactionBuilder from "../lib/chain/src/TransactionBuilder";
import {Apis} from "bitsharesjs-ws";

function buildFinalizedBuilder() {
    const tr = new TransactionBuilder();
    tr.expiration = 1600000000;
    tr.ref_block_num = 1;
    tr.ref_block_prefix = 0x01020304;
    tr.add_type_operation("transfer", {
        fee: {amount: 0, asset_id: 0},
        from: "1.2.1",
        to: "1.2.2",
        amount: {amount: 50000, asset_id: "1.3.0"},
    });
    return tr;
}

describe("SDK-6: TransactionBuilder.get_potential_signatures_pq PQ discovery", function () {
    let apis;
    let originalDb;

    before(function () {
        // Same singleton the SDK uses; no 2nd arg so no live connection.
        apis = Apis.instance();
        originalDb = apis._db;
    });

    after(function () {
        apis._db = originalDb;
    });

    function stubPqDiscovery(pqKeys) {
        const calls = [];
        apis._db = {
            exec(method, args) {
                calls.push({method, args});
                if (method === "get_potential_signatures_pq") {
                    return Promise.resolve(pqKeys);
                }
                return Promise.resolve([]);
            },
        };
        return calls;
    }

    it("calls the real get_potential_signatures_pq RPC and returns {pubkeys, addys}", async function () {
        const pqKeys = [[0, Buffer.alloc(2592, 0xaa)]]; // tag-0 ML-DSA-87 variant
        const calls = stubPqDiscovery(pqKeys);

        const tr = buildFinalizedBuilder();
        await tr.finalize();

        const result = await tr.get_potential_signatures_pq();

        assert.deepEqual(
            result,
            {pubkeys: pqKeys, addys: []},
            "must return {pubkeys, addys} PQ-aware shape"
        );
        assert.equal(calls.length, 1, "exactly one RPC call");
        assert.equal(
            calls[0].method,
            "get_potential_signatures_pq",
            "must call the real PQ RPC, not legacy get_potential_signatures"
        );
        assert.ok(
            Array.isArray(calls[0].args) && calls[0].args.length === 1,
            "RPC called with a single serialized transaction argument"
        );
        assert.ok(
            calls[0].args[0] && calls[0].args[0].operations,
            "serialized transaction passed to RPC"
        );
    });

    it("does not fall back to the legacy get_potential_signatures RPC", async function () {
        const calls = stubPqDiscovery([]);

        const tr = buildFinalizedBuilder();
        await tr.finalize();

        await tr.get_potential_signatures_pq();

        const legacy = calls.filter((c) => c.method === "get_potential_signatures");
        assert.equal(
            legacy.length,
            0,
            "must not delegate to legacy get_potential_signatures"
        );
    });
});
