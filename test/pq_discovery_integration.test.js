/**
 * SDK-9 JS integration test: fixture API returning PQ candidates.
 *
 * End-to-end sanity that a JS wallet/client can:
 *   A. get_potential_signatures_pq against a fixture API returning PQ candidates,
 *      asserting the real `get_potential_signatures_pq` RPC is invoked and the
 *      legacy `get_potential_signatures` RPC is NOT used (no silent classical-only
 *      masquerade as PQ discovery).
 *   B. Round-trip a returned PQ key candidate through the serializer wire codec.
 *   C. import_pq_memo_key / export_pq_memo_key round-trip on WalletV2 (local store,
 *      no RPC needed).
 *
 * These are fixture-driven tests (no live node), simulating a node that exposes the
 * core `get_potential_signatures_pq` RPC (core: libraries/app/include/graphene/app/
 * database_api.hpp:1316/:1709, database_api.cpp:2650).
 */

import "regenerator-runtime/runtime";
import {describe, it, before, after} from "mocha";
import assert from "assert";
import TransactionBuilder from "../lib/chain/src/TransactionBuilder";
import {Apis} from "bitsharesjs-ws";
import {PublicKeyVariant} from "../lib/ecc";
import {WalletV2} from "../lib/wallet/WalletV2";
import crypto from "crypto";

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

describe("SDK-9: fixture API returning PQ candidates (integration)", function () {
    let apis;
    let originalDb;

    before(function () {
        apis = Apis.instance();
        originalDb = apis._db;
    });

    after(function () {
        apis._db = originalDb;
    });

    function stubPqRpc(returnsPqKeys) {
        const calls = [];
        apis._db = {
            exec(method, args) {
                calls.push({method, args});
                if (method === "get_potential_signatures_pq") {
                    return Promise.resolve(returnsPqKeys);
                }
                return Promise.resolve([]);
            },
        };
        return calls;
    }

    it("get_potential_signatures_pq calls the real PQ RPC and returns {pubkeys, addys}", async function () {
        const mldsaKey = crypto.randomBytes(2592); // ML-DSA-87 public key size
        const commitmentKey = crypto.randomBytes(32); // SHA-256 commitment size
        const pqKeys = [[0, mldsaKey], [3, commitmentKey]];
        const calls = stubPqRpc(pqKeys);

        const tr = buildFinalizedBuilder();
        await tr.finalize();

        const result = await tr.get_potential_signatures_pq();

        assert.deepEqual(
            result,
            {pubkeys: pqKeys, addys: []},
            "must return {pubkeys, addys} with PQ keys and empty addys"
        );
        assert.equal(calls.length, 1, "exactly one RPC call");
        assert.equal(
            calls[0].method,
            "get_potential_signatures_pq",
            "must call the real PQ RPC"
        );
        assert.ok(
            calls[0].args.length === 1 && calls[0].args[0] && calls[0].args[0].operations,
            "RPC called with a single serialized transaction argument"
        );
        // Negative: legacy RPC must not be used (no silent classical-only fallback)
        const legacy = calls.filter((c) => c.method === "get_potential_signatures");
        assert.equal(
            legacy.length,
            0,
            "must not delegate to legacy get_potential_signatures"
        );
    });

    it("PQ key candidate round-trips through the serializer wire codec", async function () {
        const mldsaKey = crypto.randomBytes(2592);
        const commitmentKey = crypto.randomBytes(32);

        // tag 0 ML-DSA-87: 2592-byte data
        const tag0Variant = PublicKeyVariant.fromObject([0, mldsaKey]);
        assert.equal(tag0Variant.data.length, 2592, "tag 0 data must be 2592 bytes");
        assert.equal(tag0Variant.type, 0, "tag 0 must be preserved");

        // tag 3 SHA-256 commitment: 32-byte data
        const tag3Variant = PublicKeyVariant.fromObject([3, commitmentKey]);
        assert.equal(tag3Variant.data.length, 32, "tag 3 data must be 32 bytes");
        assert.equal(tag3Variant.type, 3, "tag 3 must be preserved");

        // Serialized form round-trips: [tag][data]
        const serialized = tag0Variant.toBuffer();
        const rt = PublicKeyVariant.fromObject([serialized[0], serialized.slice(1)]);
        assert.equal(rt.type, 0);
        assert.deepEqual(rt.data, mldsaKey, "round-tripped data must match");
    });

    it("import_pq_memo_key / export_pq_memo_key round-trip on WalletV2", function () {
        const wallet = new WalletV2();
        const mldsaKey = crypto.randomBytes(2592);
        const pqVariant = PublicKeyVariant.fromObject([0, mldsaKey]);

        const imported = wallet.importKey(pqVariant, "alice");
        assert.equal(imported.is_mine, true);
        assert.equal(imported.account, "alice");

        const exported = wallet.export_pq_memo_key(pqVariant);
        assert.equal(typeof exported, "string", "export must return base58 string");

        assert.ok(
            wallet.isMinePqMemoKey(pqVariant),
            "imported key must be recognized as mine"
        );
        assert.ok(
            wallet.getPqMemoKeys().includes(exported),
            "exported key must appear in getPqMemoKeys()"
        );
    });
});
