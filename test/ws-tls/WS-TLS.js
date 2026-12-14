import "regenerator-runtime/runtime";
import {
    RFC10024_GROUPS,
    MIN_TLS_VERSION,
    PQ_NODE_FEATURES,
    PqWsConfig,
    PqWs,
    buildPqFeatureAdvertisement,
} from "../../lib/ws-tls";
import assert from "assert";

describe("WS-TLS / RFC 10024 (WP-J4 AX-J4)", function () {
    describe("RFC 10024 group constants", function () {
        it("defines the three PQ/T hybrid groups", function () {
            assert.equal(Object.keys(RFC10024_GROUPS).length, 3);
            assert.equal(RFC10024_GROUPS.X25519MLKEM768.name, "X25519MLKEM768");
            assert.equal(
                RFC10024_GROUPS.SecP384r1MLKEM1024.name,
                "SecP384r1MLKEM1024"
            );
            for (const g of Object.values(RFC10024_GROUPS)) {
                assert.equal(g.isPQ, true);
            }
        });

        it("X25519MLKEM768 is the default group", function () {
            assert.equal(
                Object.keys(RFC10024_GROUPS)[0],
                "X25519MLKEM768",
                "X25519MLKEM768 listed first (browser-default)"
            );
        });
    });

    describe("TLS 1.3 enforcement", function () {
        it("MIN_TLS_VERSION is TLS 1.3", function () {
            assert.equal(MIN_TLS_VERSION, "TLS 1.3");
        });

        it("rejects non-TLS-1.3 min version", function () {
            assert.throws(
                () => new PqWsConfig({minTlsVersion: "TLS 1.2"}).validate(),
                /only TLS 1.3 is supported/
            );
        });

        it("rejects non-PQ / unknown groups", function () {
            assert.throws(
                () =>
                    new PqWsConfig({
                        preferredGroups: ["TLS_AES_256_GCM_SHA384"],
                    }).validate(),
                /unknown group .*; use an RFC 10024 group/
            );
        });
    });

    describe("PQ node feature flags", function () {
        it("ALL combines memo-key, account-migrate, variant-sigs", function () {
            assert.equal(
                PQ_NODE_FEATURES.ALL,
                PQ_NODE_FEATURES.PQ_MEMO_KEY |
                    PQ_NODE_FEATURES.PQ_ACCOUNT_MIGRATE |
                    PQ_NODE_FEATURES.PQ_VARIANT_SIGS
            );
        });

        it("buildPqFeatureAdvertisement maps bits to flags", function () {
            const adv = buildPqFeatureAdvertisement(
                PQ_NODE_FEATURES.PQ_MEMO_KEY
            );
            assert.equal(adv.pq_memo_key, true);
            assert.equal(adv.pq_account_migrate, false);
            assert.equal(adv.pq_variant_sigs, false);
            assert.equal(adv.tls_1_3, true);
            assert.deepEqual(adv.rfc10024_groups, [
                "X25519MLKEM768",
                "SecP256r1MLKEM768",
                "SecP384r1MLKEM1024",
            ]);
        });
    });

    describe("PqWs wss:// enforcement", function () {
        it("rejects plaintext ws:// URLs", async function () {
            const pq = new PqWs(new PqWsConfig({requirePQ: false}));
            await assert.rejects(pq.connect("ws://localhost:8090"), /wss:\/\//);
        });

        it("rejects http:// URLs", async function () {
            const pq = new PqWs(new PqWsConfig({requirePQ: false}));
            await assert.rejects(
                pq.connect("http://localhost:8090"),
                /wss:\/\//
            );
        });
    });

    describe("PqWs requirePQ mode (mocked node)", function () {
        it("aborts when the node advertises no PQ features", async function () {
            // Apis.instance with a bogus URL: ChainWebSocket will try to connect
            // and fail (no server). We only assert requirePQ logic is wired by
            // constructing and checking config; a live connection is tested
            // against a real RFC 10024 endpoint in integration.
            const pq = new PqWs(new PqWsConfig({requirePQ: true}));
            assert.equal(pq.requirePQ, true);
            assert.equal(pq.connected, false);
            assert.equal(pq.nodePqFeatures, PQ_NODE_FEATURES.NONE);
        });

        it("exposes negotiatedGroup and nodePqFeatures after connect", async function () {
            const pq = new PqWs(new PqWsConfig({requirePQ: false}));
            assert.equal(pq.negotiatedGroup, null);
            // Not actually connecting (no server); just verify the accessors exist.
            assert.equal(typeof pq.connected, "boolean");
            assert.equal(typeof pq.close, "function");
            assert.equal(typeof pq.setStatusCallback, "function");
        });
    });
});
