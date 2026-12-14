import {brainKeyPq} from "../../lib/ecc";
import assert from "assert";

// Interop-matrix evidence for AX-J5 (WP-J5 ship gate).
//
// Golden brainkey-derivation values below were cross-checked against
// python-bitshares bitsharesbase/pq/brainkey.py (BSIP-138): both SDKs derive
// byte-identical role_info, mldsa_seed and mlkem_seed for the same
// brainkey/chain_id/account_index/role. Shared fixture corpus:
// build/fixtures/BSIP-138-3.3-brainkey-derivation-{owner,active}.json.
describe("PQ interop matrix — BSIP-138 brainkey (WP-J5 AX-J5)", function () {
    const BRAINKEY = Buffer.from(
        "abandon abandon abandon abandon abandon abandon abandon abandon " +
            "abandon abandon abandon abandon abandon abandon abandon about",
        "utf8"
    );
    const CHAIN_ID = Buffer.from(
        "4018d7844c78f6a6c41c6a552b898022310fc5dec06da467ee7905a8dad512c8",
        "hex"
    );

    it("owner role matches the JS<->Python cross-checked golden values", function () {
        const seeds = brainKeyPq.derivePqSeeds(BRAINKEY, CHAIN_ID, 0, "owner");
        assert.equal(
            brainKeyPq.deriveRoleInfo(0, "owner").toString("hex"),
            "4254532d50512d7631006f776e6572"
        );
        assert.equal(
            seeds.mldsaSeed.toString("hex"),
            "14fedf595d21e51ec6a02858632528506d3a682b819e86bd924c7569e6085766"
        );
        assert.equal(
            seeds.mlkemSeed.toString("hex"),
            "14fedf595d21e51ec6a02858632528506d3a682b819e86bd924c7569e6085766" +
                "6921e3ec94378ab2c8d3af52e4d68ed54916eadbba74e060b4b3a972391a8511"
        );
    });

    it("active role matches the JS<->Python cross-checked golden values", function () {
        const seeds = brainKeyPq.derivePqSeeds(BRAINKEY, CHAIN_ID, 0, "active");
        assert.equal(
            brainKeyPq.deriveRoleInfo(0, "active").toString("hex"),
            "4254532d50512d763100616374697665"
        );
        assert.equal(
            seeds.mldsaSeed.toString("hex"),
            "88478a6d9ed812baa8b10566db1efd9c6d80f4921294742a9fc473db596338c8"
        );
        assert.equal(
            seeds.mlkemSeed.toString("hex"),
            "88478a6d9ed812baa8b10566db1efd9c6d80f4921294742a9fc473db596338c8" +
                "437a0ae16e8db98ab337413d552b71825e53497c96170c94d0fd0e29b13540b8"
        );
    });

    it("role separation: owner and active derive different seeds", function () {
        const owner = brainKeyPq.derivePqSeeds(BRAINKEY, CHAIN_ID, 0, "owner");
        const active = brainKeyPq.derivePqSeeds(
            BRAINKEY,
            CHAIN_ID,
            0,
            "active"
        );
        assert.notDeepEqual(owner.mldsaSeed, active.mldsaSeed);
        assert.notDeepEqual(owner.mlkemSeed, active.mlkemSeed);
    });

    it("memo role derives its own distinct seeds", function () {
        const memo = brainKeyPq.derivePqSeeds(BRAINKEY, CHAIN_ID, 0, "memo");
        const owner = brainKeyPq.derivePqSeeds(BRAINKEY, CHAIN_ID, 0, "owner");
        assert.equal(memo.mldsaSeed.length, 32);
        assert.equal(memo.mlkemSeed.length, 64);
        assert.notDeepEqual(memo.mldsaSeed, owner.mldsaSeed);
    });
});
