import {brainKeyPq, key, brainKey} from "../../lib/ecc";
import assert from "assert";

// Interop-matrix evidence for AX-J5 (WP-J5 ship gate).
//
// Golden brainkey-derivation values below were cross-checked against
// python-bitshares bitsharesbase/pq/brainkey.py (BSIP-138): both SDKs derive
// byte-identical role_info, mldsa_seed and mlkem_seed for the same
// brainkey/chain_id/account_index/role. Shared fixture corpus:
// build/fixtures/BSIP-138-3.3-brainkey-derivation-{owner,active,memo}.json.
//
// Values updated after AD-9-096 added per-algorithm labels ("mldsa"/"mlkem")
// to HKDF info string for domain separation.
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
            "9a97d8c7f1cd4aabb26664259e8aacb25e42e24e69cf1b4bc7b362723528dd31"
        );
        assert.equal(
            seeds.mlkemSeed.toString("hex"),
            "124b97a26214f240293d4f8287884de4895295c31bbc707aa6ec5a22bc189d55" +
                "5b085161e771e245be9c13fe4729c677c083e890fce6c33a5fef55033dcd807e"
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
            "b2079c677149e495dd4f309d037634f1509e32103802c86b0696cf5c84ee01dd"
        );
        assert.equal(
            seeds.mlkemSeed.toString("hex"),
            "2086afab824ea56c7fb8cd968c8098d827eabbc8bce727b6f78a06d39a045dea" +
                "ad7ee57c5bd2cb36f52384aa8d164592ac0e8d95d8888fba9030b662bb83e4c6"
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

    // EVID-4 / AX-R16: NFC and NFD forms of the same brainkey derive
    // identical seeds across C++, JS, and Python.
    it("NFC and NFD brainkey inputs derive identical seeds", function () {
        const tail =
            " ALPHA BRAVO CHARLIE DELTA ECHO FOXTROT GOLF HOTEL INDIA " +
            "JULIET KILO LIMA MIKE NOVEMBER OSCAR";
        const nfc = Buffer.from("CAF\u00c9" + tail, "utf8");
        const nfd = Buffer.from("CAFE\u0301" + tail, "utf8");
        assert.notDeepEqual(nfc, nfd);

        const a = brainKeyPq.derivePqSeeds(nfc, CHAIN_ID, 0, "owner");
        const b = brainKeyPq.derivePqSeeds(nfd, CHAIN_ID, 0, "owner");
        assert.equal(
            a.mldsaSeed.toString("hex"),
            "abdaec390a300715fa375dabc40a7516246808d473a17fd42eaa159a15d3e72b"
        );
        assert.equal(
            a.mlkemSeed.toString("hex"),
            "2bb228c1045d74208c119f61e0dd270f95aa439bc667b74ac5c480ea17970d1e" +
                "264b0b4dbd4efe85415d67d9c99cb401ac95f32fcdae199c94049947d768edd7"
        );
        assert.deepEqual(a, b);

        assert.equal(
            key.normalize_brainKey("CAFE\u0301  ALPHA"),
            "CAF\u00c9 ALPHA"
        );
        assert.equal(
            brainKey("CAFE\u0301\tALPHA"),
            "CAF\u00c9 ALPHA"
        );
    });
});
