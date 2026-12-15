import "regenerator-runtime/runtime";
import {brainKeyPq} from "../../lib/ecc";
import assert from "assert";

describe("PQ brainkey derivation (WP-J2 AX-J2, BSIP-138)", function () {
    const brainkey = Buffer.from(
        "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about",
        "utf8"
    );
    const chainId = Buffer.from(
        "4018d7844c78f6a6c94c66a99c061194030a27816f585a9d3d8a39c6e5950d1d",
        "hex"
    );

    it("deriveRoleInfo builds BTS-PQ-v1 || varuint(index) || role", function () {
        const info0 = brainKeyPq.deriveRoleInfo(0, "owner");
        assert.equal(info0.slice(0, 9).toString("ascii"), "BTS-PQ-v1");
        assert.equal(info0[9], 0, "varuint(0) = 0x00");
        assert.equal(info0.slice(10).toString("ascii"), "owner");

        const info300 = brainKeyPq.deriveRoleInfo(300, "active");
        // 300 = 0xAC 0x02 in LEB128 (0xAC | 0x80, then 0x02)
        assert.equal(info300[9], 0xac, "varuint(300) first byte 0xac");
        assert.equal(info300[10], 0x02, "varuint(300) second byte 0x02");
        assert.equal(info300.slice(11).toString("ascii"), "active");
    });

    it("rejects invalid role", function () {
        assert.throws(() => brainKeyPq.deriveRoleInfo(0, "not-a-role"));
    });

    it("derivePqSeeds returns 32-byte ML-DSA seed and 64-byte ML-KEM seed", function () {
        const seeds = brainKeyPq.derivePqSeeds(brainkey, chainId, 0, "owner");
        assert.equal(
            seeds.mldsaSeed.length,
            32,
            "ML-DSA-87 seed must be 32 bytes"
        );
        assert.equal(
            seeds.mlkemSeed.length,
            64,
            "ML-KEM-1024 seed must be 64 bytes"
        );
    });

    it("derivePqSeeds is deterministic", function () {
        const a = brainKeyPq.derivePqSeeds(brainkey, chainId, 0, "owner");
        const b = brainKeyPq.derivePqSeeds(brainkey, chainId, 0, "owner");
        assert.deepEqual(a.mldsaSeed, b.mldsaSeed);
        assert.deepEqual(a.mlkemSeed, b.mlkemSeed);
    });

    it("role separation: different roles yield different seeds", function () {
        const owner = brainKeyPq.derivePqSeeds(brainkey, chainId, 0, "owner");
        const active = brainKeyPq.derivePqSeeds(brainkey, chainId, 0, "active");
        const memo = brainKeyPq.derivePqSeeds(brainkey, chainId, 0, "memo");
        assert.notDeepEqual(owner.mldsaSeed, active.mldsaSeed);
        assert.notDeepEqual(active.mldsaSeed, memo.mldsaSeed);
        assert.notDeepEqual(owner.mlkemSeed, memo.mlkemSeed);
    });

    it("account separation: different indices yield different seeds", function () {
        const a0 = brainKeyPq.derivePqSeeds(brainkey, chainId, 0, "owner");
        const a1 = brainKeyPq.derivePqSeeds(brainkey, chainId, 1, "owner");
        assert.notDeepEqual(a0.mldsaSeed, a1.mldsaSeed);
    });

    it("chain binding: different chain IDs yield different seeds", function () {
        const otherChain = Buffer.alloc(32, 0x01);
        const a = brainKeyPq.derivePqSeeds(brainkey, chainId, 0, "owner");
        const b = brainKeyPq.derivePqSeeds(brainkey, otherChain, 0, "owner");
        assert.notDeepEqual(a.mldsaSeed, b.mldsaSeed);
    });

    it("encodeVaruint matches LEB128", function () {
        assert.deepEqual(brainKeyPq.encodeVaruint(0), Buffer.from([0x00]));
        assert.deepEqual(brainKeyPq.encodeVaruint(127), Buffer.from([0x7f]));
        assert.deepEqual(
            brainKeyPq.encodeVaruint(128),
            Buffer.from([0x80, 0x01])
        );
        assert.deepEqual(
            brainKeyPq.encodeVaruint(300),
            Buffer.from([0xac, 0x02])
        );
    });

    it("encodeVaruint handles high account_index values (2^28+1, 2^32-1)", function () {
        // 2^28 + 1 = 0x10000001 -> LEB128: 0x81 0x80 0x80 0x80 0x01
        assert.deepEqual(
            brainKeyPq.encodeVaruint(268435457),
            Buffer.from([0x81, 0x80, 0x80, 0x80, 0x01]),
            "varuint(2^28+1) must use unsigned shift, not sign-extended"
        );
        // 2^32 - 1 = 0xFFFFFFFF -> LEB128: 0xFF 0xFF 0xFF 0xFF 0x0F
        assert.deepEqual(
            brainKeyPq.encodeVaruint(4294967295),
            Buffer.from([0xff, 0xff, 0xff, 0xff, 0x0f]),
            "varuint(2^32-1) must not overflow signed 32-bit shift"
        );
    });

    it("rejects negative account_index", function () {
        assert.throws(() => brainKeyPq.encodeVaruint(-1));
    });

    it("extraEntropy produces different seeds than deterministic", function () {
        const extraEntropy = Buffer.from(
            "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20",
            "hex"
        );
        const deterministic = brainKeyPq.derivePqSeeds(brainkey, chainId, 0, "owner");
        const withEntropy = brainKeyPq.derivePqSeeds(
            brainkey,
            chainId,
            0,
            "owner",
            extraEntropy
        );
        // Same brainkey, same role, but different extraEntropy → different seeds
        assert.notDeepEqual(deterministic.mldsaSeed, withEntropy.mldsaSeed);
        assert.notDeepEqual(deterministic.mlkemSeed, withEntropy.mlkemSeed);
    });

    it("extraEntropy of same value is deterministic", function () {
        const extraEntropy = Buffer.from(
            "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20",
            "hex"
        );
        const a = brainKeyPq.derivePqSeeds(brainkey, chainId, 0, "owner", extraEntropy);
        const b = brainKeyPq.derivePqSeeds(brainkey, chainId, 0, "owner", extraEntropy);
        assert.deepEqual(a.mldsaSeed, b.mldsaSeed);
        assert.deepEqual(a.mlkemSeed, b.mlkemSeed);
    });

    it("rejects non-32-byte extraEntropy", function () {
        assert.throws(() =>
            brainKeyPq.derivePqSeeds(brainkey, chainId, 0, "owner", Buffer.alloc(16))
        );
        assert.throws(() =>
            brainKeyPq.derivePqSeeds(brainkey, chainId, 0, "owner", Buffer.alloc(64))
        );
    });

    it("mlkem1024KeygenFromSeed produces deterministic keys from seed", async function () {
        const seed = Buffer.from(
            "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f40",
            "hex"
        );
        const keys1 = await brainKeyPq.mlkem1024KeygenFromSeed(seed);
        const keys2 = await brainKeyPq.mlkem1024KeygenFromSeed(seed);
        assert.deepEqual(keys1.ek, keys2.ek);
        assert.deepEqual(keys1.dk, keys2.dk);
    });

    it("mldsa87KeygenFromSeed produces deterministic keys from seed", async function () {
        const seed = Buffer.from(
            "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20",
            "hex"
        );
        const keys1 = await brainKeyPq.mldsa87KeygenFromSeed(seed);
        const keys2 = await brainKeyPq.mldsa87KeygenFromSeed(seed);
        assert.deepEqual(keys1.secretKey, keys2.secretKey);
        assert.deepEqual(keys1.publicKey, keys2.publicKey);
    });

    it("mlkem1024KeygenFromSeed rejects non-64-byte seed", async function () {
        await assert.rejects(
            brainKeyPq.mlkem1024KeygenFromSeed(Buffer.alloc(32)),
            /ML-KEM-1024 seed must be a 64-byte Buffer/
        );
        await assert.rejects(
            brainKeyPq.mlkem1024KeygenFromSeed(Buffer.alloc(128)),
            /ML-KEM-1024 seed must be a 64-byte Buffer/
        );
    });

    it("mldsa87KeygenFromSeed rejects non-32-byte seed", async function () {
        await assert.rejects(
            brainKeyPq.mldsa87KeygenFromSeed(Buffer.alloc(16)),
            /ML-DSA-87 seed must be a 32-byte Buffer/
        );
        await assert.rejects(
            brainKeyPq.mldsa87KeygenFromSeed(Buffer.alloc(64)),
            /ML-DSA-87 seed must be a 32-byte Buffer/
        );
    });
});
