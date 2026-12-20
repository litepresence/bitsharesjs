import {deriveWalletKey, newSalt, Argon2idParams} from "../../lib/ecc/src/argon2id";
import assert from "assert";
import fs from "fs";
import path from "path";

describe("Argon2id KDF cross-language vectors (AD-9-032)", function () {
    const fixturePath = path.resolve(
        __dirname,
        "../../../../docs/working/fixtures/kdf/argon2id_vectors.json"
    );
    const vectors = JSON.parse(fs.readFileSync(fixturePath, "utf8"));

    it("reproduces light_tier_alice vector", async function () {
        const v = vectors.vectors.find((x) => x.name === "light_tier_alice");
        assert.ok(v, "light_tier_alice vector not found");
        const salt = Buffer.from(v.salt_hex, "hex");
        const key = await deriveWalletKey(v.password, salt, new Argon2idParams({
            tier: v.tier,
            memory_cost: vectors.tiers[v.tier].memory_kib,
            time_cost: vectors.tiers[v.tier].time_cost,
            parallelism: vectors.tiers[v.tier].parallelism,
            length: vectors.tiers[v.tier].output_len,
        }));
        assert.equal(key.toString("hex"), v.derived_key_hex);
    });

    it("reproduces high_tier_bob vector", async function () {
        const v = vectors.vectors.find((x) => x.name === "high_tier_bob");
        assert.ok(v, "high_tier_bob vector not found");
        const salt = Buffer.from(v.salt_hex, "hex");
        const key = await deriveWalletKey(v.password, salt, new Argon2idParams({
            tier: v.tier,
            memory_cost: vectors.tiers[v.tier].memory_kib,
            time_cost: vectors.tiers[v.tier].time_cost,
            parallelism: vectors.tiers[v.tier].parallelism,
            length: vectors.tiers[v.tier].output_len,
        }));
        assert.equal(key.toString("hex"), v.derived_key_hex);
    });

    it("reproduces light_tier_short_password vector", async function () {
        const v = vectors.vectors.find((x) => x.name === "light_tier_short_password");
        assert.ok(v, "light_tier_short_password vector not found");
        const salt = Buffer.from(v.salt_hex, "hex");
        const key = await deriveWalletKey(v.password, salt, new Argon2idParams({
            tier: v.tier,
            memory_cost: vectors.tiers[v.tier].memory_kib,
            time_cost: vectors.tiers[v.tier].time_cost,
            parallelism: vectors.tiers[v.tier].parallelism,
            length: vectors.tiers[v.tier].output_len,
        }));
        assert.equal(key.toString("hex"), v.derived_key_hex);
    });

    it("newSalt returns literal domain-separated string", function () {
        const salt = newSalt("alice", "light");
        assert.equal(salt.toString("utf8"), "BTS-PQ-LIGHT/v1/alice");
        const saltHigh = newSalt("bob", "high");
        assert.equal(saltHigh.toString("utf8"), "BTS-PQ-HIGH/v1/bob");
    });
});
