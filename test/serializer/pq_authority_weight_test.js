import assert from "assert";
import {PublicKeyVariant} from "../../lib/ecc";
import {evaluateAuthority, authorityClass, weightToNumber} from "../../lib/chain/pq-authority";

describe("PQ authority weight accumulator BigInt boundary (JS-13)", function () {
    describe("weight sums above 65535", function () {
        it("authority with two 65535-weight keys and threshold 131070 is possible", function () {
            const k1 = new PublicKeyVariant(0, Buffer.alloc(2592, 0x01)); // ML-DSA-87
            const k2 = new PublicKeyVariant(2, Buffer.alloc(64, 0x02)); // SLH-DSA
            const authority = {
                weight_threshold: 131070,
                key_auths: [
                    [k1, 65535],
                    [k2, 65535],
                ],
                pq_key_auths: [],
            };
            const result = evaluateAuthority(authority, []);
            assert.strictEqual(result.threshold, 131070n);
            assert.strictEqual(result.weight, 0n);
        });

        it("single 65535-weight key does not satisfy threshold 131070", function () {
            const k1 = new PublicKeyVariant(0, Buffer.alloc(2592, 0x01));
            const authority = {
                weight_threshold: 131070,
                key_auths: [[k1, 65535]],
                pq_key_auths: [],
            };
            const result = evaluateAuthority(authority, [k1]);
            assert.strictEqual(result.weight, 65535n);
            assert.strictEqual(result.satisfied, false);
        });

        it("two 65535-weight keys satisfy threshold 131070", function () {
            const k1 = new PublicKeyVariant(0, Buffer.alloc(2592, 0x01));
            const k2 = new PublicKeyVariant(2, Buffer.alloc(64, 0x02)); // SLH-DSA
            const authority = {
                weight_threshold: 131070,
                key_auths: [
                    [k1, 65535],
                    [k2, 65535],
                ],
                pq_key_auths: [],
            };
            const result = evaluateAuthority(authority, [k1, k2]);
            assert.strictEqual(result.weight, 131070n);
            assert.strictEqual(result.satisfied, true);
        });

        it("weight sum above 65535 does not wrap in BigInt arithmetic", function () {
            const k1 = new PublicKeyVariant(0, Buffer.alloc(2592, 0x01));
            const k2 = new PublicKeyVariant(2, Buffer.alloc(64, 0x02));
            const k3 = new PublicKeyVariant(0, Buffer.alloc(2592, 0x03));
            const k4 = new PublicKeyVariant(2, Buffer.alloc(64, 0x04));
            const authority = {
                weight_threshold: 200000,
                key_auths: [
                    [k1, 65535],
                    [k2, 65535],
                    [k3, 65535],
                    [k4, 65535],
                ],
                pq_key_auths: [],
            };
            const result = evaluateAuthority(authority, [k1, k2, k3, k4]);
            assert.strictEqual(result.weight, 262140n);
            assert.strictEqual(result.satisfied, true);
        });

        it("BigInt correctly handles weights above Number.MAX_SAFE_INTEGER", function () {
            const k1 = new PublicKeyVariant(0, Buffer.alloc(2592, 0x01));
            const k2 = new PublicKeyVariant(2, Buffer.alloc(64, 0x02));
            const threshold = BigInt(Number.MAX_SAFE_INTEGER) + 100n;
            const authority = {
                weight_threshold: threshold.toString(), // Pass as string to avoid JS number precision loss
                key_auths: [
                    [k1, Number.MAX_SAFE_INTEGER.toString()], // Pass as string
                    [k2, "100"],
                ],
                pq_key_auths: [],
            };
            const result = evaluateAuthority(authority, [k1, k2]);
            assert.strictEqual(result.threshold, BigInt(Number.MAX_SAFE_INTEGER) + 100n);
            assert.strictEqual(result.weight, BigInt(Number.MAX_SAFE_INTEGER) + 100n);
            assert.strictEqual(result.satisfied, true);
            // Verify we can't safely convert to Number
            assert.throws(() => weightToNumber(result.weight));
        });
    });

    describe("authority classification", function () {
        it("classifies classical-only authority", function () {
            const k1 = new PublicKeyVariant(0, Buffer.alloc(2592, 0x01));
            const authority = {
                weight_threshold: 1,
                key_auths: [[k1, 1]],
                pq_key_auths: [],
            };
            assert.strictEqual(authorityClass(authority), "classical-only");
        });

        it("classifies pq-only authority", function () {
            const k1 = new PublicKeyVariant(0, Buffer.alloc(2592, 0x01));
            const authority = {
                weight_threshold: 1,
                key_auths: [],
                pq_key_auths: [[k1, 1]],
            };
            assert.strictEqual(authorityClass(authority), "pq-only");
        });

        it("classifies pq-suffices authority as pq-only when classical also present", function () {
            const k1 = new PublicKeyVariant(0, Buffer.alloc(2592, 0x01));
            const k2 = new PublicKeyVariant(2, Buffer.alloc(64, 0x02)); // SLH-DSA
            const authority = {
                weight_threshold: 1,
                key_auths: [[k1, 1]],
                pq_key_auths: [[k2, 1]],
            };
            assert.strictEqual(authorityClass(authority), "pq-only");
        });

        it("classifies empty authority as classical-only", function () {
            const authority = {
                weight_threshold: 0,
                key_auths: [],
                pq_key_auths: [],
            };
            assert.strictEqual(authorityClass(authority), "classical-only");
        });
    });
});
