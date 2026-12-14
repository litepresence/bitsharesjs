import assert from "assert";
import {PublicKeyVariant} from "../../lib/ecc";
import {evaluateAuthority, authorityClass} from "../../lib/chain/pq-authority";

describe("PQ authority weight accumulator BigInt boundary (JS-13)", function () {
    describe("weight sums above 65535", function () {
        it("authority with two 65535-weight keys and threshold 131070 is possible", function () {
            const k1 = new PublicKeyVariant(0, Buffer.alloc(2592, 0x01)); // ML-DSA-87
            const k2 = new PublicKeyVariant(1, Buffer.alloc(1952, 0x02)); // ML-DSA-65
            const authority = {
                weight_threshold: 131070,
                key_auths: [
                    [k1, 65535],
                    [k2, 65535],
                ],
                pq_key_auths: [],
            };
            const result = evaluateAuthority(authority, []);
            assert.strictEqual(result.threshold, 131070);
            assert.strictEqual(result.weight, 0);
        });

        it("single 65535-weight key does not satisfy threshold 131070", function () {
            const k1 = new PublicKeyVariant(0, Buffer.alloc(2592, 0x01));
            const authority = {
                weight_threshold: 131070,
                key_auths: [[k1, 65535]],
                pq_key_auths: [],
            };
            const result = evaluateAuthority(authority, [k1]);
            assert.strictEqual(result.weight, 65535);
            assert.strictEqual(result.satisfied, false);
        });

        it("two 65535-weight keys satisfy threshold 131070", function () {
            const k1 = new PublicKeyVariant(0, Buffer.alloc(2592, 0x01));
            const k2 = new PublicKeyVariant(1, Buffer.alloc(1952, 0x02));
            const authority = {
                weight_threshold: 131070,
                key_auths: [
                    [k1, 65535],
                    [k2, 65535],
                ],
                pq_key_auths: [],
            };
            const result = evaluateAuthority(authority, [k1, k2]);
            assert.strictEqual(result.weight, 131070);
            assert.strictEqual(result.satisfied, true);
        });

        it("weight sum above 65535 does not wrap in BigInt arithmetic", function () {
            const k1 = new PublicKeyVariant(0, Buffer.alloc(2592, 0x01));
            const k2 = new PublicKeyVariant(1, Buffer.alloc(1952, 0x02));
            const k3 = new PublicKeyVariant(0, Buffer.alloc(2592, 0x03));
            const k4 = new PublicKeyVariant(1, Buffer.alloc(1952, 0x04));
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
            assert.strictEqual(result.weight, 262140);
            assert.strictEqual(result.satisfied, true);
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

        it("classifies mixed authority as and-hybrid", function () {
            const k1 = new PublicKeyVariant(0, Buffer.alloc(2592, 0x01));
            const k2 = new PublicKeyVariant(1, Buffer.alloc(1952, 0x02));
            const authority = {
                weight_threshold: 1,
                key_auths: [[k1, 1]],
                pq_key_auths: [[k2, 1]],
            };
            assert.strictEqual(authorityClass(authority), "and-hybrid");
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
