/**
 * BSIP-149: ECDSA Canary Verification Tests
 *
 * Tests the published ECDSA canary signature verification.
 * All three implementations (Python, C++, JS) must return true
 * for the current published vectors.
 */

import {describe, it} from "mocha";
import assert from "assert";
import {verifyEcdsaCanary} from "../../lib/ecc/src/pq_canary";

describe("ECDSA Canary Verification (BSIP-149)", () => {
    it("should verify published canary signature", () => {
        const result = verifyEcdsaCanary();
        assert.strictEqual(
            result.ok,
            true,
            "Canary verification should pass with current published vectors: " + result.reason
        );
    });
});
