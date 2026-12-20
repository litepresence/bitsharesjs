import assert from "assert";
import {
    getPqStatus,
    getProtectionStatus,
    getSchemeStatus,
} from "../../lib/chain/pq-status";

describe("PQ status", function () {
    const chainParams = {
        extensions: {
            value: [
                {name: "pq_serialization_active", value: true},
                {name: "pq_emergency_sunset", value: false},
                {name: "disabled_pq_schemes", value: 0},
                {name: "pq_authority_deadline", value: 0},
                {name: "pq_protected_profile_active", value: true},
            ],
        },
    };

    it("getPqStatus returns all PQ chain status fields", function () {
        const status = getPqStatus(chainParams);
        assert.equal(status.serialization_active, true);
        assert.equal(status.emergency_sunset, false);
        assert.equal(status.disabled_schemes, 0);
        assert.equal(status.authority_deadline, 0);
        assert.equal(status.protected_profile_active, true);
    });

    it("getProtectionStatus returns protection info", function () {
        const status = getProtectionStatus(chainParams);
        assert.equal(status.protected_profile_active, true);
        assert.equal(status.serialization_active, true);
    });

    it("getSchemeStatus returns scheme enablement", function () {
        const status = getSchemeStatus(chainParams);
        assert.equal(status.mldsa87, true);
        assert.equal(status.mldsa65, false);
        assert.equal(status.slhdsa, true);
    });
});
