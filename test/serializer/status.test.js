import assert from "assert";
import {
    HARDFORK_BTS_PQ_1_TIME,
    PQ_SCHEMES,
    readPqParameters,
    getHardForkTime,
    migrationClass,
    authorityClass,
    computeSchemeStatus,
    computeProtectionStatus,
    getPqStatus,
    parseAnchorStatus,
} from "../../lib/chain/pq-status";

describe("PQ status", function () {
    const makeParams = (overrides = {}) => ({
        extensions: {
            value: {
                pq_serialization_active: false,
                pq_emergency_sunset: false,
                disabled_pq_schemes: 0,
                pq_authority_deadline: 0,
                pq_protected_profile_active: false,
                ...overrides,
            },
        },
    });

    it("exposes the canonical scheme registry and hard fork time", function () {
        assert.equal(HARDFORK_BTS_PQ_1_TIME, 1924992000);
        assert.deepEqual(
            PQ_SCHEMES.map((s) => s.tag),
            [0, 1, 2, 3]
        );
    });

    it("reads PQ fields from a value-wrapped extensions object", function () {
        const params = makeParams({
            pq_serialization_active: true,
            pq_emergency_sunset: true,
            disabled_pq_schemes: 5,
            pq_authority_deadline: 1900000000,
            pq_protected_profile_active: true,
        });
        assert.deepEqual(readPqParameters(params), {
            serializationActive: true,
            emergencySunset: true,
            disabledSchemes: 5,
            authorityDeadline: 1900000000,
            protectedProfileActive: true,
        });
    });

    it("reads PQ fields from a bare extensions object and defaults missing values", function () {
        const params = {
            extensions: {
                pq_serialization_active: true,
                disabled_pq_schemes: 2,
            },
        };
        assert.deepEqual(readPqParameters(params), {
            serializationActive: true,
            emergencySunset: false,
            disabledSchemes: 2,
            authorityDeadline: 0,
            protectedProfileActive: false,
        });
        assert.deepEqual(readPqParameters({}), {
            serializationActive: false,
            emergencySunset: false,
            disabledSchemes: 0,
            authorityDeadline: 0,
            protectedProfileActive: false,
        });
        assert.deepEqual(readPqParameters(null), {
            serializationActive: false,
            emergencySunset: false,
            disabledSchemes: 0,
            authorityDeadline: 0,
            protectedProfileActive: false,
        });
    });

    it("returns the spec hard fork time when extensions do not override it", function () {
        assert.equal(getHardForkTime({}), HARDFORK_BTS_PQ_1_TIME);
        assert.equal(
            getHardForkTime(
                makeParams({hardfork_bts_pq_1_time: 1800000000})
            ),
            1800000000
        );
    });

    it("classifies chain migration state from the serialization latch", function () {
        assert.equal(
            migrationClass(makeParams({pq_serialization_active: false})),
            "classical-only"
        );
        assert.equal(
            migrationClass(makeParams({pq_serialization_active: true})),
            "and-hybrid"
        );
        assert.equal(
            authorityClass({
                weight_threshold: 1,
                key_auths: [["BTS", 1]],
                pq_key_auths: [],
            }),
            "classical-only"
        );
    });

    it("computeSchemeStatus enablement follows disabled_pq_schemes bits", function () {
        const noneDisabled = computeSchemeStatus(makeParams());
        assert.deepEqual(noneDisabled, {
            disabled_bitmask: 0,
            emergency_sunset: false,
            serialization_active: false,
            mldsa87: true,
            mldsa65: true,
            slhdsa: true,
            sha256_commitment: true,
        });

        const bitOne = computeSchemeStatus(
            makeParams({
                disabled_pq_schemes: 0b0001,
                pq_emergency_sunset: true,
                pq_serialization_active: true,
            })
        );
        assert.equal(bitOne.disabled_bitmask, 0b0001);
        assert.equal(bitOne.mldsa87, false);
        assert.equal(bitOne.mldsa65, true);
        assert.equal(bitOne.slhdsa, true);
        assert.equal(bitOne.sha256_commitment, true);
        assert.equal(bitOne.emergency_sunset, true);
        assert.equal(bitOne.serialization_active, true);
    });

    it("getPqStatus returns the canonical ChainStore shape", function () {
        assert.deepEqual(
            getPqStatus(
                makeParams({
                    pq_serialization_active: true,
                    pq_emergency_sunset: true,
                    disabled_pq_schemes: 4,
                    pq_authority_deadline: 1767225600,
                })
            ),
            {
                class: "and-hybrid",
                activation: true,
                latch: true,
                deadline: 1767225600,
                schemes: 4,
            }
        );
        assert.deepEqual(getPqStatus({}), {
            class: "classical-only",
            activation: false,
            latch: false,
            deadline: 0,
            schemes: 0,
        });
    });

    it("computeProtectionStatus reports account protection and authority class", function () {
        const params = makeParams({
            pq_serialization_active: true,
            disabled_pq_schemes: 2,
            pq_protected_profile_active: true,
            pq_authority_deadline: 1767225600,
        });
        const account = {
            id: "1.2.123",
            name: "alice",
            options: {
                pq_protected_profile: {
                    owner_change_delay_sec: 86400,
                    recovery_contest_period_sec: 172800,
                    guardians: ["1.2.1", "1.2.2"],
                    vault_mode: true,
                    light_profile: false,
                },
            },
            active: {
                weight_threshold: 1,
                key_auths: [],
                pq_key_auths: [["BTSMLD8", 1]],
            },
        };

        const status = computeProtectionStatus(params, account);
        assert.equal(status.account, "1.2.123");
        assert.equal(status.is_protected, true);
        assert.equal(status.authority_class, "pq-only");
        assert.equal(status.disabled_schemes, 2);
        assert.equal(status.enabled_schemes.mldsa87, true);
        assert.equal(status.enabled_schemes.mldsa65, false);
        assert.equal(status.sync_source, "chain");
        assert.equal(status.deadline, 1767225600);
        assert.deepEqual(status.anchor_state, {
            active: false,
            history_root: null,
            sync_source: "chain",
        });

        const unprotected = computeProtectionStatus(makeParams(), null);
        assert.equal(unprotected.account, null);
        assert.equal(unprotected.is_protected, false);
        assert.equal(unprotected.authority_class, "classical-only");
    });

    it("parseAnchorStatus handles bare hex, value wrapper, bytes, and absent anchor", function () {
        const hex = "a1".repeat(32);
        assert.deepEqual(parseAnchorStatus({state_anchor: hex}, 12345), {
            active: true,
            latest_anchor: hex,
            anchor_block: 12345,
            source: "block_header",
        });
        assert.deepEqual(parseAnchorStatus({state_anchor: {value: hex}}, 9), {
            active: true,
            latest_anchor: hex,
            anchor_block: 9,
            source: "block_header",
        });
        assert.deepEqual(
            parseAnchorStatus({state_anchor: Buffer.from(hex, "hex")}, 7),
            {
                active: true,
                latest_anchor: hex,
                anchor_block: 7,
                source: "block_header",
            }
        );
        assert.deepEqual(parseAnchorStatus({}, 100), {
            active: false,
            latest_anchor: null,
            anchor_block: null,
            source: "block_header",
        });
        assert.deepEqual(parseAnchorStatus(null), {
            active: false,
            latest_anchor: null,
            anchor_block: null,
            source: "block_header",
        });
    });
});
