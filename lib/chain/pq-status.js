/**
 * lib/chain/pq-status.js — pure parsers for post-quantum chain status.
 *
 * The three discovery surfaces required by Spec v2.0 Sections 4.14 and 13.1
 * (getProtectionStatus, getSchemeStatus, getAnchorStatus) need the same chain
 * parameters and block-header fields. The parsing lives here so the UI can
 * unit-test it without a node connection; ChainStore supplies the RPC data.
 *
 * Chain parameters are read from `global_properties.parameters.extensions.value`:
 *
 *   pq_serialization_active   bool     PQ wire serialization is latched on
 *   pq_emergency_sunset       bool     one-way emergency sunset latch
 *   disabled_pq_schemes       uint32   bit set over pq_public_key_type tags
 *   pq_authority_deadline     time     legacy authority sunset, 0 = disabled
 *   pq_protected_profile_active bool   protected-profile enforcement is on
 */
const Buffer = require("safe-buffer").Buffer;
const { authorityClass } = require("./pq-authority");

/** Hard fork activation constant (Spec 10.1, HARDFORK_BTS_PQ_1_TIME). */
const HARDFORK_BTS_PQ_1_TIME = 1924992000; // 2031-01-01T00:00:00Z

/**
 * PQ schemes indexed by pq_public_key_type tag (Spec Appendix F.3).
 * Bit N of disabled_pq_schemes disables the scheme with tag N.
 */
const PQ_SCHEMES = [
    {tag: 0, key: "mldsa87", algorithm: "ML-DSA-87", implemented: true},
    {tag: 1, key: "mldsa65", algorithm: "ML-DSA-65", implemented: false},
    {tag: 2, key: "slhdsa", algorithm: "SLH-DSA", implemented: true},
    {
        tag: 3,
        key: "sha256_commitment",
        algorithm: "SHA-256 commitment",
        implemented: true,
    },
];

function _extensionsValue(chainParameters) {
    const parameters = chainParameters || {};
    const extensions = parameters.extensions || {};
    // get_global_properties returns extensions as {value: {...}}. Some
    // callers pass the value object directly.
    if (extensions.value && typeof extensions.value === "object") {
        return extensions.value;
    }
    return extensions;
}

function _uint32(value) {
    return typeof value === "number" && isFinite(value) ? value >>> 0 : 0;
}

/**
 * Read the PQ fields from a chain_parameters object.
 *
 * @param {object} chainParameters - global_properties.parameters
 * @returns {{serializationActive: boolean, emergencySunset: boolean,
 *   disabledSchemes: number, authorityDeadline: number,
 *   protectedProfileActive: boolean}}
 */
function readPqParameters(chainParameters) {
    const value = _extensionsValue(chainParameters);
    return {
        serializationActive: !!value.pq_serialization_active,
        emergencySunset: !!value.pq_emergency_sunset,
        disabledSchemes: _uint32(value.disabled_pq_schemes),
        authorityDeadline: _uint32(value.pq_authority_deadline),
        protectedProfileActive: !!value.pq_protected_profile_active,
    };
}

/**
 * Authority migration class (Spec 4.14): classical-only, mixed, pq-only or
 * and-hybrid. Determined from the account's authority, not just chain params.
 * If no authority is provided, falls back to chain parameter.
 */
function migrationClass(chainParameters, authority) {
    if (authority) {
        return authorityClass(authority);
    }
    return readPqParameters(chainParameters).serializationActive
        ? "and-hybrid"
        : "classical-only";
}

/**
 * Per-scheme enablement from the disabled_pq_schemes bit set.
 *
 * @param {object} chainParameters - global_properties.parameters
 * @returns {{mldsa87: boolean, mldsa65: boolean, slhdsa: boolean,
 *   sha256_commitment: boolean, disabled_bitmask: number,
 *   emergency_sunset: boolean, serialization_active: boolean}}
 */
function computeSchemeStatus(chainParameters) {
    const pq = readPqParameters(chainParameters);
    const status = {
        disabled_bitmask: pq.disabledSchemes,
        emergency_sunset: pq.emergencySunset,
        serialization_active: pq.serializationActive,
    };
    for (const scheme of PQ_SCHEMES) {
        status[scheme.key] = (pq.disabledSchemes & (1 << scheme.tag)) === 0;
    }
    return status;
}

/**
 * Get the hard fork time from chain parameters or node.
 * Falls back to the spec constant if not available.
 *
 * @param {object} chainParameters - global_properties.parameters
 * @returns {number} Unix timestamp of hard fork activation
 */
function getHardForkTime(chainParameters) {
    const value = _extensionsValue(chainParameters);
    if (value.hardfork_bts_pq_1_time !== undefined) {
        return _uint32(value.hardfork_bts_pq_1_time);
    }
    return HARDFORK_BTS_PQ_1_TIME;
}

function _normalizeProfile(profile) {
    if (!profile) return null;
    return {
        owner_change_delay_sec: _uint32(profile.owner_change_delay_sec),
        recovery_contest_period_sec: _uint32(
            profile.recovery_contest_period_sec
        ),
        guardians: profile.guardians || [],
        vault_mode: !!profile.vault_mode,
        light_profile: !!profile.light_profile,
    };
}

/**
 * Protected-account status for one account.
 *
 * @param {object} chainParameters - global_properties.parameters
 * @param {object} account - account object from get_accounts (must include owner/active authorities)
 * @returns {{authority_class: string, is_protected: boolean, enabled_schemes: object,
 *   disabled_schemes: number, anchor_state: object, history_root: string|null,
 *   sync_source: string, fork_time: number, deadline: number, account: string|null}}
 */
function computeProtectionStatus(chainParameters, account) {
    const pq = readPqParameters(chainParameters);
    const profile = _normalizeProfile(
        account &&
            (account.protected_profile ||
                account.protectedProfile ||
                (account.options && account.options.pq_protected_profile))
    );

    // Use account's authority for classification if available
    const authority = account?.active || account?.owner || {};
    const authority_class = migrationClass(chainParameters, authority);

    const fork_time = getHardForkTime(chainParameters);
    const scheme_status = computeSchemeStatus(chainParameters);
    const enabled_schemes = {};
    const disabled_schemes = _uint32(
        _extensionsValue(chainParameters).disabled_pq_schemes || 0
    );
    for (const scheme of PQ_SCHEMES) {
        enabled_schemes[scheme.key] = (disabled_schemes & (1 << scheme.tag)) === 0;
    }

    // Build anchor_state from chain parameters
    const anchor_state = {
        active: false, // Would need block header to determine
        history_root: null,
        sync_source: "chain",
    };

    return {
        account: account ? account.id || account.name || null : null,
        authority_class: migrationClass(chainParameters, authority),
        is_protected: profile !== null,
        enabled_schemes: enabled_schemes,
        disabled_schemes: disabled_schemes,
        anchor_state: anchor_state,
        history_root: anchor_state.latest_anchor,
        sync_source: anchor_state.sync_source,
        fork_time: fork_time,
        deadline: pq.authorityDeadline,
    };
}

/**
 * Canonical state-hash anchor status from a block header.
 *
 * `state_anchor` is `fc::raw::pq_gated<fc::sha256>` (BSIP-145): absent from
 * block headers in legacy format, a 32-byte state hash in current format.
 * RPC responses give the bare hex string; a decoded `{value}` wrapper is also
 * accepted.
 *
 * @param {object} blockHeader - signed_block_header from get_block_header
 * @param {number} [blockNum] - block number the header belongs to
 * @returns {{active: boolean, latest_anchor: string|null,
 *   anchor_block: number|null, source: string}}
 */
function parseAnchorStatus(blockHeader, blockNum) {
    let anchor = blockHeader && blockHeader.state_anchor;
    if (anchor && typeof anchor === "object" && anchor.value !== undefined) {
        anchor = anchor.value;
    }
    if (anchor instanceof Uint8Array) {
        anchor = Buffer.from(anchor).toString("hex");
    }
    if (typeof anchor === "string" && anchor.length > 0) {
        return {
            active: true,
            latest_anchor: anchor,
            anchor_block: blockNum === undefined ? null : blockNum,
            source: "block_header",
        };
    }
    return {
        active: false,
        latest_anchor: null,
        anchor_block: null,
        source: "block_header",
    };
}

/**
 * Canonical PQ chain status (Spec v2.0 Sections 4.14 and 13.1).
 * Same return shape as ChainStore.getPqStatus:
 *   {class, activation, latch, deadline, schemes}
 *
 * @param {object} chainParameters - global_properties.parameters
 * @returns {{class: string, activation: boolean, latch: boolean,
 *   deadline: number, schemes: number}}
 */
function getPqStatus(chainParameters) {
    const pq = readPqParameters(chainParameters);
    // Chain-level status has no account authority; pass null so migrationClass
    // falls back to the chain parameter (matching Python compute_protection_status(params, None)).
    return {
        class: migrationClass(chainParameters, null),
        activation: pq.serializationActive,
        latch: pq.emergencySunset,
        deadline: pq.authorityDeadline,
        schemes: pq.disabledSchemes,
    };
}

module.exports = {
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
};
