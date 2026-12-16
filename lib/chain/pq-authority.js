/**
 * lib/chain/pq-authority.js — PQ-aware authority weight checks (Spec v2.0
 * Sections 4.14 and 13.1).
 *
 * Core's `verify_account_authority` RPC accepts only legacy secp256k1 keys.
 * This module evaluates an authority object in JavaScript and counts both
 * classical `key_auths` and `pq_key_auths`, so callers can check whether a set
 * of PQ keys satisfies an account's active authority.
 *
 * The evaluator ignores `account_auths` and `address_auths`. Core resolves
 * account authorities recursively; this check answers the narrower question a
 * custodian asks: do the keys I hold reach the key weight threshold?
 */
import {PublicKeyVariant} from "../ecc/index";

const PQ_PREFIX_PATTERN = /^(BTSMLD65|BTSMLD|BTSLHS|BTSCOM|BTSKEM)/;

/**
 * Unwrap a `pq_gated`/optional JSON wrapper. The Rust-style C++ wrapper
 * serializes as `{"value": ...}`; RPC responses sometimes inline the value.
 */
function unwrapGated(value) {
    if (
        value &&
        typeof value === "object" &&
        !Array.isArray(value) &&
        !(value instanceof Map) &&
        Object.prototype.hasOwnProperty.call(value, "value") &&
        Object.keys(value).length === 1
    ) {
        return value.value;
    }
    return value;
}

function variantId(variant) {
    return "pq:" + variant.type + ":" + variant.data.toString("hex");
}

/**
 * Stable identity for a key in any accepted form:
 * PublicKeyVariant, serializer pair [tag, data], {type, data}, base58 string,
 * or legacy PublicKey.
 */
function authorityKeyId(key) {
    if (key instanceof PublicKeyVariant) {
        return variantId(key);
    }
    if (Array.isArray(key)) {
        return variantId(PublicKeyVariant.fromObject(key));
    }
    if (typeof key === "string") {
        if (PQ_PREFIX_PATTERN.test(key)) {
            try {
                return variantId(PublicKeyVariant.fromPublicKeyString(key));
            } catch (error) {
                return "invalid:" + key;
            }
        }
        return "legacy:" + key;
    }
    if (key && typeof key === "object") {
        if (key.type !== undefined && key.data !== undefined) {
            return variantId(PublicKeyVariant.fromObject(key));
        }
        if (typeof key.toPublicKeyString === "function") {
            return "legacy:" + key.toPublicKeyString();
        }
    }
    return "unknown:" + String(key);
}

/** Iterate authority entries as [key, weight] pairs. */
function authorityEntries(auths) {
    const list = unwrapGated(auths);
    if (list === undefined || list === null) return [];
    if (Array.isArray(list)) return list;
    if (list instanceof Map) return Array.from(list.entries());
    if (typeof list === "object") return Object.entries(list);
    return [];
}

/**
 * Sum the weights of ``keys`` against an authority's key weight threshold.
 * Uses BigInt for weight accumulation to correctly handle weights > 2^53.
 *
 * @param {object} authority - {weight_threshold, key_auths, pq_key_auths, ...}
 * @param {Array} keys - supplied keys in any accepted form
 * @returns {{threshold: bigint, weight: bigint, satisfied: boolean,
 *   matched: string[], unmatched: string[]}}
 */
function evaluateAuthority(authority, keys) {
    if (!authority) {
        return {
            threshold: 0n,
            weight: 0n,
            satisfied: false,
            matched: [],
            unmatched: keys.map(authorityKeyId),
        };
    }
    const threshold = BigInt(authority.weight_threshold || 0);
    const supplied = keys.map(authorityKeyId);
    const suppliedSet = new Set(supplied);
    const matched = new Set();
    let weight = 0n;

    for (const field of ["key_auths", "pq_key_auths"]) {
        for (const entry of authorityEntries(authority[field])) {
            if (!Array.isArray(entry) || entry.length < 2) continue;
            const id = authorityKeyId(entry[0]);
            if (!suppliedSet.has(id)) continue;
            matched.add(id);
            weight += BigInt(entry[1]) || 0n;
        }
    }

    return {
        threshold: threshold,
        weight: weight,
        satisfied: threshold > 0n && weight >= threshold,
        matched: Array.from(matched),
        unmatched: supplied.filter((id) => !matched.has(id)),
    };
}

/**
 * True when ``keys`` reach the authority's key weight threshold.
 */
function verifyAuthoritySatisfied(authority, keys) {
    return evaluateAuthority(authority, keys || []).satisfied;
}

/**
 * Safe conversion of BigInt weight to Number when value fits in safe integer range.
 * Returns the Number value if it fits, otherwise throws.
 */
function weightToNumber(weight) {
    const safeMax = BigInt(Number.MAX_SAFE_INTEGER);
    if (weight > safeMax) {
        throw new Error(
            `Weight ${weight} exceeds MAX_SAFE_INTEGER (${Number.MAX_SAFE_INTEGER})`
        );
    }
    return Number(weight);
}

module.exports = {
    unwrapGated,
    authorityKeyId,
    authorityEntries,
    evaluateAuthority,
    verifyAuthoritySatisfied,
    authorityClass,
    buildPqKeyAuths,
    weightToNumber,
};

/**
 * Authority classification from the key families present (Spec 4.14):
 * classical-only, mixed, pq-only, or and-hybrid (both families at threshold).
 *
 * Per A3 §4.12: pq_only = PqTotal >= Threshold regardless of classical presence.
 */
function authorityClass(authority) {
    if (!authority) return "classical-only";

    const threshold = BigInt(authority.weight_threshold || 0);

    let classicalWeight = 0n;
    let pqWeight = 0n;
    let classicalCount = 0;
    let pqCount = 0;

    for (const entry of authorityEntries(authority && authority.key_auths)) {
        if (!Array.isArray(entry) || entry.length < 2) continue;
        classicalWeight += BigInt(entry[1] || 0);
        classicalCount++;
    }
    for (const entry of authorityEntries(authority && authority.pq_key_auths)) {
        if (!Array.isArray(entry) || entry.length < 2) continue;
        pqWeight += BigInt(entry[1] || 0);
        pqCount++;
    }

    const hasClassical = classicalCount > 0;
    const hasPq = pqCount > 0;

    // No keys at all → classical-only
    if (!hasClassical && !hasPq) return "classical-only";

    // PQ alone suffices → pq-only, regardless of classical presence (A3 §4.12)
    if (threshold > 0n && pqWeight >= threshold) return "pq-only";

    // Only PQ keys exist (but PQ doesn't reach threshold) → pq-only
    if (hasPq && !hasClassical) return "pq-only";

    // Only classical keys exist and classical suffices → classical-only
    if (threshold > 0n && classicalWeight >= threshold && !hasPq)
        return "classical-only";

    // Neither leg alone suffices, but both together do → and-hybrid
    if (
        threshold > 0n &&
        classicalWeight < threshold &&
        pqWeight < threshold &&
        classicalWeight + pqWeight >= threshold
    )
        return "and-hybrid";

    // Everything else → mixed
    return "mixed";
}

/**
 * Build `pq_key_auths` entries suitable for authority serializer `fromObject`.
 *
 * Each returned entry is `[[tag, data], weight]` where `[tag, data]` is the
 * wire-format public_key_variant (uint8(tag) || data) and `weight` is the key
 * weight. These entries can be passed directly as the `pq_key_auths` field of
 * an authority object to `ops.authority.fromObject()` or to
 * `TransactionBuilder.add_account_migrate_pq_operation()`.
 *
 * @param {PublicKeyVariant[]|Array<[number, Buffer]>} keys - PQ public keys
 *   in any accepted form (PublicKeyVariant instances or [tag, data] pairs).
 * @param {number[]} weights - weight for each key (same length as keys).
 * @returns {Array<[[number, Buffer], number]>} array of [key, weight] pairs.
 * @throws {Error} if keys/weights are invalid or mismatched.
 */
function buildPqKeyAuths(keys, weights) {
    if (!Array.isArray(keys)) {
        throw new Error("buildPqKeyAuths: keys must be an array");
    }
    if (!Array.isArray(weights)) {
        throw new Error("buildPqKeyAuths: weights must be an array");
    }
    if (keys.length !== weights.length) {
        throw new Error(
            "buildPqKeyAuths: keys and weights must have same length"
        );
    }
    return keys.map((key, i) => {
        const v =
            key instanceof PublicKeyVariant
                ? key
                : PublicKeyVariant.fromObject(key);
        return [[v.type, Buffer.from(v.data)], Number(weights[i]) || 0];
    });
}

module.exports = {
    unwrapGated,
    authorityKeyId,
    authorityEntries,
    evaluateAuthority,
    verifyAuthoritySatisfied,
    authorityClass,
    buildPqKeyAuths,
};
