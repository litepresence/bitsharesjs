/**
 * lib/chain/pq-witness.js — PQ block-signing key support for witness
 * operations (Spec v2.0 Section 13.1).
 *
 * Core's witness_create_operation and witness_update_operation append a gated
 * field:
 *
 *     fc::raw::pq_gated< optional< pq_public_key_type > > new_pq_signing_key
 *
 * The field is empty in legacy format and carries the PQ block signing key in
 * current format. This SDK only serializes current format (the PQ wire
 * format), so the builders below put the key in the operation object and
 * TransactionBuilder refuses to add the operation until operations.js has
 * been regenerated from core with that field. Silently dropping the key would
 * register a witness that can never produce a PQ-signed block.
 */
import { PublicKeyVariant } from "../ecc/index";

/** GRAPHENE_MAX_URL_LENGTH in core's protocol config. */
const MAX_URL_LENGTH = 127;

class PqWitnessError extends Error {
    constructor(message) {
        super(message);
        this.name = "PqWitnessError";
    }
}

/**
 * Convert a caller supplied PQ signing key into a PublicKeyVariant.
 *
 * Accepts a PublicKeyVariant, a base58 string (BTSMLD / BTSMLD65 / BTSLHS /
 * BTSCOM), or the serializer pair form [tag, data].
 */
function normalizePqSigningKey(key) {
    if (key === undefined || key === null) {
        throw new PqWitnessError("pq_signing_key is required");
    }
    if (key instanceof PublicKeyVariant) {
        return key;
    }
    if (typeof key === "string") {
        return PublicKeyVariant.fromPublicKeyString(key);
    }
    if (Array.isArray(key)) {
        return PublicKeyVariant.fromObject(key);
    }
    if (typeof key === "object" && key.type !== undefined) {
        return PublicKeyVariant.fromObject(key);
    }
    throw new PqWitnessError(
        "pq_signing_key must be a PublicKeyVariant, base58 string, or [tag, data] pair"
    );
}

function _checkUrl(url, field) {
    if (typeof url !== "string") {
        throw new PqWitnessError(field + " must be a string");
    }
    if (url.length >= MAX_URL_LENGTH) {
        throw new PqWitnessError(
            field + " must be shorter than " + MAX_URL_LENGTH + " bytes"
        );
    }
}

function _variantPair(key) {
    return [key.type, key.data];
}

/**
 * Build a witness_create operation object that carries a PQ block signing key.
 *
 * A legacy block_signing_key is still required. The chain keeps the classical
 * key in the header during the transition window and adds the PQ signature
 * alongside it (signed_block_header.witness_pq_signature).
 *
 * @param {string} witnessAccount - account id or name (1.2.x)
 * @param {string} url - witness URL
 * @param {object} options - {block_signing_key, pq_signing_key, fee?}
 * @returns {object} witness_create operation object
 */
function buildCreateWitnessPq(witnessAccount, url, options = {}) {
    if (!witnessAccount) {
        throw new PqWitnessError("witness_account is required");
    }
    _checkUrl(url, "url");
    if (!options.block_signing_key) {
        throw new PqWitnessError(
            "block_signing_key is required; witnesses keep a classical key during the hybrid transition"
        );
    }
    const pqKey = normalizePqSigningKey(options.pq_signing_key);
    return {
        fee: options.fee || { amount: 0, asset_id: 0 },
        witness_account: witnessAccount,
        url: url,
        block_signing_key: options.block_signing_key,
        new_pq_signing_key: _variantPair(pqKey),
    };
}

/**
 * Build a witness_update operation object that carries a PQ block signing key.
 *
 * @param {string} witness - witness object id (1.6.x)
 * @param {string} witnessAccount - account id or name (1.2.x)
 * @param {object} options - {new_url?, new_signing_key?, pq_signing_key,
 *   fee?}
 * @returns {object} witness_update operation object
 */
function buildUpdateWitnessPq(witness, witnessAccount, options = {}) {
    if (!witness) {
        throw new PqWitnessError("witness is required");
    }
    if (!witnessAccount) {
        throw new PqWitnessError("witness_account is required");
    }
    if (options.new_url !== undefined && options.new_url !== null) {
        _checkUrl(options.new_url, "new_url");
    }
    const pqKey = normalizePqSigningKey(options.pq_signing_key);
    const operation = {
        fee: options.fee || { amount: 0, asset_id: 0 },
        witness: witness,
        witness_account: witnessAccount,
        new_url: options.new_url === undefined ? null : options.new_url,
        new_signing_key:
            options.new_signing_key === undefined
                ? null
                : options.new_signing_key,
        new_pq_signing_key: _variantPair(pqKey),
    };
    return operation;
}

/**
 * True when a generated operation serializer declares the gated PQ signing
 * key field.
 */
function supportsPqSigningKey(serializer) {
    return !!(
        serializer &&
        Array.isArray(serializer.keys) &&
        serializer.keys.indexOf("new_pq_signing_key") !== -1
    );
}

module.exports = {
    PqWitnessError,
    MAX_URL_LENGTH,
    normalizePqSigningKey,
    buildCreateWitnessPq,
    buildUpdateWitnessPq,
    supportsPqSigningKey,
};
