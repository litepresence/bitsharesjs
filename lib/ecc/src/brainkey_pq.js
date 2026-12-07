/**
 * lib/ecc/src/brainkey_pq.js — Post-quantum brainkey derivation (BSIP-138, Section 3.3).
 *
 * Deterministic post-quantum key derivation from the existing 16-word brainkey
 * via HKDF-SHA-384. Users keep their existing backup phrase; wallets derive PQ
 * keys instead of requiring a new backup.
 *
 * Normative pseudocode (all repos implement identically, matching
 * python-bitshares bitsharesbase/pq/brainkey.py):
 *
 *     role_info = 'BTS-PQ-v1' || varuint(account_index) || role
 *     # role: 'owner' | 'active' | 'memo'
 *
 *     mldsa_seed  = HKDF-SHA384(ikm=brainkey_bytes, salt=chain_id, info=role_info, L=32)
 *     mlkem_seed  = HKDF-SHA384(ikm=brainkey_bytes, salt=chain_id, info=role_info, L=64)
 *
 * The ML-DSA-87 seed is 32 bytes (FIPS 204 requirement); the ML-KEM-1024 seed
 * is 64 bytes (FIPS 203 requirement). Keys are role-separated and chain-bound.
 *
 * This module derives the deterministic seeds (the fully verifiable KDF half of
 * BSIP-138). All functions are synchronous (HKDF-SHA-384 is implemented with
 * createHmac; no async dependency).
 */
import { createHmac } from "crypto";
import assert from "assert";
const Buffer = require("safe-buffer").Buffer;

const DOMAIN_PREFIX = Buffer.from("BTS-PQ-v1", "ascii");
const ROLES = ["owner", "active", "memo"];

/** Minimal unsigned LEB128 varuint encoding for account_index. */
export function encodeVaruint(value) {
    assert.equal(
        Number.isInteger(value) && value >= 0,
        true,
        "account_index must be a non-negative integer"
    );
    const out = [];
    while (true) {
        let byte = value & 0x7f;
        value = value >> 7;
        if (value) {
            out.push(byte | 0x80);
        } else {
            out.push(byte);
            break;
        }
    }
    return Buffer.from(out);
}

/** Build the HKDF info string: ``BTS-PQ-v1 || varuint(index) || role``. */
export function deriveRoleInfo(accountIndex, role) {
    assert(ROLES.includes(role), "role must be one of 'owner', 'active', 'memo'");
    return Buffer.concat([
        DOMAIN_PREFIX,
        encodeVaruint(accountIndex),
        Buffer.from(role, "ascii"),
    ]);
}

/** HKDF-SHA-384 extract-and-expand to ``length`` bytes. Matches Python's
 *  backend.hkdf_sha384(ikm, salt, info, length). */
function hkdfSha384(ikm, salt, info, length) {
    const HashLen = 48; // SHA-384
    salt = salt || Buffer.alloc(HashLen, 0);

    // extract: PRK = HMAC-SHA-384(salt, IKM)
    const prk = createHmac("sha384", salt).update(ikm).digest();

    // expand: T = PRK; T_i = HMAC-SHA-384(PRK, T_{i-1} || info || i)
    let t = Buffer.alloc(0);
    const output = [];
    let produced = 0;
    let counter = 1;
    while (produced < length) {
        const h = createHmac("sha384", prk);
        h.update(t);
        if (info && info.length) h.update(info);
        h.update(Buffer.from([counter]));
        t = h.digest();
        output.push(t);
        produced += t.length;
        counter += 1;
    }
    return Buffer.concat(output).slice(0, length);
}

/**
 * 32-byte ML-DSA-87 seed: HKDF-SHA384(ikm=brainkey, salt=chain_id,
 * info=role_info, L=32).
 */
export function deriveMldsaSeed(brainkeyBytes, chainId, accountIndex, role) {
    assert(Buffer.isBuffer(brainkeyBytes), "brainkeyBytes must be a Buffer");
    assert(Buffer.isBuffer(chainId), "chainId must be a Buffer");
    const info = deriveRoleInfo(accountIndex, role);
    return hkdfSha384(
        brainkeyBytes,
        chainId,
        info,
        32
    );
}

/**
 * 64-byte ML-KEM-1024 seed: HKDF-SHA384(ikm=brainkey, salt=chain_id,
 * info=role_info, L=64).
 */
export function deriveMlkemSeed(brainkeyBytes, chainId, accountIndex, role) {
    assert(Buffer.isBuffer(brainkeyBytes), "brainkeyBytes must be a Buffer");
    assert(Buffer.isBuffer(chainId), "chainId must be a Buffer");
    const info = deriveRoleInfo(accountIndex, role);
    return hkdfSha384(
        brainkeyBytes,
        chainId,
        info,
        64
    );
}

/**
 * Derive the deterministic ML-DSA / ML-KEM seeds for a role.
 * Returns { mldsa_seed (32B), mlkem_seed (64B) }.
 */
export function derivePqSeeds(brainkeyBytes, chainId, accountIndex, role) {
    return {
        mldsaSeed: deriveMldsaSeed(brainkeyBytes, chainId, accountIndex, role),
        mlkemSeed: deriveMlkemSeed(brainkeyBytes, chainId, accountIndex, role),
    };
}

export { DOMAIN_PREFIX, ROLES };
