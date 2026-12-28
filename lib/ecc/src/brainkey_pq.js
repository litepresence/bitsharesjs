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
import {hkdfSha384} from "./hkdf";
import assert from "assert";
const Buffer = require("safe-buffer").Buffer;

const DOMAIN_PREFIX = Buffer.from("BTS-PQ-v1", "ascii");
const ROLES = ["owner", "active", "memo"];

/**
 * EVID-4 / AX-R16: normalize brainkey bytes to Unicode NFC before UTF-8
 * encoding so NFC and NFD forms of the same phrase derive identical seeds.
 */
function nfcNormalizeBrainkeyBytes(brainkeyBytes) {
    return Buffer.from(brainkeyBytes.toString("utf8").normalize("NFC"), "utf8");
}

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
        value = value >>> 7;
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
    assert(
        ROLES.includes(role),
        "role must be one of 'owner', 'active', 'memo'"
    );
    return Buffer.concat([
        DOMAIN_PREFIX,
        encodeVaruint(accountIndex),
        Buffer.from(role, "ascii"),
    ]);
}

/**
 * 32-byte ML-DSA-87 seed: HKDF-SHA384(ikm=brainkey, salt=chain_id,
 * info=role_info, L=32).
 *
 * If ``extra_entropy`` is provided (32 bytes from CSPRNG), it is mixed into
 * the HKDF info as ``role_info || b"extra" || extra_entropy`` for domain
 * separation (Spec §7.2 independent entropy path).
 */
export function deriveMldsaSeed(
    brainkeyBytes,
    chainId,
    accountIndex,
    role,
    extraEntropy
) {
    assert(Buffer.isBuffer(brainkeyBytes), "brainkeyBytes must be a Buffer");
    assert(Buffer.isBuffer(chainId), "chainId must be a Buffer");
    brainkeyBytes = nfcNormalizeBrainkeyBytes(brainkeyBytes);
    let info = deriveRoleInfo(accountIndex, role);
    if (extraEntropy) {
        assert(
            Buffer.isBuffer(extraEntropy) && extraEntropy.length === 32,
            "extraEntropy must be a 32-byte Buffer"
        );
        info = Buffer.concat([
            info,
            Buffer.from("extra", "ascii"),
            extraEntropy,
        ]);
    }
    // Distinct per-algorithm label provides domain separation (R9-005).
    info = Buffer.concat([info, Buffer.from("mldsa", "ascii")]);
    return hkdfSha384(brainkeyBytes, chainId, info, 32);
}

/**
 * 64-byte ML-KEM-1024 seed: HKDF-SHA384(ikm=brainkey, salt=chain_id,
 * info=role_info, L=64).
 *
 * If ``extra_entropy`` is provided (32 bytes from CSPRNG), it is mixed into
 * the HKDF info as ``role_info || b"extra" || extra_entropy`` for domain
 * separation (Spec §7.2 independent entropy path).
 */
export function deriveMlkemSeed(
    brainkeyBytes,
    chainId,
    accountIndex,
    role,
    extraEntropy
) {
    assert(Buffer.isBuffer(brainkeyBytes), "brainkeyBytes must be a Buffer");
    assert(Buffer.isBuffer(chainId), "chainId must be a Buffer");
    brainkeyBytes = nfcNormalizeBrainkeyBytes(brainkeyBytes);
    let info = deriveRoleInfo(accountIndex, role);
    if (extraEntropy) {
        assert(
            Buffer.isBuffer(extraEntropy) && extraEntropy.length === 32,
            "extraEntropy must be a 32-byte Buffer"
        );
        info = Buffer.concat([
            info,
            Buffer.from("extra", "ascii"),
            extraEntropy,
        ]);
    }
    // Distinct per-algorithm label provides domain separation (R9-005).
    info = Buffer.concat([info, Buffer.from("mlkem", "ascii")]);
    return hkdfSha384(brainkeyBytes, chainId, info, 64);
}

/**
 * Derive the deterministic ML-DSA / ML-KEM seeds for a role.
 * Returns { mldsa_seed (32B), mlkem_seed (64B) }.
 *
 * If ``extra_entropy`` is provided (32 bytes from CSPRNG), it is mixed into
 * the HKDF info as ``role_info || b"extra" || extra_entropy`` for domain
 * separation (Spec §7.2 independent entropy path).
 */
export function derivePqSeeds(
    brainkeyBytes,
    chainId,
    accountIndex,
    role,
    extraEntropy
) {
    return {
        mldsaSeed: deriveMldsaSeed(
            brainkeyBytes,
            chainId,
            accountIndex,
            role,
            extraEntropy
        ),
        mlkemSeed: deriveMlkemSeed(
            brainkeyBytes,
            chainId,
            accountIndex,
            role,
            extraEntropy
        ),
    };
}

export {DOMAIN_PREFIX, ROLES};

// Re-export seed-based keygen functions from pq module
export {mlkem1024KeygenFromSeed, mldsa87KeygenFromSeed} from "./pq";
