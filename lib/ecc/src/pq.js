/**
 * lib/ecc/src/pq.js — Post-quantum crypto wrapper for bitshares-js.
 *
 * Wraps @noble/post-quantum (ESM) behind a CommonJS-friendly, lazily loaded
 * API. Exposes ML-KEM-1024 (FIPS 203) key generation / encapsulate /
 * decapsulate and ML-DSA-87 (FIPS 204) key generation / sign / verify.
 *
 * Policy tier (Section 7.3):
 *   - 'verification' (default): @noble/post-quantum may be used for ML-DSA-87
 *     verification and ML-KEM-1024 encaps in low-value / hot-wallet paths.
 *   - 'high-value': @noble/post-quantum is BLOCKED for signing; high-value
 *     browser signing MUST route to a WASM build of liboqs / AWS-LC-WASM or a
 *     native companion. Delegation stub is present; wiring the real WASM
 *     backend is a WP-J4/WP-J5 concern.
 *
 * All byte strings are raw Uint8Array unless noted. Key sizes follow FIPS 203
 * / FIPS 204:
 *   ML-KEM-1024: encapsulation key 1568 B, decapsulation key 3168 B,
 *     shared secret 32 B, ciphertext 1568 B.
 *   ML-DSA-87: secret key seed, public key 2592 B, signature 4627 B.
 */
const Buffer = require("safe-buffer").Buffer;
import {sha256, sha384} from "./hash";

// Canonical hybrid PQ-leg digest domain string, raw bytes (no length prefix,
// no null terminator). Matches C++ `pq_signature_store::hybrid_leg_digest()`:
//   SHA-384("BTS-PQ-HYBRID/v1" || chain_id(32) || tx_digest(32) ||
//           classical_sig(N) || key_ref(32)) -> 48 bytes.
const HYBRID_DOMAIN = Buffer.from("BTS-PQ-HYBRID/v1", "utf8");

// ---- Lazy ESM loading (@noble/post-quantum is ESM-only; this file is CJS) ----

let _mlKemModule = null;
let _mlKemReady = null;
let _mlDsaModule = null;
let _mlDsaReady = null;

function _loadMLKEM() {
    if (!_mlKemReady) {
        _mlKemReady = import("@noble/post-quantum/ml-kem.js").then((m) => {
            _mlKemModule = m;
        });
    }
    return _mlKemReady;
}

function _loadMLDSA() {
    if (!_mlDsaReady) {
        _mlDsaReady = import("@noble/post-quantum/ml-dsa.js").then((m) => {
            _mlDsaModule = m;
        });
    }
    return _mlDsaReady;
}

// ---- Policy tier -----------------------------------------------------------

// 'verification' (low-value hot wallet) | 'high-value'
// Default to 'high-value': @noble/post-quantum signing is BLOCKED by default
// per Spec §7.3 (pure-JS PQ signing limited to verification/low-value only).
// 'verification' tier allows ML-DSA-87 signing with @noble/post-quantum for
// low-value hot wallets ONLY. High-value signing MUST route to WASM/native.
let PQ_POLICY_TIER = "high-value";

/** Set the PQ policy tier. Defaults to 'high-value'. */
export function setPolicyTier(tier) {
    if (tier !== "verification" && tier !== "high-value") {
        throw new Error(`Unknown PQ policy tier: ${tier}. Use 'verification' (low-value hot wallet) or 'high-value' (default, blocks noble signing).`);
    }
    if (tier === "verification" && PQ_POLICY_TIER !== "verification") {
        console.warn(
            "[BTS-PQ] WARNING: Enabling 'verification' tier allows ML-DSA-87 signing " +
            "with @noble/post-quantum. This is NOT constant-time and is suitable " +
            "ONLY for low-value hot wallets. High-value accounts MUST use " +
            "WASM liboqs/AWS-LC or native companion. See Spec §7.3."
        );
    }
    PQ_POLICY_TIER = tier;
}

/** Get the current PQ policy tier. */
export function getPolicyTier() {
    return PQ_POLICY_TIER;
}

/** Throws when @noble/post-quantum signing is disallowed by the policy tier. */
function _requireSigningAllowed(what) {
    if (PQ_POLICY_TIER !== "verification") {
        throw new Error(
            `${what}: @noble/post-quantum signing is BLOCKED in '${PQ_POLICY_TIER}' tier. ` +
            "High-value signing MUST route to WASM liboqs / AWS-LC-WASM or native companion. " +
            "To enable low-value hot wallet signing, call setPolicyTier('verification') " +
            "with explicit user consent. See Spec §7.3."
        );
    }
}

// ---- Buffer <-> Uint8Array helpers ----------------------------------------

function _toBytes(input) {
    if (Buffer.isBuffer(input)) {
        return new Uint8Array(input);
    }
    if (input instanceof Uint8Array) {
        return input;
    }
    throw new Error("Expected Buffer or Uint8Array");
}

function _toBuffer(input) {
    if (Buffer.isBuffer(input)) {
        return input;
    }
    return Buffer.from(input);
}

// ---- ML-KEM-1024 (FIPS 203) ----------------------------------------------

/** Generate an ML-KEM-1024 key pair. Returns { ek, dk } as Buffers. */
export async function mlkem1024Keygen() {
    await _loadMLKEM();
    const {publicKey, secretKey} = _mlKemModule.ml_kem1024.keygen();
    return {ek: _toBuffer(publicKey), dk: _toBuffer(secretKey)};
}

/**
 * Generate an ML-KEM-1024 key pair from a 64-byte seed.
 * Returns { ek, dk } as Buffers.
 * The seed MUST be 64 bytes of cryptographically secure random data.
 */
export async function mlkem1024KeygenFromSeed(seed) {
    await _loadMLKEM();
    if (!Buffer.isBuffer(seed) || seed.length !== 64) {
        throw new Error("ML-KEM-1024 seed must be a 64-byte Buffer");
    }
    const {publicKey, secretKey} = _mlKemModule.ml_kem1024.keygen(seed);
    return {ek: _toBuffer(publicKey), dk: _toBuffer(secretKey)};
}

/**
 * Encapsulate a shared secret to an ML-KEM-1024 encapsulation key.
 * Returns { sharedSecret, cipherText } as Buffers.
 */
export async function mlkem1024Encapsulate(ek) {
    await _loadMLKEM();
    const {sharedSecret, cipherText} = _mlKemModule.ml_kem1024.encapsulate(
        _toBytes(ek)
    );
    return {
        sharedSecret: _toBuffer(sharedSecret),
        cipherText: _toBuffer(cipherText),
    };
}

/**
 * Decapsulate an ML-KEM-1024 ciphertext to the shared secret.
 * Returns the shared secret as a Buffer.
 */
export async function mlkem1024Decapsulate(cipherText, dk) {
    await _loadMLKEM();
    const sharedSecret = _mlKemModule.ml_kem1024.decapsulate(
        _toBytes(cipherText),
        _toBytes(dk)
    );
    return _toBuffer(sharedSecret);
}

// ---- ML-DSA-87 (FIPS 204) ------------------------------------------------

/** Generate an ML-DSA-87 key pair. Returns { secretKey, publicKey } as Buffers. */
export async function mldsa87Keygen() {
    await _loadMLDSA();
    const {publicKey, secretKey} = _mlDsaModule.ml_dsa87.keygen();
    return {secretKey: _toBuffer(secretKey), publicKey: _toBuffer(publicKey)};
}

/**
 * Sign a message with an ML-DSA-87 secret key under an optional context.
 * Verification-tier only. Returns the signature as a Buffer.
 * @noble/post-quantum API: sign(message, secretKey, { context }).
 */


/**
 * Generate an ML-DSA-87 key pair from a 32-byte seed.
 * Returns { secretKey, publicKey } as Buffers.
 * The seed MUST be 32 bytes of cryptographically secure random data.
 */
export async function mldsa87KeygenFromSeed(seed) {
    await _loadMLDSA();
    if (!Buffer.isBuffer(seed) || seed.length !== 32) {
        throw new Error("ML-DSA-87 seed must be a 32-byte Buffer");
    }
    const {publicKey, secretKey} = _mlDsaModule.ml_dsa87.keygen(seed);
    return {secretKey: _toBuffer(secretKey), publicKey: _toBuffer(publicKey)};
}

/**
 * Sign a message with an ML-DSA-87 secret key under an optional context.
 * Verification-tier only. Returns the signature as a Buffer.
 * @noble/post-quantum API: sign(message, secretKey, { context }).
 */
export async function mldsa87Sign(
    secretKey,
    message,
    context = new Uint8Array(0)
) {
    _requireSigningAllowed("mldsa87Sign");
    await _loadMLDSA();
    const signature = _mlDsaModule.ml_dsa87.sign(
        _toBytes(message),
        _toBytes(secretKey),
        {context: _toBytes(context)}
    );
    return _toBuffer(signature);
}

/**
 * Verify an ML-DSA-87 signature under an optional context. Returns boolean.
 * @noble/post-quantum API: verify(signature, message, publicKey, { context }).
 */
export async function mldsa87Verify(
    publicKey,
    message,
    signature,
    context = new Uint8Array(0)
) {
    await _loadMLDSA();
    return _mlDsaModule.ml_dsa87.verify(
        _toBytes(signature),
        _toBytes(message),
        _toBytes(publicKey),
        {context: _toBytes(context)}
    );
}

/**
 * Derive the ML-DSA-87 public key from an expanded secret key.
 * @noble/post-quantum internal: ml_dsa87.getPublicKey(secretKey).
 */
export async function mldsa87GetPublicKey(secretKey) {
    await _loadMLDSA();
    return _toBuffer(_mlDsaModule.ml_dsa87.getPublicKey(_toBytes(secretKey)));
}

/**
 * Canonical hybrid PQ-leg digest (BSIP-147 / BLOCKER-3).
 *
 * SHA-384("BTS-PQ-HYBRID/v1" || chain_id(32) || tx_digest(32) ||
 *         classical_sig(N) || key_ref(32)), full 48 bytes.
 *
 * Byte-for-byte match with C++ `pq_signature_store::hybrid_leg_digest()`:
 *   raw domain string (no varint/length prefix), raw 32-byte chain_id,
 *   raw 32-byte tx_digest, raw classical signature bytes, raw 32-byte key_ref,
 *   then SHA-384 over the full concatenation.
 *
 * @param {string} chainIdHex - 32-byte chain id as hex
 * @param {string} txDigestHex - 32-byte transaction digest as hex
 * @param {Buffer|Uint8Array} classicalSigBytes - raw classical signature bytes
 * @param {Buffer|Uint8Array} keyRefBytes - 32-byte key ref
 * @return {Buffer} 48-byte hybrid leg digest
 */
export function hybridLegDigest(
    chainIdHex,
    txDigestHex,
    classicalSigBytes,
    keyRefBytes
) {
    const chainIdBytes = Buffer.from(chainIdHex, "hex");
    const txDigestBytes = Buffer.from(txDigestHex, "hex");
    const classical = Buffer.from(classicalSigBytes);
    const keyRef = Buffer.from(keyRefBytes);

    if (chainIdBytes.length !== 32) {
        throw new Error(
            `hybridLegDigest: chain_id must be 32 bytes, got ${chainIdBytes.length}`
        );
    }
    if (txDigestBytes.length !== 32) {
        throw new Error(
            `hybridLegDigest: tx_digest must be 32 bytes, got ${txDigestBytes.length}`
        );
    }
    if (keyRef.length !== 32) {
        throw new Error(
            `hybridLegDigest: key_ref must be 32 bytes, got ${keyRef.length}`
        );
    }

    const preimage = Buffer.concat([
        HYBRID_DOMAIN,
        chainIdBytes,
        txDigestBytes,
        classical,
        keyRef,
    ]);
    return sha384(preimage); // 48 bytes (encoding undefined -> Buffer)
}

/**
 * Canonical base PQ-leg digest (mirrors C++ `transaction::pq_leg_digest()`).
 *
 * SHA-256(varint(len(domain)) || "BTS-PQ-HYBRID/v1" || chain_id(32) ||
 *         tx_digest(32)), full 32 bytes. The domain is written with a varint
 *     length prefix (no null terminator), matching fc::raw::pack of a string.
 *
 * This is the input to the tag-0 per-key digest:
 *   per_key_digest = SHA-256(pqLegDigest(chain_id, tx_digest) || key_ref)
 *
 * @param {string} chainIdHex - 32-byte chain id as hex
 * @param {string} txDigestHex - 32-byte transaction digest as hex
 * @return {Buffer} 32-byte base PQ-leg digest
 */
export function pqLegDigest(chainIdHex, txDigestHex) {
    const chainIdBytes = Buffer.from(chainIdHex, "hex");
    const txDigestBytes = Buffer.from(txDigestHex, "hex");

    if (chainIdBytes.length !== 32) {
        throw new Error(
            `pqLegDigest: chain_id must be 32 bytes, got ${chainIdBytes.length}`
        );
    }
    if (txDigestBytes.length !== 32) {
        throw new Error(
            `pqLegDigest: tx_digest must be 32 bytes, got ${txDigestBytes.length}`
        );
    }

    const domain = Buffer.from("BTS-PQ-HYBRID/v1", "utf8");
    // varint length prefix: domain length (18) fits in a single byte.
    const len = Buffer.from([domain.length]);
    const preimage = Buffer.concat([len, domain, chainIdBytes, txDigestBytes]);
    return sha256(preimage); // 32 bytes (encoding undefined -> Buffer)
}

export {PQ_POLICY_TIER as POLICY_TIER_DEFAULT};
