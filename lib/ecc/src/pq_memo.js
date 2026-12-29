/**
 * lib/ecc/src/pq_memo.js — Post-quantum memo encryption (BSIP-139) for bitshares-js.
 *
 * Replaces the legacy secp256k1 ECIES memo (ECDH → SHA-512 → AES-256-CBC with a
 * malleable 4-byte SHA-256 checksum) with ML-KEM-1024 encapsulation plus
 * AES-256-GCM, with an HKDF-SHA-384 hybrid combiner during the transition
 * window.
 *
 * Canonical binary memo layout (matches python-bitshares
 * bitsharesbase/pq/memo.py and core's pq_memo.cpp, for JS↔Python↔core
 * interop — AX-J2):
 *
 *   offset  size   field
 *   0       1      version (0x01)
 *   1       1568   sender ephemeral ML-KEM-1024 encapsulation key
 *   1569    1568   ML-KEM-1024 ciphertext (encapsulated to recipient ek)
 *   3137    33     sender classical ephemeral pubkey (33 zero bytes in pure-PQ)
 *   3170    12     AES-GCM nonce
 *   3182    var    AES-256-GCM ciphertext || 16-byte tag
 *
 * The GCM plaintext is the 4-byte SHA-256 checksum of the message followed by
 * the message itself; the checksum is authenticated by GCM.
 *
 * The shared secret is derived via HKDF-SHA-384 with context
 * SHA-384("BTS-PQ-memo-v1-pq" || sender_ek || recipient_ek ||
 * sender_classical_pub || kem_ct), where sender_classical_pub is the 33 zero
 * bytes in pure-PQ mode. Hybrid memos are rejected in JS because the classical
 * ECDH leg is not implemented; Python and core implement the hybrid path.
 *
 * The PQ1 interim magic prefix ("PQ1") is applied by the memo registry
 * (WP-J3 / WP-C8), not here; this module produces the canonical payload that
 * the registry wraps.
 *
 * All functions are async because ML-KEM is backed by @noble/post-quantum,
 * which is ESM-only and loaded via dynamic import (see lib/ecc/src/pq.js).
 */
import {
    createCipheriv,
    createDecipheriv,
    createHash,
    randomBytes,
} from "crypto";
import assert from "assert";
import {hkdfSha384} from "./hkdf";
import {sha256} from "./hash";
import {
    mlkem1024Keygen,
    mlkem1024Encapsulate,
    mlkem1024Decapsulate,
} from "./pq";
const Buffer = require("safe-buffer").Buffer;

const PQ_MEMO_VERSION = 0x01;
const MLKEM_1024_EK_LEN = 1568;
const MLKEM_1024_CT_LEN = 1568;
const AES_GCM_NONCE_LEN = 12;
const AES_GCM_TAG_LEN = 16;
const CHECKSUM_LEN = 4;
const DERIVED_KEY_LEN = 32;

class PQMemoError extends Error {
    constructor(message) {
        super(message);
        this.name = "PQMemoError";
    }
}

function _context(senderEk, recipientEk, ciphertext, hybrid, senderClassicalPub) {
    const h = createHash("sha384");
    h.update(Buffer.from("BTS-PQ-memo-v1" + (hybrid ? "-hybrid" : "-pq")));
    h.update(senderEk);
    h.update(recipientEk);
    // senderClassicalPub is REQUIRED per BSIP-139 / core implementation.
    // In pure-PQ mode it is 33 zero bytes; in hybrid mode it's the
    // sender's ephemeral secp256k1 public key (33 bytes compressed).
    // Must always be provided to match core/C++ and Python implementations.
    if (!Buffer.isBuffer(senderClassicalPub) || senderClassicalPub.length !== 33) {
        throw new PQMemoError(
            "senderClassicalPub must be 33 bytes (33 zero bytes in pure-PQ mode)"
        );
    }
    h.update(senderClassicalPub);
    h.update(ciphertext);
    return h.digest();
}

function _deriveKey(sharedSecret, context) {
    return hkdfSha384(sharedSecret, Buffer.alloc(0), context, DERIVED_KEY_LEN);
}

/**
 * Encrypt ``message`` for ``recipientEk`` using an ephemeral ML-KEM key.
 *
 * Returns a dict matching python-bitshares encode_memo_dict:
 *   { message: hex(ct_and_tag), nonce: decimal string, version: 1,
 *     from_ek: hex, to_ek: hex, ct: hex }
 */
export async function encodePQMemo(recipientEk, message, options = {}) {
    assert(Buffer.isBuffer(recipientEk), "recipientEk must be a Buffer");
    assert.equal(
        recipientEk.length,
        MLKEM_1024_EK_LEN,
        `recipientEk must be ${MLKEM_1024_EK_LEN} bytes`
    );
    const hybrid = options.hybrid === true;
    if (hybrid) {
        throw new PQMemoError(
            "hybrid memo not supported in JS: classical ECDH leg not implemented. " +
                "Use hybrid=false for pure PQ memos (ML-KEM-1024 + AES-256-GCM only)."
        );
    }
    const messageBuf =
        typeof message === "string" ? Buffer.from(message, "utf8") : message;
    assert(Buffer.isBuffer(messageBuf), "message must be a string or Buffer");

    const nonce =
        options.nonce !== undefined
            ? Buffer.from(options.nonce)
            : randomBytes(AES_GCM_NONCE_LEN);
    assert.equal(
        nonce.length,
        AES_GCM_NONCE_LEN,
        `nonce must be ${AES_GCM_NONCE_LEN} bytes`
    );

    // Ephemeral sender key pair: encapsulate to recipient, embed sender ek.
    const {ek} = await mlkem1024Keygen();
    const {sharedSecret, cipherText} = await mlkem1024Encapsulate(recipientEk);

    // sender_classical_pub is 33 zero bytes in pure-PQ mode
    const senderClassicalPub = Buffer.alloc(33, 0);
    const context = _context(ek, recipientEk, cipherText, hybrid, senderClassicalPub);
    const key = _deriveKey(sharedSecret, context);

    const checksum = sha256(messageBuf).slice(0, CHECKSUM_LEN);
    const plaintext = Buffer.concat([checksum, messageBuf]);

    const cipher = createCipheriv("aes-256-gcm", key, nonce);
    const ctParts = [];
    ctParts.push(cipher.update(plaintext));
    ctParts.push(cipher.final());
    const ct = Buffer.concat(ctParts);
    const tag = cipher.getAuthTag();
    const ctAndTag = Buffer.concat([ct, tag]);

    return {
        message: ctAndTag.toString("hex"),
        nonce: nonce.toString("hex"), // raw hex bytes, matches C++ raw 12-byte nonce
        version: PQ_MEMO_VERSION,
        from_ek: ek.toString("hex"),
        to_ek: recipientEk.toString("hex"),
        ct: cipherText.toString("hex"),
    };
}

/**
 * Encode a PQ memo and return the canonical flat binary payload:
 *   version(1) || sender_ek(1568) || kem_ct(1568) ||
 *   nonce(12) || ct_and_tag(var)
 *
 * This is the raw payload that the PQ1 registry wraps with the "PQ1" magic prefix,
 * and that C++ stores in memo_data.pq_ciphertext. Matches python-bitshares
 * encode_memo() byte-for-byte. sender_classical_pub and key_ids are metadata,
 * NOT on the wire.
 */
export async function encodePQMemoRaw(recipientEk, message, options = {}) {
    assert(Buffer.isBuffer(recipientEk), "recipientEk must be a Buffer");
    assert.equal(
        recipientEk.length,
        MLKEM_1024_EK_LEN,
        `recipientEk must be ${MLKEM_1024_EK_LEN} bytes`
    );
    const hybrid = options.hybrid === true;
    if (hybrid) {
        throw new PQMemoError(
            "hybrid memo not supported in JS: classical ECDH leg not implemented. " +
                "Use hybrid=false for pure PQ memos (ML-KEM-1024 + AES-256-GCM only)."
        );
    }
    const messageBuf =
        typeof message === "string" ? Buffer.from(message, "utf8") : message;
    assert(Buffer.isBuffer(messageBuf), "message must be a string or Buffer");

    const nonce =
        options.nonce !== undefined
            ? Buffer.from(options.nonce)
            : randomBytes(AES_GCM_NONCE_LEN);
    assert.equal(
        nonce.length,
        AES_GCM_NONCE_LEN,
        `nonce must be ${AES_GCM_NONCE_LEN} bytes`
    );

    // Ephemeral sender key pair: encapsulate to recipient, embed sender ek.
    const {ek} = await mlkem1024Keygen();
    const {sharedSecret, cipherText} = await mlkem1024Encapsulate(recipientEk);

    // sender_classical_pub is 33 zero bytes in pure-PQ mode
    const senderClassicalPub = Buffer.alloc(33, 0);
    const context = _context(ek, recipientEk, cipherText, hybrid, senderClassicalPub);
    const key = _deriveKey(sharedSecret, context);

    const checksum = sha256(messageBuf).slice(0, CHECKSUM_LEN);
    const plaintext = Buffer.concat([checksum, messageBuf]);

    const cipher = createCipheriv("aes-256-gcm", key, nonce);
    const ctParts = [];
    ctParts.push(cipher.update(plaintext));
    ctParts.push(cipher.final());
    const ct = Buffer.concat(ctParts);
    const tag = cipher.getAuthTag();
    const ctAndTag = Buffer.concat([ct, tag]);

    // Canonical flat payload: version || sender_ek || kem_ct || nonce || ct_and_tag
    // sender_classical_pub is 33 zero bytes in pure-PQ mode (used in KDF context,
    // not serialized). key_ids are metadata, not on the wire.
    return Buffer.concat([
        Buffer.from([PQ_MEMO_VERSION]),
        ek,
        cipherText,
        nonce,
        ctAndTag,
    ]);
}

/**
 * Decode a PQ memo dict to plaintext, matching python-bitshares
 * decode_memo_payload semantics.
 *
 * ``recipientDk`` is the recipient's ML-KEM-1024 decapsulation key;
 * ``recipientEk`` is the recipient's encapsulation key (bound into the KDF
 * context so both public keys participate).
 */
export async function decodePQMemo(
    memoDict,
    recipientDk,
    recipientEk,
    options = {}
) {
    assert(Buffer.isBuffer(recipientDk), "recipientDk must be a Buffer");
    assert(Buffer.isBuffer(recipientEk), "recipientEk must be a Buffer");
    assert.equal(
        recipientDk.length,
        3168,
        "recipientDk must be 3168 bytes (ML-KEM-1024 DK)"
    );
    assert.equal(
        recipientEk.length,
        MLKEM_1024_EK_LEN,
        `recipientEk must be ${MLKEM_1024_EK_LEN} bytes`
    );

    const hybrid = options.hybrid === true;
    if (hybrid) {
        throw new PQMemoError(
            "hybrid memo not supported in JS: classical ECDH leg not implemented. " +
                "Use hybrid=false for pure PQ memos (ML-KEM-1024 + AES-256-GCM only)."
        );
    }
    const version = memoDict.version;
    if (version !== undefined && version !== PQ_MEMO_VERSION) {
        throw new PQMemoError(`unsupported memo version ${version}`);
    }

    const ctAndTag = Buffer.from(memoDict.message, "hex");
    const nonce = Buffer.from(memoDict.nonce, "hex"); // raw hex bytes
    const fromEk = Buffer.from(memoDict.from_ek, "hex");
    assert.equal(
        fromEk.length,
        MLKEM_1024_EK_LEN,
        `from_ek must be ${MLKEM_1024_EK_LEN} bytes`
    );
    const cipherText = Buffer.from(memoDict.ct, "hex");

    const sharedSecret = await mlkem1024Decapsulate(cipherText, recipientDk);
    // sender_classical_pub is 33 zero bytes in pure-PQ mode
    const senderClassicalPub = Buffer.alloc(33, 0);
    const context = _context(fromEk, recipientEk, cipherText, hybrid, senderClassicalPub);
    const key = _deriveKey(sharedSecret, context);

    const ct = ctAndTag.slice(0, -AES_GCM_TAG_LEN);
    const tag = ctAndTag.slice(-AES_GCM_TAG_LEN);

    const decipher = createDecipheriv("aes-256-gcm", key, nonce);
    decipher.setAuthTag(tag);
    const ptParts = [];
    ptParts.push(decipher.update(ct));
    ptParts.push(decipher.final());
    const plaintext = Buffer.concat(ptParts);

    const checksum = plaintext.slice(0, CHECKSUM_LEN);
    const message = plaintext.slice(CHECKSUM_LEN);
    const expected = sha256(message).slice(0, CHECKSUM_LEN);
    if (!checksum.equals(expected)) {
        throw new PQMemoError("checksum verification failure");
    }
    return message;
}

export {
    PQ_MEMO_VERSION,
    MLKEM_1024_EK_LEN,
    MLKEM_1024_CT_LEN,
    AES_GCM_NONCE_LEN,
    AES_GCM_TAG_LEN,
    CHECKSUM_LEN,
    DERIVED_KEY_LEN,
    PQMemoError,
};
