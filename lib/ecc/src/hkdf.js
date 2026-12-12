/**
 * lib/ecc/src/hkdf.js — Shared HKDF-SHA-384 implementation (R8-AD-37).
 *
 * Provides a single, deduplicated HKDF-SHA-384 extract-and-expand function used
 * by both pq_memo.js (BSIP-139 memo key derivation) and brainkey_pq.js
 * (BSIP-138 brainkey derivation). Previously each file had its own copy of this
 * function; this module centralizes the implementation to guarantee identical
 * behavior across the codebase.
 *
 * Matches Python's backend.hkdf_sha384(ikm, salt, info, length) exactly.
 */

import { createHmac } from "crypto";

const HASH_LEN = 48; // SHA-384 output length

/**
 * HKDF-SHA-384 extract-and-expand to ``length`` bytes.
 *
 * @param {Buffer|string} ikm - Input keying material
 * @param {Buffer|string} salt - Optional salt (defaults to HashLen zeros)
 * @param {Buffer|string} info - Optional context/application-specific info
 * @param {number} length - Output length in bytes
 * @returns {Buffer} Derived keying material
 */
export function hkdfSha384(ikm, salt, info, length) {
    salt = salt || Buffer.alloc(HASH_LEN, 0);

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
