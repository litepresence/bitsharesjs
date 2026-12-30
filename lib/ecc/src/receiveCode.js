import assert from "assert";
import {
    mldsa87Sign,
    mldsa87Verify,
    mldsa87GetPublicKey,
} from "./pq";
import {derivePqAddress, parsePqAddress} from "./pqAddress";

const Buffer = require("safe-buffer").Buffer;

/**
 * BTS-KA-RECEIVE/v1 signed receive code (RK-3).
 *
 * Pairs the recipient's ML-DSA-87 identity key (which the 20-byte key-address
 * hashes) with the recipient's ML-KEM-1024 memo encapsulation key, bound by an
 * ML-DSA-87 signature over:
 *
 *   "BTS-KA-RECEIVE/v1" || 0x01 || 0x00 || 0x00 || mldsa_pk || 0x00 || mlkem_ek
 *
 * Canonical binary layout (8791 bytes, no length prefixes):
 *   0     version             1  (0x01)
 *   1     flags               1  (0x00)
 *   2     identity tag        1  (0x00 = ML-DSA-87)
 *   3     identity public key 2592
 *   2595  memo tag            1  (0x00 = ML-KEM-1024)
 *   2596  memo encap. key     1568
 *   4164  binding signature   4627
 *   8791
 */

export const RECEIVE_CODE_SIZE = 1 + 1 + 1 + 2592 + 1 + 1568 + 4627; // 8791

const VERSION = 0x01;
const FLAGS = 0x00;
const ID_TAG = 0x00; // ML-DSA-87 signing key
const MEMO_TAG = 0x00; // ML-KEM-1024 encapsulation key

const ML_DSA_87_PUBLIC_KEY_SIZE = 2592;
const ML_KEM_1024_ENCAP_KEY_SIZE = 1568;
const ML_DSA_87_SIGNATURE_SIZE = 4627;

const OFFSET_VERSION = 0;
const OFFSET_FLAGS = 1;
const OFFSET_ID_TAG = 2;
const OFFSET_ID_PK = 3;
const OFFSET_MEMO_TAG = OFFSET_ID_PK + ML_DSA_87_PUBLIC_KEY_SIZE; // 2595
const OFFSET_MEMO_EK = OFFSET_MEMO_TAG + 1; // 2596
const OFFSET_SIG = OFFSET_MEMO_EK + ML_KEM_1024_ENCAP_KEY_SIZE; // 4164

const BINDING_DOMAIN = Buffer.from("BTS-KA-RECEIVE/v1", "utf8");

/** Build the signed binding message (spec §8.2). No NUL terminator. */
function bindingMessage(identityPk, memoEk) {
    return Buffer.concat([
        BINDING_DOMAIN,
        Buffer.from([VERSION, FLAGS, ID_TAG]),
        identityPk,
        Buffer.from([MEMO_TAG]),
        memoEk,
    ]);
}

/**
 * Parse a canonical receive code. Throws on structural or framing errors.
 *
 * @param {Buffer} binary - 8791-byte BTS-KA-RECEIVE/v1 payload
 * @returns {{version: number, flags: number, identityPk: Buffer,
 *            memoEk: Buffer, bindingSig: Buffer, address: string}}
 */
export function parseReceiveCode(binary) {
    assert(Buffer.isBuffer(binary), "receive code must be a Buffer");
    assert.strictEqual(
        binary.length,
        RECEIVE_CODE_SIZE,
        `receive code must be ${RECEIVE_CODE_SIZE} bytes, got ${binary.length}`
    );

    const version = binary[OFFSET_VERSION];
    const flags = binary[OFFSET_FLAGS];
    const idTag = binary[OFFSET_ID_TAG];
    const memoTag = binary[OFFSET_MEMO_TAG];

    assert.strictEqual(
        version,
        VERSION,
        `unsupported receive-code version 0x${version.toString(16)}`
    );
    assert.strictEqual(
        flags,
        FLAGS,
        `unsupported receive-code flags 0x${flags.toString(16)}`
    );
    assert.strictEqual(
        idTag,
        ID_TAG,
        `unsupported identity key tag 0x${idTag.toString(16)}`
    );
    assert.strictEqual(
        memoTag,
        MEMO_TAG,
        `unsupported memo key tag 0x${memoTag.toString(16)}`
    );

    const identityPk = binary.subarray(
        OFFSET_ID_PK,
        OFFSET_ID_PK + ML_DSA_87_PUBLIC_KEY_SIZE
    );
    const memoEk = binary.subarray(
        OFFSET_MEMO_EK,
        OFFSET_MEMO_EK + ML_KEM_1024_ENCAP_KEY_SIZE
    );
    const bindingSig = binary.subarray(
        OFFSET_SIG,
        OFFSET_SIG + ML_DSA_87_SIGNATURE_SIZE
    );

    // The address is derivable from the identity key (spec §6.2).
    const address = derivePqAddress(identityPk);

    return {
        version,
        flags,
        identityPk: Buffer.from(identityPk),
        memoEk: Buffer.from(memoEk),
        bindingSig: Buffer.from(bindingSig),
        address,
    };
}

/** Returns true iff two bech32m addresses decode to the same 20-byte hash. */
function addressesEqual(a, b) {
    try {
        return parsePqAddress(a).equals(parsePqAddress(b));
    } catch (_) {
        return false;
    }
}

/**
 * Sender-side verification, fail closed (spec §8.3).
 *
 * Checks, in order: framing/version/flags/tags, 20-byte address match against
 * the identity key, then the ML-DSA-87 binding signature. Only on success is
 * the memo encapsulation key returned. Never throws on bad input.
 *
 * @param {Buffer|object} code - canonical binary or parseReceiveCode output
 * @param {string} targetAddress - address the sender is targeting
 * @returns {Promise<{ok: boolean, memoEk?: Buffer, reason?: string, stage?: string}>}
 *   stage is one of "parse", "address", "signature" on failure (interop matrix).
 */
export async function verifyReceiveCode(code, targetAddress) {
    // Stage 1: framing
    let parsed;
    try {
        parsed = Buffer.isBuffer(code) ? parseReceiveCode(code) : code;
        assert(parsed && parsed.identityPk && parsed.memoEk && parsed.bindingSig);
    } catch (err) {
        return {ok: false, reason: err.message, stage: "parse"};
    }

    // Stage 2: address binding
    if (typeof targetAddress !== "string") {
        return {ok: false, reason: "target address must be a string", stage: "address"};
    }
    // Recompute the address from the identity key instead of trusting a
    // pre-computed field on a caller-supplied object (fail closed).
    let codeAddress;
    try {
        codeAddress = derivePqAddress(parsed.identityPk);
    } catch (err) {
        return {ok: false, reason: `identity key rejected: ${err.message}`, stage: "parse"};
    }
    if (!addressesEqual(codeAddress, targetAddress)) {
        return {
            ok: false,
            reason: "receive code identity key does not match the target address",
            stage: "address",
        };
    }

    // Stage 3: binding signature (empty FIPS 204 context)
    const msg = bindingMessage(parsed.identityPk, parsed.memoEk);
    let valid = false;
    try {
        valid = await mldsa87Verify(
            parsed.identityPk,
            msg,
            parsed.bindingSig,
            Buffer.alloc(0)
        );
    } catch (err) {
        return {ok: false, reason: `signature verification error: ${err.message}`, stage: "signature"};
    }
    if (!valid) {
        return {ok: false, reason: "binding signature verification failed", stage: "signature"};
    }

    return {ok: true, memoEk: Buffer.from(parsed.memoEk)};
}

/**
 * Recipient-side export. Signs the binding message with the ML-DSA-87
 * secret key and wraps both public halves into the canonical binary.
 *
 * Requires ML-DSA-87 signing, which is blocked in the default high-value
 * policy tier. Low-value hot wallets may enable the verification tier; high
 * value wallets must sign through WASM/native code.
 *
 * @param {Buffer} mldsaSecretKey - ML-DSA-87 signing secret key
 * @param {Buffer} mlkemEk - ML-KEM-1024 encapsulation key (1568 bytes)
 * @returns {Promise<Buffer>} 8791-byte canonical receive code
 */
export async function exportReceiveCode(mldsaSecretKey, mlkemEk) {
    assert(Buffer.isBuffer(mldsaSecretKey), "mldsaSecretKey must be a Buffer");
    assert(
        Buffer.isBuffer(mlkemEk) && mlkemEk.length === ML_KEM_1024_ENCAP_KEY_SIZE,
        `mlkemEk must be a ${ML_KEM_1024_ENCAP_KEY_SIZE}-byte Buffer`
    );

    const mldsaPublicKey = await mldsa87GetPublicKey(mldsaSecretKey);
    const msg = bindingMessage(mldsaPublicKey, mlkemEk);
    const sig = await mldsa87Sign(mldsaSecretKey, msg, Buffer.alloc(0));
    assert.strictEqual(
        sig.length,
        ML_DSA_87_SIGNATURE_SIZE,
        `unexpected signature length ${sig.length}`
    );

    return Buffer.concat([
        Buffer.from([VERSION, FLAGS, ID_TAG]),
        mldsaPublicKey,
        Buffer.from([MEMO_TAG]),
        mlkemEk,
        sig,
    ]);
}

/** Encode a receive code as unpadded base64url for text/URI transport. */
export function exportReceiveCodeText(code) {
    assert(Buffer.isBuffer(code), "receive code must be a Buffer");
    return code.toString("base64url");
}

/** Decode an unpadded base64url receive code back to canonical bytes. */
export function importReceiveCodeText(text) {
    assert(typeof text === "string", "receive code text must be a string");
    assert(!/[+/=]/.test(text), "receive code text must be unpadded base64url");
    return Buffer.from(text, "base64url");
}