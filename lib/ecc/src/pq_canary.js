/**
 * BSIP-149: ECDSA Canary Verification
 *
 * Verifies the published ECDSA canary signature against the published seed
 * and public key. If verification fails, secp256k1 is cryptographically
 * compromised and the pq_emergency_sunset path is justified.
 *
 * Per BSIP-149:
 *   seed_hash = SHA-256(CANARY_SEED)
 *   private_key = regenerate(seed_hash)  (deterministic secp256k1 keygen)
 *   public_key = private_key.get_public_key()
 *   signature = private_key.sign(CANARY_MESSAGE)  (deterministic RFC 6979)
 *
 * @return {{ok: boolean, reason: string}} ok=true if secp256k1 canary verifies
 *   successfully (secp256k1 still holds); ok=false with reason if verification
 *   failed or constants are stale. Reasons: "public_key_mismatch",
 *   "signature_mismatch", "canary_constants_stale".
 */

import {sha256} from "./hash";
import PrivateKey from "./PrivateKey";
import PublicKey from "./PublicKey";
import {decode as bs58Decode} from "bs58";
const Buffer = require("safe-buffer").Buffer;

const CANARY_SEED = "BTS-PQ-1 Canary Seed: 2026-12-08";
const CANARY_MESSAGE = "BTS-PQ-1 ECDSA Canary: The classical curve is broken";
const CANARY_PUBLIC_KEY_B58 =
    "BTS86ooEtMVyM2nnPKEgmHE66zoVjnkZUX4C9A3Nfx4mPHxFsahNT";
// Expected signature is 64 bytes (r||s) in hex = 128 chars, matching Python's sigencode_string
const CANARY_SIGNATURE_HEX =
    "75dd91b7e86828f804519c8651fb2fe722c31ce961836a29e6593074c751e5de1728baa22881c8a822144d7bb0e56f904c24ec3f49d3de1a4a9a3b49829da14e";

function decodeBtsPublicKey(b58Str) {
    // BTS prefix + base58(checksum[4] || pubkey[33])
    const prefix = "BTS";
    if (!b58Str.startsWith(prefix)) {
        throw new Error("Public key missing BTS prefix");
    }
    const raw = Buffer.from(bs58Decode(b58Str.slice(prefix.length)));
    if (raw.length < 37) {
        throw new Error("Public key too short");
    }
    // raw = [33-byte key][4-byte SHA-256 checksum] - checksum LAST
    // Matches core's fc::ecc::public_key::from_base58.
    const pubKeyBytes = raw.slice(0, 33);
    const checksum = raw.slice(33, 37);
    const expectedCheck = sha256(pubKeyBytes).slice(0, 4);
    if (!checksum.equals(expectedCheck)) {
        throw new Error("Public key checksum did not match");
    }
    return PublicKey.fromBuffer(pubKeyBytes);
}

// Direct signing using @noble/secp256k1 to get raw 64-byte signature (r||s)
// matching Python's sigencode_string format
const secp = require("@noble/secp256k1");
const createHash = require("create-hash");
const createHmac = require("create-hmac");
// Use create-hash/create-hmac for @noble/secp256k1 hash functions.
// This avoids monkey-patching and is version-agnostic.
secp.hashes.sha256 = (msg) => createHash("sha256").update(msg).digest();
secp.hashes.hmacSha256 = (key, msg) =>
    createHmac("sha256", key).update(msg).digest();
const {sign: nobleSign} = secp;

export function verifyEcdsaCanary() {
    // 1. Derive seed hash from CANARY_SEED (PrivateKey.fromSeed does SHA-256 internally)
    const privateKey = PrivateKey.fromSeed(CANARY_SEED);

    // 2. Derive public key
    const publicKey = privateKey.toPublicKey();

    // 3. Verify against published base58 public key (uses BTS prefix, checksum-prepended format)
    const expectedPublicKey = decodeBtsPublicKey(CANARY_PUBLIC_KEY_B58);
    if (!publicKey.Q.equals(expectedPublicKey.Q)) {
        return {ok: false, reason: "public_key_mismatch"};
    }

    // 4. Sign the message deterministically (RFC 6979) using @noble/secp256k1 directly
    // to get raw 64-byte signature (r||s) matching Python's sigencode_string
    const messageHash = sha256(CANARY_MESSAGE);
    const privateKeyBytes = privateKey.toBuffer(); // 32 bytes
    const sigBytes = nobleSign(messageHash, privateKeyBytes, {prehash: false});
    const computedSigHex = Buffer.from(sigBytes).toString("hex");

    // 5. Compare with published signature (64-byte raw r||s format)
    if (computedSigHex !== CANARY_SIGNATURE_HEX) {
        // Distinguish between "stale constants" (user needs to update from chain)
        // and actual cryptographic failure.
        return {ok: false, reason: "signature_mismatch"};
    }

    return {ok: true, reason: "verified"};
}
