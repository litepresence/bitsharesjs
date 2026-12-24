/**
 * lib/ecc/src/argon2id.js — Argon2id wallet key derivation function.
 *
 * Memory-hard KDF for wallet v2 passphrase hardening. Two tiers from Spec
 * Section 7.2 / A3 Section 4.8:
 *
 *   light  64 MiB, t=3, p=1  browser and low value wallets
 *   high  256 MiB, t=3, p=1  high value and protected profile wallets
 *
 * Both tiers default to Argon2id with p=1 and a 32-byte output so every
 * wallet derives keys identically and the floor can be audited.
 *
 * Salts are domain-separated and account-bound. A tier's salt is the
 * literal string "<tier domain>/<account>" (no hashing), matching core's
 * `fc::argon2_salt_prefix(tier) + account` per Spec 7.2 / A3 4.13.
 * The core passes this literal string directly to Argon2id as the salt.
 *
 * A wallet file stores the literal salt string (UTF-8 encoded), so
 * unlocking reproduces the same key.
 *
 * Mirrors python-bitshares bitsharesbase/pq/kdf.py and
 * bitsharesbase/pq/cryptography.py.
 *
 * Argon2id is backed by argon2-browser (Emscripten WASM). Node 20 lacks a
 * global `self`, so this module installs a minimal `self` global and pre-loads
 * the WASM binary via `Module.wasmBinary` before requiring the package,
 * avoiding the filesystem-path-to-fetch failure that raw Emscripten glue hits
 * in Node.
 *
 * All byte strings are raw Buffers unless noted.
 */
const fs = require("fs");
const path = require("path");
const crypto = require("crypto");
const {hkdfSha384} = require("./hkdf");

// Node 20 has no global `self`; the Emscripten glue in argon2-browser reads
// `self.Module` to locate the WASM binary. Create `self` and pre-load the WASM
// so the glue never attempts `fetch(filesystemPath)` (a path is not a URL).
if (typeof globalThis.self === "undefined") {
    globalThis.self = globalThis;
}
const WASM_PATH = path.resolve(
    __dirname,
    "..",
    "..",
    "..",
    "node_modules",
    "argon2-browser",
    "dist",
    "argon2.wasm"
);
if (!self.Module) {
    self.Module = {};
}
if (!self.Module.wasmBinary) {
    self.Module.wasmBinary = fs.readFileSync(WASM_PATH);
}
if (!self.Module.locateFile) {
    self.Module.locateFile = () => WASM_PATH;
}

const argon2 = require("argon2-browser");
const Buffer = require("safe-buffer").Buffer;

// Argon2id wallet KDF floor (BSIP-138 / Section 7.2).
// memory_cost is expressed in KiB by argon2-browser: 64 MiB = 65536 KiB.
const ARGON2ID_TIER_LIGHT = "light";
const ARGON2ID_TIER_HIGH = "high";
const ARGON2ID_TIERS = [ARGON2ID_TIER_LIGHT, ARGON2ID_TIER_HIGH];

const ARGON2ID_LIGHT_MEMORY_COST = 65536; // KiB, 64 MiB
const ARGON2ID_HIGH_MEMORY_COST = 262144; // KiB, 256 MiB
const ARGON2ID_DEFAULT_MEMORY_COST = ARGON2ID_LIGHT_MEMORY_COST;
const ARGON2ID_DEFAULT_TIME_COST = 3;
const ARGON2ID_DEFAULT_PARALLELISM = 1;

const SALT_DOMAIN_LIGHT = "BTS-PQ-LIGHT/v1/";
const SALT_DOMAIN_HIGH = "BTS-PQ-HIGH/v1/";
const SALT_DOMAIN_BY_TIER = {};
SALT_DOMAIN_BY_TIER[ARGON2ID_TIER_LIGHT] = SALT_DOMAIN_LIGHT;
SALT_DOMAIN_BY_TIER[ARGON2ID_TIER_HIGH] = SALT_DOMAIN_HIGH;

// Salt is the literal UTF-8 string "<tier domain>/<account>" (no SHA-384).
// Length varies by account name. Core uses literal string directly as Argon2id salt.
const ARGON2ID_LEGACY_SALT_LEN = 16; // v2 files written before domain separation
const ARGON2ID_KEY_LEN = 32;

function validateTier(tier) {
    if (ARGON2ID_TIERS.indexOf(tier) === -1) {
        throw new Error(
            "tier must be one of " + ARGON2ID_TIERS.join(", ") + "; got " + tier
        );
    }
    return tier;
}

function memoryCostForTier(tier) {
    return validateTier(tier) === ARGON2ID_TIER_HIGH
        ? ARGON2ID_HIGH_MEMORY_COST
        : ARGON2ID_LIGHT_MEMORY_COST;
}

function saltDomainForTier(tier) {
    return SALT_DOMAIN_BY_TIER[validateTier(tier)];
}

/**
 * Deterministic, account-bound salt prefix (literal string).
 *
 * Returns the literal string "<tier domain>/<account>" (no hashing),
 * matching core's `fc::argon2_salt_prefix(tier) + account`.
 *
 * @param {string|Buffer} account - account name or id
 * @param {string} [tier="light"]
 * @returns {string} literal salt prefix "BTS-PQ-<TIER>/v1/<account>"
 */
function deriveSaltPrefix(account, tier = ARGON2ID_TIER_LIGHT) {
    const domain = saltDomainForTier(validateTier(tier));
    if (account === undefined || account === null) {
        return domain;
    }
    return domain + String(account);
}

/**
 * Generate a domain-separated, account-bound salt.
 *
 * Returns the literal UTF-8 string "<tier domain>/<account>" (no hashing),
 * matching core's `fc::argon2_salt_prefix(tier) + account`. The core passes
 * this literal string directly to Argon2id as the salt.
 *
 * @param {string|Buffer} account - account name or id
 * @param {string} [tier="light"]
 * @returns {Buffer} UTF-8 encoded literal salt string
 */
function newSalt(account, tier = ARGON2ID_TIER_LIGHT) {
    const literalSalt = deriveSaltPrefix(account, tier);
    return Buffer.from(literalSalt, "utf8");
}

class Argon2idParams {
    /**
     * @param {object} [params]
     * @param {string} [params.tier] - "light" (64 MiB) or "high" (256 MiB)
     * @param {number} [params.timeCost]
     * @param {number} [params.memoryCost] - KiB
     * @param {number} [params.parallelism]
     * @param {number} [params.length]
     */
    constructor({tier, timeCost, memoryCost, parallelism, length} = {}) {
        this.tier =
            tier !== undefined ? validateTier(tier) : ARGON2ID_TIER_LIGHT;
        this.timeCost =
            timeCost !== undefined ? timeCost : ARGON2ID_DEFAULT_TIME_COST;
        this.memoryCost =
            memoryCost !== undefined
                ? memoryCost
                : memoryCostForTier(this.tier);
        this.parallelism =
            parallelism !== undefined
                ? parallelism
                : ARGON2ID_DEFAULT_PARALLELISM;
        this.length = length !== undefined ? length : ARGON2ID_KEY_LEN;
        this.validate();
    }

    validate() {
        const floor = memoryCostForTier(this.tier);
        if (this.memoryCost < floor) {
            throw new Error(
                "memory_cost must be >= " +
                    floor +
                    " KiB (" +
                    floor / 1024 +
                    " MiB) for the " +
                    this.tier +
                    " tier"
            );
        }
        if (this.timeCost < 1) {
            throw new Error("time_cost must be >= 1");
        }
        if (this.parallelism < 1) {
            throw new Error("parallelism must be >= 1");
        }
        if (this.length < 16) {
            throw new Error("length must be >= 16 bytes");
        }
    }

    toJSON() {
        return {
            tier: this.tier,
            memory_cost: this.memoryCost,
            time_cost: this.timeCost,
            parallelism: this.parallelism,
            length: this.length,
        };
    }
}

/**
 * Derive a wallet encryption key from ``password`` and ``salt``.
 *
 * Uses Argon2id with the wallet KDF floor for the selected tier, then
 * expands the Argon2id output via HKDF-SHA-384 with fixed info string
 * "BTS-PQ-WALLET-KEK/v1" to produce the final 32-byte KEK (per Spec 7.2).
 * Accepts the literal salt string (UTF-8 encoded "BTS-PQ-<TIER>/v1/<account>")
 * from ``newSalt``, the legacy 16-byte random salt, and the old 64-byte
 * domain-separated format so pre-domain-separation wallet files still unlock.
 * Returns a Buffer of ``params.length`` bytes (32 by default).
 *
 * @param {string|Buffer} password
 * @param {Buffer} salt - literal salt string (UTF-8 encoded "BTS-PQ-<TIER>/v1/<account>"),
 *   16 bytes (legacy), or any length for the new literal format
 * @param {Argon2idParams} [params]
 * @returns {Promise<Buffer>}
 */
async function deriveWalletKey(password, salt, params) {
    if (Buffer.isBuffer(password)) {
        password = password.toString("utf8");
    } else if (typeof password !== "string") {
        throw new Error("password must be a string or Buffer");
    }
    if (!Buffer.isBuffer(salt)) {
        throw new Error("salt must be a Buffer");
    }
    // Accept legacy 16-byte salt, new literal salt (any length >= 1),
    // or the old 64-byte format for backward compatibility.
    if (salt.length < 1) {
        throw new Error("salt must be at least 1 byte");
    }
    const p = params || new Argon2idParams();
    const result = await argon2.hash({
        pass: password,
        salt: salt,
        time: p.timeCost,
        mem: p.memoryCost,
        parallelism: p.parallelism,
        hashLen: p.length,
        type: argon2.ArgonType.Argon2id,
    });
    const argon2idOutput = Buffer.from(result.hash);
    // HKDF-SHA-384 expansion: Argon2id output -> 32-byte KEK (per Spec 7.2)
    const info = Buffer.from("BTS-PQ-WALLET-KEK/v1", "ascii");
    const key = hkdfSha384(argon2idOutput, Buffer.alloc(0), info, p.length);
    argon2idOutput.fill(0);
    return key;
}

module.exports = {
    Argon2idParams,
    ARGON2ID_TIER_LIGHT,
    ARGON2ID_TIER_HIGH,
    ARGON2ID_TIERS,
    ARGON2ID_LEGACY_SALT_LEN,
    ARGON2ID_KEY_LEN,
    ARGON2ID_LIGHT_MEMORY_COST,
    ARGON2ID_HIGH_MEMORY_COST,
    ARGON2ID_DEFAULT_MEMORY_COST,
    ARGON2ID_DEFAULT_TIME_COST,
    ARGON2ID_DEFAULT_PARALLELISM,
    SALT_DOMAIN_LIGHT,
    SALT_DOMAIN_HIGH,
    validateTier,
    memoryCostForTier,
    saltDomainForTier,
    deriveSaltPrefix,
    deriveWalletKey,
    newSalt,
};
