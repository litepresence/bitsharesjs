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
 * Salts are domain-separated and account-bound. A tier's salt is
 *
 *     salt = SHA-384( "<tier domain>" || account ) || random(16)
 *
 * where the tier domain is "BTS-PQ-LIGHT/v1/" or "BTS-PQ-HIGH/v1/". The
 * 48-byte digest binds the salt to the account and tier; the 16 random bytes
 * keep the salt unique per wallet. The same password for two accounts never
 * yields the same seed. A wallet file stores the full 64-byte salt, so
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

const ARGON2ID_SALT_DOMAIN_LEN = 48; // SHA-384 output
const ARGON2ID_SALT_RANDOM_LEN = 16;
const ARGON2ID_SALT_LEN = ARGON2ID_SALT_DOMAIN_LEN + ARGON2ID_SALT_RANDOM_LEN;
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

/** SHA-384 over the tier domain plus the account identifier. */
function digestSaltDomain(domain, account) {
    const hasher = crypto.createHash("sha384");
    hasher.update(Buffer.from(domain, "utf8"));
    if (account !== undefined && account !== null) {
        hasher.update(
            Buffer.isBuffer(account)
                ? account
                : Buffer.from(String(account), "utf8")
        );
    }
    return hasher.digest();
}

/**
 * Deterministic, account-bound part of a tier salt.
 *
 * @param {string|Buffer} account - account name or id
 * @param {string} [tier="light"]
 * @returns {Buffer} 48-byte SHA-384 digest
 */
function deriveSaltPrefix(account, tier = ARGON2ID_TIER_LIGHT) {
    return digestSaltDomain(saltDomainForTier(tier), account);
}

/**
 * Generate a domain-separated, account-bound salt.
 *
 * @param {string|Buffer} account - account name or id
 * @param {string} [tier="light"]
 * @returns {Buffer} 64-byte salt: SHA-384(domain || account) || random(16)
 */
function newSalt(account, tier = ARGON2ID_TIER_LIGHT) {
    const prefix = deriveSaltPrefix(account, tier);
    const random = crypto.randomFillSync(
        Buffer.alloc(ARGON2ID_SALT_RANDOM_LEN)
    );
    return Buffer.concat([prefix, random]);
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
 * Uses Argon2id with the wallet KDF floor for the selected tier. Accepts the
 * 64-byte domain-separated salt from ``newSalt`` and the legacy 16-byte random
 * salt so pre-domain-separation wallet files still unlock. Returns a Buffer of
 * ``params.length`` bytes (32 by default).
 *
 * @param {string|Buffer} password
 * @param {Buffer} salt - 64 bytes (domain separated) or 16 bytes (legacy)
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
    if (
        salt.length !== ARGON2ID_SALT_LEN &&
        salt.length !== ARGON2ID_LEGACY_SALT_LEN
    ) {
        throw new Error(
            "salt must be " +
                ARGON2ID_SALT_LEN +
                " bytes (domain separated) or " +
                ARGON2ID_LEGACY_SALT_LEN +
                " bytes (legacy)"
        );
    }
    const p = params || new Argon2idParams();
    const result = await argon2.hash({
        pass: password,
        salt: salt,
        timeCost: p.timeCost,
        memCost: p.memoryCost,
        parallelism: p.parallelism,
        hashLen: p.length,
        type: argon2.ArgonType.Argon2id,
    });
    return Buffer.from(result.hash);
}

module.exports = {
    Argon2idParams,
    ARGON2ID_TIER_LIGHT,
    ARGON2ID_TIER_HIGH,
    ARGON2ID_TIERS,
    ARGON2ID_SALT_LEN,
    ARGON2ID_SALT_DOMAIN_LEN,
    ARGON2ID_SALT_RANDOM_LEN,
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
