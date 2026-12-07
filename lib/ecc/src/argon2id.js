/**
 * lib/ecc/src/argon2id.js — Argon2id wallet key derivation function.
 *
 * Memory-hard KDF for wallet v2 passphrase hardening: at least 64 MiB memory,
 * t=3, p=1, targeting ~0.5 s on target hardware. Parameters are constants so
 * every wallet derives keys identically and the floor can be audited.
 *
 * Mirrors python-bitshares bitsharesbase/pq/kdf.py and bitsharesbase/pq/cryptography.py.
 *
 * Argon2id is backed by argon2-browser (Emscripten WASM). Node 20 lacks a
 * global `self`, so this module installs a minimal `self` global and pre-loads
 * the WASM binary via `Module.wasmBinary` before requiring the package, avoiding
 * the filesystem-path-to-fetch failure that raw Emscripten glue hits in Node.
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
const ARGON2ID_SALT_LEN = 16;
const ARGON2ID_KEY_LEN = 32;
const ARGON2ID_DEFAULT_MEMORY_COST = 65536; // KiB
const ARGON2ID_DEFAULT_TIME_COST = 3;
const ARGON2ID_DEFAULT_PARALLELISM = 1;

/** Generate a random 16-byte Argon2id salt. */
function newSalt() {
    return crypto.randomFillSync(Buffer.alloc(ARGON2ID_SALT_LEN));
}

class Argon2idParams {
    constructor({ timeCost, memoryCost, parallelism, length } = {}) {
        this.timeCost = timeCost !== undefined ? timeCost : ARGON2ID_DEFAULT_TIME_COST;
        this.memoryCost = memoryCost !== undefined ? memoryCost : ARGON2ID_DEFAULT_MEMORY_COST;
        this.parallelism = parallelism !== undefined ? parallelism : ARGON2ID_DEFAULT_PARALLELISM;
        this.length = length !== undefined ? length : ARGON2ID_KEY_LEN;
        this.validate();
    }

    validate() {
        if (this.memoryCost < 65536) {
            throw new Error("memory_cost must be >= 65536 KiB (64 MiB)");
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
 * Uses Argon2id with the wallet KDF floor (>= 64 MiB, t=3, p=1). Returns a
 * Buffer of ``params.length`` bytes (32 by default).
 *
 * @param {string|Buffer} password
 * @param {Buffer} salt - must be 16 bytes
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
    if (salt.length !== ARGON2ID_SALT_LEN) {
        throw new Error("salt must be " + ARGON2ID_SALT_LEN + " bytes");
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
    ARGON2ID_SALT_LEN,
    ARGON2ID_KEY_LEN,
    ARGON2ID_DEFAULT_MEMORY_COST,
    ARGON2ID_DEFAULT_TIME_COST,
    ARGON2ID_DEFAULT_PARALLELISM,
    deriveWalletKey,
    newSalt,
};
