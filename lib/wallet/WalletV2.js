/**
 * lib/wallet/WalletV2.js — Wallet v2: Argon2id + AES-256-GCM encrypted key store (Section 7.2).
 *
 * Replaces the weak single-pass-KDF wallet format with a versioned, memory-hard
 * design, mirroring python-bitshares bitsharesbase/pq/wallet.py:
 *
 * * file format version 2
 * * passphrase hardened with Argon2id (>= 64 MiB, t=3, p=1) from WP-J3 argon2id
 * * master key encrypted with AES-256-GCM under the Argon2id-derived KEK
 * * each private key (WIF) encrypted with AES-256-GCM under the master key
 * * v1 import path: unlock a v1 store, re-encrypt its keys under v2
 *
 * File format (JSON)::
 *
 *     {
 *       "version": 2,
 *       "kdf": "argon2id",
 *       "kdf_params": {memory_cost, time_cost, parallelism, length},
 *       "salt": "<hex>",
 *       "master_key": {"nonce": "<hex>", "ct": "<hex>", "tag": "<hex>"},
 *       "keys": { "<pubkey>": {"nonce": "<hex>", "ct": "<hex>", "tag": "<hex>"} }
 *     }
 *
 * All functions that touch the WASM-backed Argon2id KDF are async; everything
 * else is synchronous.
 */
import "regenerator-runtime/runtime";
const fs = require("fs");
const { createCipheriv, createDecipheriv, randomBytes } = require("crypto");
const { deriveWalletKey, newSalt, Argon2idParams } = require("../ecc/src/argon2id");
const Buffer = require("safe-buffer").Buffer;

const WALLET_VERSION = 2;
const AES_GCM_NONCE_LEN = 12;
const MASTER_KEY_LEN = 32;

class WalletV2Error extends Error {
    constructor(message) {
        super(message);
        this.name = "WalletV2Error";
    }
}

class WalletV2Locked extends WalletV2Error {
    constructor(message) {
        super(message);
        this.name = "WalletV2Locked";
    }
}

class KeyError extends Error {
    constructor(message) {
        super(message);
        this.name = "KeyError";
    }
}

/** Derive the base58 public-key string used as the unique key identifier. */
function _pubKeyId(publicKey) {
    const toStr =
        publicKey && typeof publicKey.toPublicKeyString === "function"
            ? publicKey.toPublicKeyString()
            : String(publicKey);
    if (typeof toStr !== "string") {
        throw new Error("public_key must yield a string identifier");
    }
    return toStr;
}

function _aesGcmEncrypt(key, nonce, plaintext) {
    const cipher = createCipheriv("aes-256-gcm", key, nonce);
    cipher.setAAD(Buffer.alloc(0));
    const parts = [];
    parts.push(cipher.update(plaintext));
    parts.push(cipher.final());
    const ct = Buffer.concat(parts);
    const tag = cipher.getAuthTag();
    return { nonce: nonce.toString("hex"), ct: ct.toString("hex"), tag: tag.toString("hex") };
}

function _aesGcmDecrypt(key, nonce, ct, tag) {
    const decipher = createDecipheriv("aes-256-gcm", key, nonce);
    decipher.setAuthTag(Buffer.from(tag, "hex"));
    const parts = [];
    parts.push(decipher.update(Buffer.from(ct, "hex")));
    parts.push(decipher.final());
    return Buffer.concat(parts);
}

class WalletV2 {
    constructor() {
        this._locked = true;
        this._masterKey = null;
        this._salt = null;
        this._kdfParams = null;
        this._masterCt = null; // {nonce, ct, tag} hex
        this._keys = {}; // pubkey string -> {nonce, ct, tag} hex
        this._path = null;
    }

    // ---- creation ---------------------------------------------------------

    /**
     * Create a new wallet v2, derive the master key, and (if ``path`` is given)
     * write the encrypted file. The wallet is unlocked in memory.
     */
    static async create(passphrase, path, params) {
        const self = new WalletV2();
        self._salt = newSalt();
        self._kdfParams = params || new Argon2idParams();
        const kek = await deriveWalletKey(passphrase, self._salt, self._kdfParams);
        const masterKey = randomBytes(MASTER_KEY_LEN);
        self._masterKey = masterKey;
        self._masterCt = _aesGcmEncrypt(kek, randomBytes(AES_GCM_NONCE_LEN), masterKey);
        self._locked = false;
        self._path = path;
        if (path) {
            self.save(path);
        }
        return self;
    }

    // ---- unlock / lock ----------------------------------------------------

    /**
     * Unlock the wallet by deriving the KEK and decrypting the master key.
     */
    async unlock(passphrase) {
        if (this._masterCt === null) {
            throw new WalletV2Error("wallet has no master key");
        }
        try {
            const kek = await deriveWalletKey(
                passphrase,
                Buffer.from(this._salt, "hex"),
                this._kdfParams
            );
            const nonce = Buffer.from(this._masterCt.nonce, "hex");
            const ct = Buffer.from(this._masterCt.ct, "hex");
            const tag = Buffer.from(this._masterCt.tag, "hex");
            this._masterKey = _aesGcmDecrypt(kek, nonce, ct, tag);
        } catch (exc) {
            // wrong passphrase -> authentication failure
            this._masterKey = null;
            this._locked = true;
            throw new WalletV2Error("wrong passphrase");
        }
        this._locked = false;
    }

    /** Clear the decrypted master key from memory. */
    lock() {
        this._masterKey = null;
        this._locked = true;
    }

    get locked() {
        return this._locked;
    }

    // ---- key store --------------------------------------------------------

    /**
     * Encrypt ``wif`` under the master key and store it keyed by pubkey.
     */
    addKey(wif, publicKey) {
        if (this._locked) {
            throw new WalletV2Locked("wallet is locked");
        }
        if (this._masterKey === null) {
            throw new WalletV2Error("no master key");
        }
        const pub = _pubKeyId(publicKey);
        const nonce = randomBytes(AES_GCM_NONCE_LEN);
        const encrypted = _aesGcmEncrypt(this._masterKey, nonce, Buffer.from(wif, "utf8"));
        this._keys[pub] = encrypted;
    }

    /** Decrypt and return the WIF stored for ``publicKey``. */
    getPrivateKey(publicKey) {
        if (this._locked) {
            throw new WalletV2Locked("wallet is locked");
        }
        if (this._masterKey === null) {
            throw new WalletV2Error("no master key");
        }
        const pub = _pubKeyId(publicKey);
        const entry = this._keys[pub];
        if (entry === undefined) {
            throw new KeyError("no private key for " + pub);
        }
        try {
            return _aesGcmDecrypt(
                this._masterKey,
                Buffer.from(entry.nonce, "hex"),
                entry.ct,
                entry.tag
            ).toString("utf8");
        } catch (exc) {
            throw new WalletV2Error("failed to decrypt private key");
        }
    }

    getPublicKeys() {
        return Object.keys(this._keys);
    }

    // ---- persistence ------------------------------------------------------

    /** Write the encrypted wallet to ``path`` (JSON). */
    save(path) {
        path = path || this._path;
        if (path === null) {
            throw new WalletV2Error("no path to save to");
        }
        const data = {
            version: WALLET_VERSION,
            kdf: "argon2id",
            kdf_params: this._kdfParams.toJSON(),
            salt: this._salt.toString("hex"),
            master_key: this._masterCt,
            keys: this._keys,
        };
        fs.writeFileSync(path, JSON.stringify(data, null, 2));
        this._path = path;
    }

    /** Load a locked wallet v2 from ``path``. Call ``unlock`` before use. */
    static load(path) {
        const self = new WalletV2();
        const data = JSON.parse(fs.readFileSync(path, "utf8"));
        if (data.version !== WALLET_VERSION) {
            throw new WalletV2Error("unsupported wallet version " + data.version);
        }
        self._salt = Buffer.from(data.salt, "hex");
        self._kdfParams = new Argon2idParams(data.kdf_params);
        self._masterCt = data.master_key;
        self._keys = data.keys || {};
        self._locked = true;
        self._masterKey = null;
        self._path = path;
        return self;
    }

    // ---- v1 import --------------------------------------------------------

    /**
     * Import keys from a v1 key store into a new v2 wallet.
     *
     * ``v1Store`` must expose ``getPublicKeys()`` and
     * ``getPrivateKeyForPublicKey(pub)`` returning the decrypted WIF. The v1
     * store must be unlocked with ``v1Passphrase`` by the caller before
     * importing.
     */
    static async importV1(v1Store, v1Passphrase, newPassphrase, path, params) {
        // v1Passphrase is accepted for API symmetry with Python; the caller is
        // responsible for having unlocked the v1 store.
        const self = await WalletV2.create(newPassphrase, path, params);
        for (const pub of v1Store.getPublicKeys()) {
            const wif = v1Store.getPrivateKeyForPublicKey(pub);
            self.addKey(wif, pub);
        }
        return self;
    }
}

module.exports = {
    WalletV2,
    WalletV2Error,
    WalletV2Locked,
    KeyError,
    WALLET_VERSION,
};
