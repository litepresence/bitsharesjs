/**
 * lib/wallet/WalletV2.js — Wallet v2: Argon2id + AES-256-GCM encrypted key store (Section 7.2).
 *
 * Replaces the weak single-pass-KDF wallet format with a versioned, memory-hard
 * design, mirroring python-bitshares bitsharesbase/pq/wallet.py:
 *
 * * file format version 2
 * * passphrase hardened with a tiered Argon2id KDF (t=3, p=1; 64 MiB light
 *   or 256 MiB high) from WP-J3 argon2id
 * * account-bound, domain-separated salt: SHA-384("BTS-PQ-<TIER>/v1/" ||
 *   account) || random(16)
 * * master key encrypted with AES-256-GCM under the Argon2id-derived KEK
 * * each private key (WIF) encrypted with AES-256-GCM under the master key
 * * PQ memo public keys imported with importKey/import_key are recorded as the
 *   account's own, matching classical import_key behavior
 * * v1 import path: unlock a v1 store, re-encrypt its keys under v2
 *
 * File format (JSON)::
 *
 *     {
 *       "version": 2,
 *       "kdf": "argon2id",
 *       "kdf_params": {tier, memory_cost, time_cost, parallelism, length},
 *       "salt": "<hex>",
 *       "master_key": {"nonce": "<hex>", "ct": "<hex>", "tag": "<hex>"},
 *       "keys": { "<pubkey>": {"nonce": "<hex>", "ct": "<hex>", "tag": "<hex>"} },
 *       "pq_memo_keys": { "<pubkey>": {"account": "<id|name>", "is_mine": true,
 *                                      "imported_at": <unix>} }
 *     }
 *
 * All functions that touch the WASM-backed Argon2id KDF are async; everything
 * else is synchronous.
 */
import "regenerator-runtime/runtime";
const fs = require("fs");
const {createCipheriv, createDecipheriv, randomBytes} = require("crypto");
const {
    deriveWalletKey,
    newSalt,
    Argon2idParams,
} = require("../ecc/src/argon2id");
const pqVariantModule = require("../ecc/src/PublicKeyVariant");
const PublicKeyVariant = pqVariantModule.default;
const PREFIX_KEM = pqVariantModule.PREFIX_KEM;
const Buffer = require("safe-buffer").Buffer;

const WALLET_VERSION = 2;
const AES_GCM_NONCE_LEN = 12;
const MASTER_KEY_LEN = 32;
const MLKEM_1024_EK_LEN = 1568;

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

/** Minimum passphrase length for light tier (Spec 7.2). */
const MIN_PASSWORD_LENGTH_LIGHT = 12;
/** Minimum entropy bits for high tier (Spec 7.2, Whitepaper 10.2). */
const MIN_ENTROPY_BITS_HIGH = 80;

/**
 * Estimate password entropy in bits (simple Shannon entropy estimate).
 * Returns a conservative lower bound.
 */
function estimatePasswordEntropy(passphrase) {
    if (!passphrase || typeof passphrase !== "string") {
        return 0;
    }
    const charsetSize = new Set(passphrase).size;
    // Conservative: assume charset is at least the number of unique chars
    // Use log2(charset_size^length) = length * log2(charset_size)
    return passphrase.length * Math.log2(Math.max(charsetSize, 2));
}

/**
 * Validate passphrase against wallet tier policy.
 * Throws WalletV2Error if passphrase doesn't meet requirements.
 */
function validatePassphrase(passphrase, tier) {
    if (!passphrase || typeof passphrase !== "string") {
        throw new WalletV2Error("passphrase is required");
    }
    const tierName = (tier && tier.tier) || "light";
    if (tierName === "high") {
        const entropy = estimatePasswordEntropy(passphrase);
        if (entropy < MIN_ENTROPY_BITS_HIGH) {
            throw new WalletV2Error(
                `high-value wallets require passphrase entropy >= ${MIN_ENTROPY_BITS_HIGH} bits (estimated ${Math.round(entropy)} bits)`
            );
        }
    } else {
        // light tier: minimum length
        if (passphrase.length < MIN_PASSWORD_LENGTH_LIGHT) {
            throw new WalletV2Error(
                `light-value wallets require passphrase length >= ${MIN_PASSWORD_LENGTH_LIGHT} characters (got ${passphrase.length})`
            );
        }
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

/**
 * Normalize a PQ memo public key to its canonical base58 string.
 *
 * Accepts a PublicKeyVariant, a base58 string (BTSMLD, BTSMLD65, BTSLHS,
 * BTSCOM, BTSKEM), or the serializer pair form [tag, data]. ML-KEM
 * encapsulation keys keep the BTSKEM prefix.
 */
function _normalizePqMemoKey(publicKey) {
    if (typeof publicKey === "string") {
        // BTSKEM keys use a separate decoder (tag 0xff, not a pq_public_key_type tag).
        if (publicKey.startsWith(PREFIX_KEM)) {
            PublicKeyVariant.fromKemString(publicKey);
            return publicKey;
        }
        // Throws on an unknown prefix or bad checksum.
        PublicKeyVariant.fromPublicKeyString(publicKey);
        return publicKey;
    }
    if (publicKey && typeof publicKey === "object") {
        const variant = PublicKeyVariant.fromObject(publicKey);
        return variant.data.length === MLKEM_1024_EK_LEN
            ? variant.toKemString()
            : variant.toPublicKeyString();
    }
    throw new Error(
        "pq memo key must be a PublicKeyVariant, base58 string, or [tag, data] pair"
    );
}

function _aesGcmEncrypt(key, nonce, plaintext) {
    const cipher = createCipheriv("aes-256-gcm", key, nonce);
    cipher.setAAD(Buffer.alloc(0));
    const parts = [];
    parts.push(cipher.update(plaintext));
    parts.push(cipher.final());
    const ct = Buffer.concat(parts);
    const tag = cipher.getAuthTag();
    return {
        nonce: nonce.toString("hex"),
        ct: ct.toString("hex"),
        tag: tag.toString("hex"),
    };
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
        this._pqKeys = {}; // pubkey string -> {nonce, ct, tag} hex (PQ private signing key seeds)
        this._pqMemoKeys = {}; // pubkey string -> {account, is_mine, imported_at}
        this._path = null;
    }

    // ---- creation ---------------------------------------------------------

    /**
     * Create a new wallet v2, derive the master key, and (if ``path`` is given)
     * write the encrypted file. The wallet is unlocked in memory.
     *
     * @param {string|Buffer} passphrase
     * @param {string} [path]
     * @param {Argon2idParams} [params] - tier defaults to light
     * @param {string} [account] - account name or id bound into the salt
     */
    static async create(passphrase, path, params, account) {
        const self = new WalletV2();
        validatePassphrase(passphrase, params);
        self._kdfParams = params || new Argon2idParams();
        self._salt = newSalt(account, self._kdfParams.tier);
        // deriveWalletKey returns the HKDF-SHA-384 expanded 32-byte KEK
        // (Spec 7.2 / AD-9-125), matching Python derive_wallet_key().
        const keyMaterial = await deriveWalletKey(
            passphrase,
            self._salt,
            self._kdfParams
        );
        const masterKey = randomBytes(MASTER_KEY_LEN);
        self._masterKey = masterKey;
        try {
            self._masterCt = _aesGcmEncrypt(
                keyMaterial,
                randomBytes(AES_GCM_NONCE_LEN),
                masterKey
            );
        } finally {
            if (Buffer.isBuffer(keyMaterial)) {
                keyMaterial.fill(0);
            }
        }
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
            const keyMaterial = await deriveWalletKey(
                passphrase,
                Buffer.from(this._salt, "hex"),
                this._kdfParams
            );
            const nonce = Buffer.from(this._masterCt.nonce, "hex");
            const ct = Buffer.from(this._masterCt.ct, "hex");
            const tag = Buffer.from(this._masterCt.tag, "hex");
            try {
                this._masterKey = _aesGcmDecrypt(
                    keyMaterial,
                    nonce,
                    ct,
                    tag
                );
            } finally {
                if (Buffer.isBuffer(keyMaterial)) {
                    keyMaterial.fill(0);
                }
            }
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
        if (Buffer.isBuffer(this._masterKey)) {
            this._masterKey.fill(0);
        }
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
        const encrypted = _aesGcmEncrypt(
            this._masterKey,
            nonce,
            Buffer.from(wif, "utf8")
        );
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

    // ---- PQ private signing keys ------------------------------------------

    /**
     * Encrypt a PQ private signing key seed under the master key and store it
     * keyed by the corresponding public key.
     *
     * @param {Buffer|Uint8Array} seed - 32-byte ML-DSA-87 secret seed
     * @param {PublicKeyVariant|string|Array} publicKey - corresponding PQ public key
     */
    addPqKey(seed, publicKey) {
        if (this._locked) {
            throw new WalletV2Locked("wallet is locked");
        }
        if (this._masterKey === null) {
            throw new WalletV2Error("no master key");
        }
        const pub = _pubKeyId(publicKey);
        const seedBuf = Buffer.from(seed);
        if (seedBuf.length !== 32) {
            throw new Error("PQ private key seed must be 32 bytes");
        }
        const nonce = randomBytes(AES_GCM_NONCE_LEN);
        const encrypted = _aesGcmEncrypt(
            this._masterKey,
            nonce,
            seedBuf
        );
        this._pqKeys[pub] = encrypted;
    }

    /**
     * Decrypt and return the PQ private signing key seed stored for ``publicKey``.
     * Returns a 32-byte Buffer suitable for ``mldsa87Sign``.
     */
    getPqPrivateKey(publicKey) {
        if (this._locked) {
            throw new WalletV2Locked("wallet is locked");
        }
        if (this._masterKey === null) {
            throw new WalletV2Error("no master key");
        }
        const pub = _pubKeyId(publicKey);
        const entry = this._pqKeys[pub];
        if (entry === undefined) {
            throw new KeyError("no PQ private key for " + pub);
        }
        try {
            return _aesGcmDecrypt(
                this._masterKey,
                Buffer.from(entry.nonce, "hex"),
                entry.ct,
                entry.tag
            );
        } catch (exc) {
            throw new WalletV2Error("failed to decrypt PQ private key");
        }
    }

    /** Base58 strings of the stored PQ private signing keys. */
    getPqPrivateKeys() {
        return Object.keys(this._pqKeys);
    }

    /** True when a PQ private key is stored for ``publicKey``. */
    hasPqPrivateKey(publicKey) {
        const pub = _pubKeyId(publicKey);
        return pub in this._pqKeys;
    }

    // ---- PQ memo keys -----------------------------------------------------

    /**
     * Import an account's own PQ memo public key.
     *
     * Records the key as belonging to the wallet's account, matching
     * classical `import_key` behavior: callers can tell a key is the
     * account's own without consulting the chain. Public keys need no
     * unlock.
     *
     * @param {PublicKeyVariant|string|Array} publicKey
     * @param {string} [account] - account name or id the key belongs to
     * @returns {{public_key: string, account: string|null, is_mine: true}}
     */
    importKey(publicKey, account) {
        const key = _normalizePqMemoKey(publicKey);
        const owner =
            account === undefined || account === null ? null : account;
        this._pqMemoKeys[key] = {
            account: owner,
            is_mine: true,
            imported_at: Math.floor(Date.now() / 1000),
        };
        return {public_key: key, account: owner, is_mine: true};
    }

    /** Snake_case alias matching the spec and python-bitshares naming. */
    import_key(publicKey, account) {
        return this.importKey(publicKey, account);
    }

    /**
     * Export an account's own PQ memo public key.
     *
     * Returns the canonical base58 string for a previously imported PQ memo
     * key, matching classical `export_key` behavior. Throws if the key was
     * not previously imported via ``importKey``/``import_key``.
     *
     * @param {PublicKeyVariant|string|Array} publicKey
     * @returns {string} base58 string of the imported PQ memo key
     */
    export_pq_memo_key(publicKey) {
        const key = _normalizePqMemoKey(publicKey);
        if (!(key in this._pqMemoKeys)) {
            throw new WalletV2Error(
                "PQ memo key not imported: " + key
            );
        }
        return key;
    }

    /** Snake_case alias matching the spec and python-bitshares naming. */
    export_key(publicKey) {
        return this.export_pq_memo_key(publicKey);
    }

    /** Base58 strings of the imported PQ memo keys. */
    getPqMemoKeys() {
        return Object.keys(this._pqMemoKeys);
    }

    /** True when ``publicKey`` was imported as one of the wallet's keys. */
    isMinePqMemoKey(publicKey) {
        const key = _normalizePqMemoKey(publicKey);
        return !!this._pqMemoKeys[key];
    }

    /** Account recorded for an imported PQ memo key, or null. */
    getPqMemoKeyAccount(publicKey) {
        const key = _normalizePqMemoKey(publicKey);
        const entry = this._pqMemoKeys[key];
        return entry === undefined ? null : entry.account;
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
            pq_keys: this._pqKeys,
            pq_memo_keys: this._pqMemoKeys,
        };
        fs.writeFileSync(path, JSON.stringify(data, null, 2));
        this._path = path;
    }

    /** Load a locked wallet v2 from ``path``. Call ``unlock`` before use. */
    static load(path) {
        const self = new WalletV2();
        const data = JSON.parse(fs.readFileSync(path, "utf8"));
        if (data.version !== WALLET_VERSION) {
            throw new WalletV2Error(
                "unsupported wallet version " + data.version
            );
        }
        self._salt = Buffer.from(data.salt, "hex");
        self._kdfParams = new Argon2idParams(data.kdf_params);
        self._masterCt = data.master_key;
        self._keys = data.keys || {};
        self._pqKeys = data.pq_keys || {};
        self._pqMemoKeys = data.pq_memo_keys || {};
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
    static async importV1(
        v1Store,
        v1Passphrase,
        newPassphrase,
        path,
        params,
        account
    ) {
        // v1Passphrase is accepted for API symmetry with Python; the caller is
        // responsible for having unlocked the v1 store.
        const self = await WalletV2.create(
            newPassphrase,
            path,
            params,
            account
        );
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
