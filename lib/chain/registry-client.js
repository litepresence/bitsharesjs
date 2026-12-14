/**
 * lib/chain/registry-client.js — PQ key registry client (BSIP-140 / WP-C8).
 *
 * Client-side half of the no-fork PQ key registry. Reads and writes PQ memo
 * key registry entries as custom_operations, and resolves an account to its
 * published PQ memo key (BTSKEM) + fingerprint for memo encryption.
 *
 * Registry entry (stored in the custom_operation ``data`` field as JSON
 * UTF-8 bytes, for simple JS<->Python interop)::
 *
 *     {
 *       "account": "1.2.x",          // account owning the PQ memo key
 *       "pq_memo_key": "BTSKEM...",  // recipient's ML-KEM-1024 encapsulation key
 *       "fingerprint": "abcd1234",   // user-chosen out-of-band verification string
 *       "witness_quorum": [...]      // optional witness countersignatures
 *     }
 *
 * The entry is signed by the account's active key (handled by the caller via
 * TransactionBuilder).
 */
import {PublicKeyVariant, PREFIX_KEM} from "../ecc/index";
const Buffer = require("safe-buffer").Buffer;

class RegistryClientError extends Error {
    constructor(message) {
        super(message);
        this.name = "RegistryClientError";
    }
}

/** Short fingerprint derived from a PQ memo key for out-of-band display.
 *  First 8 hex chars of SHA-384(key bytes). Accepts both PQ public key
 *  strings (BTSMLD/BTSMLD65/BTSLHS/BTSCOM) and KEM encapsulation key
 *  strings (BTSKEM). */
export function computeFingerprint(pqMemoKey) {
    const crypto = require("crypto");
    let keyBytes;
    if (typeof pqMemoKey === "string") {
        if (pqMemoKey.startsWith(PREFIX_KEM)) {
            keyBytes = PublicKeyVariant.fromKemString(pqMemoKey).data;
        } else {
            keyBytes = PublicKeyVariant.fromPublicKeyString(pqMemoKey).data;
        }
    } else {
        keyBytes = pqMemoKey.data;
    }
    return crypto
        .createHash("sha384")
        .update(keyBytes)
        .digest("hex")
        .slice(0, 8);
}

/** Serialize a registry entry to JSON UTF-8 bytes for the custom_operation data field. */
export function encodeRegistryEntry(entry) {
    const {account, pqMemoKey, fingerprint, witnessQuorum} = entry;
    if (!account || typeof account !== "string") {
        throw new RegistryClientError("account is required");
    }
    if (!pqMemoKey || typeof pqMemoKey !== "string") {
        throw new RegistryClientError("pqMemoKey is required");
    }
    if (!pqMemoKey.startsWith("BTSKEM")) {
        throw new RegistryClientError("pqMemoKey must use the BTSKEM prefix");
    }
    const data = {
        account,
        pq_memo_key: pqMemoKey,
        fingerprint: fingerprint || "",
        witness_quorum: witnessQuorum || [],
    };
    return Buffer.from(JSON.stringify(data), "utf8");
}

/** Parse registry entry bytes back into an entry object. */
export function decodeRegistryEntry(data) {
    let obj;
    try {
        obj =
            typeof data === "string"
                ? JSON.parse(data)
                : JSON.parse(Buffer.from(data).toString("utf8"));
    } catch (exc) {
        throw new RegistryClientError("invalid registry entry: not valid JSON");
    }
    if (!obj.account || !obj.pq_memo_key) {
        throw new RegistryClientError(
            "invalid registry entry: missing account or pq_memo_key"
        );
    }
    return {
        account: obj.account,
        pqMemoKey: obj.pq_memo_key,
        fingerprint: obj.fingerprint || "",
        witnessQuorum: obj.witness_quorum || [],
    };
}

/**
 * Build the serialized data bytes for a registry custom_operation, ready to
 * be placed in a ``custom`` operation's ``data`` field and signed by the
 * payer's active key.
 *
 * ``opId`` is the custom operation type ID assigned to the registry
 * (registered via BSIP; the chain validates it).
 */
export function encodeRegistryCustomOpData(payer, entry, opId) {
    const data = encodeRegistryEntry(entry);
    return {
        fee: {amount: 0, asset_id: "1.3.0"},
        payer,
        required_auths: [payer],
        id: opId,
        data: Array.from(data), // byte array for the custom serializer
    };
}

/** Parse the ``data`` field bytes of a custom operation back into a registry entry. */
export function parseRegistryData(dataBytes) {
    return decodeRegistryEntry(dataBytes);
}

/**
 * Registry client bound to a chain API.
 *
 * ``api`` must provide a method to look up a registry entry by account. The
 * method name is configurable via ``lookupMethod`` (default:
 * ``get_registry_entry``). It receives ``{account}`` and returns the entry
 * object or ``null`` if none exists. This is satisfied by the WP-C8 core
 * indexer API; tests inject a mock.
 */
export class RegistryClient {
    constructor(api, options = {}) {
        this._api = api;
        this._lookupMethod = options.lookupMethod || "get_registry_entry";
        this._opId = options.opId;
    }

    /** Look up the published PQ memo key + fingerprint for ``account``. */
    async getMemoKey(account) {
        if (!this._api || typeof this._api[this._lookupMethod] !== "function") {
            throw new RegistryClientError(
                "chain API does not expose " + this._lookupMethod
            );
        }
        const entry = await this._api[this._lookupMethod]({account});
        if (!entry) {
            return null;
        }
        return {
            account: entry.account || account,
            pqMemoKey: entry.pq_memo_key || entry.pqMemoKey,
            fingerprint: entry.fingerprint || "",
        };
    }

    /** Build the custom_operation data fields to publish ``entry`` for ``payer``. */
    publishEntry(payer, entry) {
        if (!this._opId) {
            throw new RegistryClientError(
                "opId not configured; set it when constructing the client"
            );
        }
        return encodeRegistryCustomOpData(payer, entry, this._opId);
    }
}

export {RegistryClientError};
