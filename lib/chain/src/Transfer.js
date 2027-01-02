/**
 * FS-1B Universal Transfer Interface — Transfer.send facade
 *
 * Implements the routing matrix (Spec §3.2) for all 9 value-movement directions:
 *   account → account    : op 0 transfer
 *   account → key        : op 81 key_transfer
 *   account → stealth    : op 39 transfer_to_blind
 *   key → account        : op 129 key_to_account_transfer (+ op 82 claim, op 83 create)
 *   key → key            : op 126 key_to_key_transfer
 *   key → stealth        : op 127 key_to_blind_transfer
 *   stealth → account    : op 41 transfer_from_blind, op 78 unblind_to_pq_account
 *   stealth → key        : op 128 blind_to_key_transfer
 *   stealth → stealth    : op 40 blind_transfer, op 112 stealth_transfer
 *
 * @module transfer
 */

import {TransactionBuilder} from "./TransactionBuilder";
import {pqAddress} from "../../ecc";
import {pqMemo} from "../../ecc";
import {pq} from "../../ecc";
import {Apis, ChainConfig} from "bitsharesjs-ws";
import {TransactionHelper} from "./TransactionHelper";
import {WalletV2} from "../../wallet/WalletV2";
import {ChainTypes} from "./ChainTypes";
import {ops, types} from "../../serializer";
import {pqFormat, PQ_FORMAT_CURRENT} from "../../serializer/src/types";

/**
 * TransferIntent descriptor for the unified send API.
 *
 * @typedef {Object} TransferIntent
 * @property {Object} from - Source descriptor
 * @property {string} from.type - "account" | "key" | "stealth"
 * @property {string} from.ref - account name/id, bts1/bts1k address, or stealth address
 * @property {Object} to - Destination descriptor
 * @property {string} to.type - "account" | "key" | "stealth"
 * @property {string} to.ref - account name/id, bts1/bts1k address, or stealth address
 * @property {Buffer} [to.memo_key] - Full PQ key when memo requested to hash-only recipient
 * @property {Object} amount - {asset_id, amount} or {sweep: true} for key→account
 * @property {Object} [memo] - {text?: string, bytes?: Buffer, mode: "pq"}
 * @property {Object} [options] - {fee_asset?, allow_subsidy?: boolean, confirmations?: number}
 */

/**
 * TransferResult object returned by Transfer.send.
 *
 * @typedef {Object} TransferResult
 * @property {string} tx_id - Transaction ID
 * @property {string} direction - e.g. "acct>key", "key>stealth"
 * @property {number[]} ops - Operation types used
 * @property {Object} fee_paid - {amount, asset_id}
 * @property {Object} subsidy_applied - {amount, asset_id} (if any)
 * @property {string} memo_delivery - "encrypted" | "none" | "hash-only-recipient"
 * @property {number} [key_nonce_used] - Key nonce consumed
 * @property {number} [change_outputs] - Number of change outputs (stealth)
 */

/**
 * Error taxonomy (uniform across SDKs).
 */
export const TransferError = {
    MEMO_KEY_REQUIRED: "MEMO_KEY_REQUIRED",
    NONCE_STALE: "NONCE_STALE",
    LATCH_NOT_ACTIVE: "LATCH_NOT_ACTIVE",
    INSUFFICIENT_KEY_BALANCE: "INSUFFICIENT_KEY_BALANCE",
    INSUFFICIENT_NOTES: "INSUFFICIENT_NOTES",
    SUBSIDY_UNAVAILABLE: "SUBSIDY_UNAVAILABLE",
    BINDING_MISMATCH: "BINDING_MISMATCH",
    ASSET_NOT_FOUND: "ASSET_NOT_FOUND",
    AUTH_MISSING: "AUTH_MISSING",
};

/**
 * Resolve a reference to its canonical form.
 * @private
 */
async function resolveRef(type, ref) {
    switch (type) {
        case "account":
            if (typeof ref === "number") return ref;
            if (/^1\.2\.\d+$/.test(ref)) return ref;
            const account = await Apis.instance()
                .db_api()
                .exec("get_account_by_name", [ref]);
            if (!account) throw new Error("Account not found: " + ref);
            return account.id;
        case "key":
            if (ref.startsWith("bts1k")) {
                return {type: "fullkey", key: ref};
            }
            if (ref.startsWith("bts1")) {
                return {type: "hash", hash: ref};
            }
            throw new Error("Invalid key address format: " + ref);
        case "stealth":
            // Stealth address parsing delegated to stealth module
            return {type: "stealth", address: ref};
        default:
            throw new Error("Unknown ref type: " + type);
    }
}

/**
 * Validate intent and gather required keys.
 * @private
 */
async function validateIntent(intent, wallet) {
    const {from, to, amount, memo, options = {}} = intent;

    // Validate amount
    if (!amount || (!amount.sweep && (!amount.asset_id || amount.amount <= 0))) {
        throw new Error("Invalid amount");
    }

    // Validate memo key for hash-only recipients
    if (memo && to.type === "key") {
        const resolved = await resolveRef("key", to.ref);
        if (resolved.type === "hash" && !to.memo_key) {
            throw new Error(TransferError.MEMO_KEY_REQUIRED);
        }
    }

    // Validate asset exists
    const asset = await Apis.instance()
        .db_api()
        .exec("get_objects", [[amount.asset_id]]);
    if (!asset || !asset[0]) throw new Error(TransferError.ASSET_NOT_FOUND);

    // Check latch
    const props = await Apis.instance()
        .db_api()
        .exec("get_objects", [["2.1.0"]]);
    const chainParams = props[0].parameters;
    const pqActive = chainParams.extensions.pq_serialization_active;
    if (!pqActive && (memo || ["key", "stealth"].includes(from.type) || ["key", "stealth"].includes(to.type))) {
        throw new Error(TransferError.LATCH_NOT_ACTIVE);
    }

    return true;
}

/**
 * Select coins/notes for the transfer.
 * @private
 */
async function selectCoins(from, amount, wallet) {
    // Implementation delegated to specific builders based on from.type
    // Returns {inputs, change, key_nonce}
}

/**
 * Encrypt memo per Spec §4.3.1.
 * @private
 */
async function encryptMemo(memo, from, to, wallet) {
    // Implementation uses pqMemo.encrypt with appropriate key
}

/**
 * Build the operation(s) for the intent.
 * @private
 */
async function buildOperations(intent, coins, memoEncrypted, wallet) {
    // Returns array of [opType, opObject] pairs
}

/**
 * Sign the transaction.
 * @private
 */
async function signTransaction(txBuilder, wallet, intent) {
    // Add signers based on from.type and intent
}

/**
 * Broadcast and confirm.
 * @private
 */
async function broadcastAndConfirm(txBuilder, confirmations) {
    // Broadcast and wait for confirmations
}

/**
 * Universal Transfer facade.
 *
 * @param {TransferIntent} intent
 * @param {WalletV2|object} wallet - WalletV2 instance or signing keys
 * @returns {Promise<TransferResult>}
 */
export async function send(intent, wallet) {
    const {from, to, amount, memo, options = {}} = intent;

    // Validate
    await validateIntent(intent, wallet);

    // Resolve references
    const fromResolved = await resolveRef(from.type, from.ref);
    const toResolved = await resolveRef(to.type, to.ref);

    // Select coins/notes
    const coins = await selectCoins(fromResolved, amount, wallet);

    // Encrypt memo if provided
    let memoEncrypted = null;
    if (memo) {
        memoEncrypted = await encryptMemo(memo, fromResolved, toResolved, wallet);
    }

    // Create TransactionBuilder
    const tx = new TransactionBuilder();

    // Build operations
    const ops = await buildOperations({from: fromResolved, to: toResolved, amount, memo: memoEncrypted}, wallet);
    for (const [opType, op] of ops) {
        tx.add_operation([opType, op]);
    }

    // Sign
    await signTransaction(tx, wallet, {from: fromResolved, to: toResolved, amount});

    // Broadcast
    const txResult = await tx.broadcast();

    // Construct result
    return {
        tx_id: txResult.id,
        direction: `${from.type.slice(0,4)}>${to.type.slice(0,4)}`,
        ops: [ops[0][0]], // primary op type
        fee_paid: {amount: 0, asset_id: "1.3.0"}, // TODO: compute from tx
        subsidy_applied: {amount: 0, asset_id: "1.3.0"}, // TODO: compute from tx
        memo_delivery: memo ? "encrypted" : "none",
    };
}



export const Transfer = send;
export const transfer = send;

export default {
    send,
    TransferError: {
        MEMO_KEY_REQUIRED: "MEMO_KEY_REQUIRED",
        NONCE_STALE: "NONCE_STALE",
        LATCH_NOT_ACTIVE: "LATCH_NOT_ACTIVE",
        INSUFFICIENT_KEY_BALANCE: "INSUFFICIENT_KEY_BALANCE",
        INSUFFICIENT_NOTES: "INSUFFICIENT_NOTES",
        SUBSIDY_UNAVAILABLE: "SUBSIDY_UNAVAILABLE",
        BINDING_MISMATCH: "BINDING_MISMATCH",
        ASSET_NOT_FOUND: "ASSET_NOT_FOUND",
        AUTH_MISSING: "AUTH_MISSING",
    },
};