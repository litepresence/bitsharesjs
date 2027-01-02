import assert from "assert";
import {
    Signature,
    PublicKey,
    PublicKeyVariant,
    SignatureVariant,
    hash,
    pq,
    pqMemo,
    pqReceiveCode,
    pqAddress,
} from "../../ecc";
import {ops, types} from "../../serializer";
import {Apis, ChainConfig} from "bitsharesjs-ws";
import ChainTypes from "./ChainTypes";
import {ErrorMessages} from "../../errors";
import {
    PqWitnessError,
    buildCreateWitnessPq,
    buildUpdateWitnessPq,
    supportsPqSigningKey,
} from "../pq-witness";
import {evaluateAuthority} from "../pq-authority";
import {SIG_TYPE_HYBRID} from "../../ecc/src/SignatureVariant";
const Buffer = require("safe-buffer").Buffer;

//------------------------------------------------------------------------------
// Canonical PQ sidechain message packing (mirrors C++ fc::raw::pack).
//
// C++ core verifies each PQ sidechain operation's ML-DSA-87 signature over an
// operation-specific canonical message (BSIP-141 / Spec §F.3):
//
//   op 91 key_to_key_transfer:
//     "BTS-PQ-K2K/v1" || from(20B) || to(20B) || amount(i64 LE)
//     || fee.asset_id(varint) || fee.amount(i64 LE) || from_nonce(u64 LE)
//
//   op 92 key_to_blind_transfer:
//     "BTS-PQ-K2B/v1" || from(20B) || amount.amount(i64 LE)
//     || amount.asset_id(varint) || blinding_factor(32B)
//     || fee.asset_id(varint) || fee.amount(i64 LE) || from_nonce(u64 LE)
//
//   op 94 key_to_account_transfer:
//     "BTS-PQ-K2A/v1" || from(20B) || to(varint instance) || amount(i64 LE)
//     || fee.asset_id(varint) || fee.amount(i64 LE) || from_nonce(u64 LE)
//
// Op 93 blind_to_key_transfer binds fee.asset_id through the input-asset
// check (input.asset_id == fee.asset_id), not in the signed message.
//------------------------------------------------------------------------------

/** LEB128 unsigned varint (32-bit). */
function writeVarint32(value) {
    const bytes = [];
    while (value >= 0x80) {
        bytes.push((value & 0x7f) | 0x80);
        value >>>= 7;
    }
    bytes.push(value & 0x7f);
    return Buffer.from(bytes);
}

/** Signed 64-bit little-endian. Accepts number, string, or Long object. */
function packInt64LE(value) {
    const Long = require("long");
    const long = Long.isLong(value) ? value : Long.fromValue(value);
    const low = long.low >>> 0;
    const high = long.high >>> 0;
    const bytes = [];
    for (let i = 0; i < 4; i++) bytes.push((low >>> (i * 8)) & 0xff);
    for (let i = 0; i < 4; i++) bytes.push((high >>> (i * 8)) & 0xff);
    return Buffer.from(bytes);
}

/** Unsigned 64-bit little-endian. Accepts number, string, or Long object. */
function packUint64LE(value) {
    const Long = require("long");
    const long = Long.isLong(value) ? value : Long.fromValue(value, true);
    const low = long.low >>> 0;
    const high = long.high >>> 0;
    const bytes = [];
    for (let i = 0; i < 4; i++) bytes.push((low >>> (i * 8)) & 0xff);
    for (let i = 0; i < 4; i++) bytes.push((high >>> (i * 8)) & 0xff);
    return Buffer.from(bytes);
}

/** Extract instance number from "1.3.N" asset id string, or pass through number. */
function assetIdToInstance(assetId) {
    if (typeof assetId === "number") return assetId;
    const parts = String(assetId).split(".");
    return parseInt(parts[2], 10);
}

/** Ensure a 20-byte key hash is a Buffer. */
function toKeyHash20(value) {
    if (Buffer.isBuffer(value)) return value;
    return Buffer.from(String(value), "hex");
}

/**
 * Build the canonical signing message for a PQ sidechain operation,
 * byte-identical to C++ core's fc::raw::pack sequence.
 * @param {number} opType - ChainTypes.operations id (91, 92, or 94)
 * @param {object} op - deserialized operation object
 * @return {Buffer} canonical message bytes
 */
function packPqSidechainMessage(opType, op) {
    const parts = [];

    switch (opType) {
        case 91: // key_to_key_transfer
            parts.push(Buffer.from([0x12])); // varint(18)
            parts.push(Buffer.from("BTS-PQ-K2K/v1", "utf8"));
            parts.push(toKeyHash20(op.from));
            parts.push(toKeyHash20(op.to));
            parts.push(packInt64LE(op.amount));
            parts.push(writeVarint32(assetIdToInstance(op.fee.asset_id)));
            parts.push(packInt64LE(op.fee.amount));
            parts.push(packUint64LE(op.from_nonce));
            break;

        case 92: // key_to_blind_transfer
            parts.push(Buffer.from([0x12]));
            parts.push(Buffer.from("BTS-PQ-K2B/v1", "utf8"));
            parts.push(toKeyHash20(op.from));
            // op.amount is an Asset {amount, asset_id}
            parts.push(packInt64LE(op.amount.amount));
            parts.push(writeVarint32(assetIdToInstance(op.amount.asset_id)));
            parts.push(Buffer.isBuffer(op.blinding_factor)
                ? op.blinding_factor
                : Buffer.from(op.blinding_factor, "hex"));
            parts.push(writeVarint32(assetIdToInstance(op.fee.asset_id)));
            parts.push(packInt64LE(op.fee.amount));
            parts.push(packUint64LE(op.from_nonce));
            break;

        case 94: // key_to_account_transfer
            parts.push(Buffer.from([0x12]));
            parts.push(Buffer.from("BTS-PQ-K2A/v1", "utf8"));
            parts.push(toKeyHash20(op.from));
            parts.push(writeVarint32(assetIdToInstance(op.to)));
            parts.push(packInt64LE(op.amount));
            parts.push(writeVarint32(assetIdToInstance(op.fee.asset_id)));
            parts.push(packInt64LE(op.fee.amount));
            parts.push(packUint64LE(op.from_nonce));
            break;

        default:
            throw new Error(
                `packPqSidechainMessage: unsupported op type ${opType}`
            );
    }

    return Buffer.concat(parts);
}

/**
 * Sign every PQ sidechain operation in ``transaction`` with ML-DSA-87 over
 * its operation-specific canonical message, matching C++ core consensus.
 * Signatures are raw ML-DSA-87 (tag 0), stored in each op's ``signature`` field.
 *
 * @param {object} transaction - TransactionBuilder with .operations array
 * @param {object} wallet - must provide pqPrivateKey (Buffer, 32 bytes)
 * @return {Promise<void>}
 */
async function signPqSidechainOperations(transaction, wallet) {
    if (!wallet || !Buffer.isBuffer(wallet.pqPrivateKey)) {
        throw new Error(
            "signPqSidechainOperations: wallet must provide pqPrivateKey"
        );
    }
    if (!transaction.operations || transaction.operations.length === 0) {
        return;
    }
    const pq = await import("../../ecc");
    for (let i = 0; i < transaction.operations.length; i++) {
        const [opType, op] = transaction.operations[i];
        if (opType !== 91 && opType !== 92 && opType !== 94) continue;
        if (op.signature && op.signature.length > 0) continue; // already signed
        const msg = packPqSidechainMessage(opType, op);
        const sig = await pq.mldsa87Sign(wallet.pqPrivateKey, msg);
        if (sig.length !== 4627) {
            throw new Error(
                `signPqSidechainOperations: ML-DSA-87 signature must be 4627 bytes, got ${sig.length}`
            );
        }
        op.signature = sig;
    }
}

/**
 * Build a key_transfer operation (op 81) to pay an asset to a PQ key hash.
 *
 * @param {string} from - sender account id or name
 * @param {string} bts1addr - bts1 bech32m address (20-byte PQ key hash)
 * @param {string|number} amount - amount in the asset's smallest unit
 * @param {string} asset - asset id or symbol (e.g. "1.3.0" or "CORE")
 * @param {object} [memo] - optional memo object from buildKeyTransferMemo
 * @returns {object} key_transfer_operation object
 */
function buildTransferToKey(from, bts1addr, amount, asset, memo = null) {
    const keyHash = pqAddress.parsePqAddress(bts1addr);
    return {
        fee: {amount: 0, asset_id: 0},
        from: from,
        to_key_hash: keyHash,
        amount: {amount: amount, asset_id: asset},
        memo: memo,
        extensions: [],
    };
}

/**
 * Build a key_claim_operation (op 82) to sweep key balances into an account.
 *
 * @param {string} depositAccount - account id or name to receive the balances
 * @param {string|Array} balanceOwnerKey - PQ public key (BTSMLD base58 string
 *   or [tag, data] pair) that authorizes the claim
 * @param {Array<string>} balancesToClaim - key balance ids to claim (e.g. ["1.23.1"])
 * @returns {object} key_claim_operation object
 */
function buildClaimKeyBalances(depositAccount, balanceOwnerKey, balancesToClaim) {
    return {
        fee: {amount: 0, asset_id: 0},
        deposit_to_account: depositAccount,
        balance_owner_key: balanceOwnerKey,
        balances_to_claim: balancesToClaim,
    };
}

/**
 * Build a key_account_create_operation (op 83) to register a PQ-bound account.
 *
 * @param {string} name - account name to register
 * @param {string|Array} key - PQ public key (BTSMLD base58 string or [tag, data])
 * @param {string|null} feePayingAccount - optional account id paying the fee
 * @returns {object} key_account_create_operation object
 */
function buildKeyAccountCreate(name, key, feePayingAccount = null) {
    return {
        fee: {amount: 0, asset_id: 0},
        name: name,
        key: key,
        fee_paying_account: feePayingAccount,
        extensions: [],
    };
}

/**
 * Normalize a PQ public key input into a PublicKeyVariant.
 * Accepts a PublicKeyVariant, a base58 string (BTSMLD / BTSLHS / BTSCOM prefix),
 * or a [tag, data] pair.
 *
 * @param {PublicKeyVariant|string|Array} key
 * @returns {PublicKeyVariant}
 */
function normalizePqKey(key) {
    if (key instanceof PublicKeyVariant) return key;
    if (typeof key === "string") return PublicKeyVariant.fromPublicKeyString(key);
    if (Array.isArray(key)) {
        return new PublicKeyVariant(key[0], key[1]);
    }
    throw new Error(
        "PQ key must be a PublicKeyVariant, base58 string, or [tag, data] pair"
    );
}

/** Convert a PublicKeyVariant into the pq_public_key_type object form {tag, data}. */
function pqKeyToObject(keyVariant) {
    return {tag: keyVariant.type, data: keyVariant.data};
}

/**
 * Normalize a key hash param into a 20-byte Buffer.
 * Accepts a bts1 bech32m address string (parsed via pqAddress.parsePqAddress)
 * or a raw 20-byte Buffer.
 *
 * @param {string|Buffer} value
 * @returns {Buffer} 20-byte key hash
 */
function keyHash20(value) {
    if (Buffer.isBuffer(value)) {
        if (value.length !== 20) {
            throw new Error("key hash must be a 20-byte Buffer");
        }
        return value;
    }
    return pqAddress.parsePqAddress(value);
}

/**
 * Derive the 20-byte key hash (bts1 payload) from a PQ public key:
 * SHA-384(0x00 || data)[0:20], matching derivePqAddress minus the bech32m wrap.
 *
 * @param {PublicKeyVariant} keyVariant
 * @returns {Buffer} 20-byte key hash
 */
function pqKeyHash(keyVariant) {
    return hash
        .sha384(Buffer.concat([Buffer.from([0x00]), keyVariant.data]))
        .slice(0, 20);
}

/**
 * Build a key_to_key_transfer operation (op 91) to pay an asset from one PQ
 * key hash to another, authorized by the sender's PQ key.
 *
 * @param {PublicKeyVariant|string|Array} fromKey - sender PQ public key; the
 *   ``from`` field is derived from it
 * @param {string|Buffer} toKeyHash - recipient key hash (bts1 address or 20-byte Buffer)
 * @param {string|number} amount - amount in the asset's smallest unit
 * @param {string} asset - asset id or symbol (e.g. "1.3.0" or "CORE")
 * @param {string|number} fromNonce - sender nonce (uint64)
 * @returns {object} key_to_key_transfer operation object
 */
function buildKeyToKeyTransfer(fromKey, toKeyHash, amount, asset, fromNonce) {
    const key = normalizePqKey(fromKey);
    return {
        fee: {amount: 0, asset_id: 0},
        from: pqKeyHash(key),
        from_key: pqKeyToObject(key),
        to: keyHash20(toKeyHash),
        amount: amount,
        from_nonce: fromNonce,
        signature: Buffer.alloc(0),
    };
}

/**
 * Build a key_to_blind_transfer operation (op 92) to pay an asset from a PQ
 * key to blinded outputs, authorized by the sender's PQ key.
 *
 * @param {PublicKeyVariant|string|Array} fromKey - sender PQ public key
 * @param {string|number} amount - amount in the asset's smallest unit
 * @param {string} asset - asset id or symbol
 * @param {Buffer|string} blindingFactor - 32-byte blinding factor
 * @param {Array} outputs - array of stealth_blind_output objects
 * @param {string|number} fromNonce - sender nonce (uint64)
 * @returns {object} key_to_blind_transfer operation object
 */
function buildKeyToBlindTransfer(
    fromKey,
    amount,
    asset,
    blindingFactor,
    outputs,
    fromNonce
) {
    const key = normalizePqKey(fromKey);
    return {
        fee: {amount: 0, asset_id: 0},
        from: pqKeyHash(key),
        from_key: pqKeyToObject(key),
        amount: {amount: amount, asset_id: asset},
        blinding_factor: Buffer.isBuffer(blindingFactor)
            ? blindingFactor
            : Buffer.from(blindingFactor, "hex"),
        outputs: outputs,
        from_nonce: fromNonce,
        signature: Buffer.alloc(0),
    };
}

/**
 * Build a blind_to_key_transfer operation (op 93) to sweep blinded inputs to a
 * PQ key hash. This operation has NO signature field; authorization is via
 * recovery proofs / conservation kernel instead of ML-DSA signing.
 *
 * @param {Array} inputs - array of stealth_spend_input objects
 * @param {PublicKeyVariant|string|Array} toKey - recipient PQ public key
 * @param {string|Buffer} toKeyHash - recipient key hash (bts1 address or 20-byte Buffer)
 * @param {string|number} amount - amount in the asset's smallest unit
 * @param {Buffer|string} excess - 32-byte excess value
 * @param {string|number} toNonce - recipient nonce (uint64)
 * @returns {object} blind_to_key_transfer operation object
 */
function buildBlindToKeyTransfer(inputs, toKey, toKeyHash, amount, excess, toNonce) {
    const key = normalizePqKey(toKey);
    return {
        fee: {amount: 0, asset_id: 0},
        inputs: inputs,
        to_key: pqKeyToObject(key),
        to: keyHash20(toKeyHash),
        amount: amount,
        excess: Buffer.isBuffer(excess) ? excess : Buffer.from(excess, "hex"),
        to_nonce: toNonce,
    };
}

/**
 * Build a key_to_account_transfer operation (op 94) to pay an asset from a PQ
 * key hash to a legacy account, authorized by the sender's PQ key.
 *
 * @param {PublicKeyVariant|string|Array} fromKey - sender PQ public key
 * @param {string} toAccount - recipient account id (1.2.x)
 * @param {string|number} amount - amount in the asset's smallest unit
 * @param {string} asset - asset id or symbol
 * @param {string|number} fromNonce - sender nonce (uint64)
 * @returns {object} key_to_account_transfer operation object
 */
function buildKeyToAccountTransfer(fromKey, toAccount, amount, asset, fromNonce) {
    const key = normalizePqKey(fromKey);
    return {
        fee: {amount: 0, asset_id: 0},
        from: pqKeyHash(key),
        from_key: pqKeyToObject(key),
        to: toAccount,
        amount: amount,
        from_nonce: fromNonce,
        signature: Buffer.alloc(0),
    };
}

var head_block_time_string, committee_min_review;

class TransactionBuilder {
    constructor(tx = null) {
        this.signer_private_keys = [];

        if (tx) {
            this.expiration = tx.expiration;
            this.ref_block_num = tx.ref_block_num;
            this.ref_block_prefix = tx.ref_block_prefix;
            this.signatures = tx.signatures;
            this.pq_signatures = tx.pq_signatures || [];
            this.operations = [];
            for (var i = 0; i < tx.operations.length; ++i) {
                this.add_operation(tx.operations[i]);
            }
        } else {
            this.ref_block_num = 0;
            this.ref_block_prefix = 0;
            this.expiration = 0;
            this.operations = [];
            this.signatures = [];
            this.pq_signatures = [];
            this._pq_key_auths = [];
        }

        // semi-private method bindings
        this._broadcast = _broadcast.bind(this);
    }

    /**
        @arg {string} name - like "transfer"
        @arg {object} operation - JSON matchching the operation's format
    */
    add_type_operation(name, operation) {
        this.add_operation(this.get_type_operation(name, operation));
        return;
    }

    /**
        This does it all: set fees, finalize, sign, and broadcast (if wanted).

        @arg {ConfidentialWallet} cwallet - must be unlocked, used to gather signing keys

        @arg {array<string>} [signer_pubkeys = null] - Optional ["GPHAbc9Def0...", ...].  These are additional signing keys.  Some balance claims require propritary address formats, the witness node can't tell us which ones are needed so they must be passed in.  If the witness node can figure out a signing key (mostly all other transactions), it should not be passed in here.

        @arg {boolean} [broadcast = false]
    */
    process_transaction(cwallet, signer_pubkeys = null, broadcast = false) {
        let wallet_object = cwallet.wallet.wallet_object;
        if (Apis.instance().chain_id !== wallet_object.get("chain_id"))
            return Promise.reject(
                "Mismatched chain_id; expecting " +
                    wallet_object.get("chain_id") +
                    ", but got " +
                    Apis.instance().chain_id
            );

        return this.set_required_fees().then(() => {
            var signer_pubkeys_added = {};
            if (signer_pubkeys) {
                // Balance claims are by address, only the private
                // key holder can know about these additional
                // potential keys.
                var pubkeys =
                    cwallet.getPubkeys_having_PrivateKey(signer_pubkeys);
                if (!pubkeys.length) throw new Error("Missing signing key");

                for (let pubkey_string of pubkeys) {
                    var private_key = cwallet.getPrivateKey(pubkey_string);
                    this.add_signer(private_key, pubkey_string);
                    signer_pubkeys_added[pubkey_string] = true;
                }
            }

            return this.get_potential_signatures()
                .then(({pubkeys, addys}) => {
                    var my_pubkeys = cwallet.getPubkeys_having_PrivateKey(
                        pubkeys,
                        addys
                    );

                    //{//Testing only, don't send All public keys!
                    //    var pubkeys_all = PrivateKeyStore.getPubkeys() // All public keys
                    //    this.get_required_signatures(pubkeys_all).then( required_pubkey_strings =>
                    //        console.log('get_required_signatures all\t',required_pubkey_strings.sort(), pubkeys_all))
                    //    this.get_required_signatures(my_pubkeys).then( required_pubkey_strings =>
                    //        console.log('get_required_signatures normal\t',required_pubkey_strings.sort(), pubkeys))
                    //}

                    return this.get_required_signatures(my_pubkeys).then(
                        (required_pubkeys) => {
                            for (let pubkey_string of required_pubkeys) {
                                if (signer_pubkeys_added[pubkey_string])
                                    continue;
                                var private_key =
                                    cwallet.getPrivateKey(pubkey_string);
                                if (!private_key)
                                    // This should not happen, get_required_signatures will only
                                    // returned keys from my_pubkeys
                                    throw new Error(
                                        "Missing signing key for " +
                                            pubkey_string
                                    );
                                this.add_signer(private_key, pubkey_string);
                            }
                        }
                    );
                })
                .then(() => (broadcast ? this.broadcast() : this.serialize()));
        });
    }

    /** Typically this is called automatically just prior to signing.  Once finalized this transaction can not be changed. */
    finalize() {
        return new Promise((resolve) => {
            if (this.tr_buffer) {
                throw new Error(ErrorMessages.ALREADY_FINALIZED);
            }

            let _finalize = () => {
                var iterable = this.operations;
                for (var i = 0, op; i < iterable.length; i++) {
                    op = iterable[i];
                    if (op[1]["finalize"]) {
                        op[1].finalize();
                    }
                }
                this.tr_buffer = types.scoped_pq_format("current", () =>
                    ops.transaction.toBuffer(this)
                );
            };

            // check if api call is necessary at all
            if (
                this.expiration !== 0 &&
                this.ref_block_num !== 0 &&
                this.ref_block_prefix !== 0
            ) {
                _finalize();
                resolve();
            } else {
                resolve(
                    Apis.instance()
                        .db_api()
                        .exec("get_objects", [["2.1.0"]])
                        .then((r) => {
                            head_block_time_string = r[0].time;
                            if (this.expiration === 0)
                                this.expiration =
                                    base_expiration_sec() +
                                    ChainConfig.expire_in_secs;
                            if (
                                this.ref_block_num === 0 &&
                                this.ref_block_prefix === 0
                            ) {
                                this.ref_block_num =
                                    r[0].head_block_number & 0xffff;
                                this.ref_block_prefix = Buffer.from(
                                    r[0].head_block_id,
                                    "hex"
                                ).readUInt32LE(4);
                            }
                            _finalize();
                        })
                );
            }
        });
    }

    /** @return {string} hex transaction ID */
    id() {
        if (!this.tr_buffer) {
            throw new Error("not finalized");
        }
        return hash.sha256(this.tr_buffer).toString("hex").substring(0, 40);
    }

    /**
        Typically one will use {@link this.add_type_operation} instead.
        @arg {array} operation - [operation_id, operation]
    */
    add_operation(operation) {
        if (this.tr_buffer) {
            throw new Error(ErrorMessages.ALREADY_FINALIZED);
        }
        assert(operation, "operation");
        if (!Array.isArray(operation)) {
            throw new Error("Expecting array [operation_id, operation]");
        }
        this.operations.push(operation);
        return;
    }

    get_type_operation(name, operation) {
        if (this.tr_buffer) {
            throw new Error(ErrorMessages.ALREADY_FINALIZED);
        }
        assert(name, "name");
        assert(operation, "operation");
        var _type = ops[name];
        assert(_type, `Unknown operation ${name}`);
        var operation_id = ChainTypes.operations[_type.operation_name];
        if (operation_id === undefined) {
            throw new Error(`unknown operation: ${_type.operation_name}`);
        }
        if (!operation.fee) {
            operation.fee = {amount: 0, asset_id: 0};
        }
        if (name === "proposal_create") {
            /*
             * Proposals involving the committee account require a review
             * period to be set, look for them here
             */
            let requiresReview = false,
                extraReview = 0;
            operation.proposed_ops.forEach((op) => {
                const COMMITTE_ACCOUNT = 0;
                let key;

                switch (op.op[0]) {
                    case 0: // transfer
                        key = "from";
                        break;

                    case 6: //account_update
                    case 17: // asset_settle
                        key = "account";
                        break;

                    case 10: // asset_create
                    case 11: // asset_update
                    case 12: // asset_update_bitasset
                    case 13: // asset_update_feed_producers
                    case 14: // asset_issue
                    case 18: // asset_global_settle
                    case 43: // asset_claim_fees
                        key = "issuer";
                        break;

                    case 15: // asset_reserve
                        key = "payer";
                        break;

                    case 16: // asset_fund_fee_pool
                        key = "from_account";
                        break;

                    case 22: // proposal_create
                    case 23: // proposal_update
                    case 24: // proposal_delete
                        key = "fee_paying_account";
                        break;

                    case 31: // committee_member_update_global_parameters
                        requiresReview = true;
                        extraReview = 60 * 60 * 24 * 13; // Make the review period 2 weeks total
                        break;
                }
                if (key in op.op[1] && op.op[1][key] === COMMITTE_ACCOUNT) {
                    requiresReview = true;
                }
            });
            operation.expiration_time ||
                (operation.expiration_time =
                    base_expiration_sec() +
                    ChainConfig.expire_in_secs_proposal);
            if (requiresReview) {
                operation.review_period_seconds =
                    extraReview +
                    Math.max(
                        committee_min_review,
                        24 * 60 * 60 || ChainConfig.review_in_secs_committee
                    );
                /*
                 * Expiration time must be at least equal to
                 * now + review_period_seconds, so we add one hour to make sure
                 */
                operation.expiration_time += 60 * 60 + extraReview;
            }
        }
        var operation_instance = _type.fromObject(operation);
        return [operation_id, operation_instance];
    }

    /* optional: fetch the current head block */

    update_head_block() {
        return Promise.all([
            Apis.instance()
                .db_api()
                .exec("get_objects", [["2.0.0"]]),
            Apis.instance()
                .db_api()
                .exec("get_objects", [["2.1.0"]]),
        ]).then(function (res) {
            let [g, r] = res;
            head_block_time_string = r[0].time;
            committee_min_review =
                g[0].parameters.committee_proposal_review_period;
        });
    }

    /** optional: there is a deafult expiration */
    set_expire_seconds(sec) {
        if (this.tr_buffer) {
            throw new Error(ErrorMessages.ALREADY_FINALIZED);
        }
        return (this.expiration = base_expiration_sec() + sec);
    }

    /* Wraps this transaction in a proposal_create transaction */
    propose(proposal_create_options) {
        if (this.tr_buffer) {
            throw new Error(ErrorMessages.ALREADY_FINALIZED);
        }
        if (!this.operations.length) {
            throw new Error("add operation first");
        }

        assert(proposal_create_options, "proposal_create_options");
        assert(
            proposal_create_options.fee_paying_account,
            "proposal_create_options.fee_paying_account"
        );

        let proposed_ops = this.operations.map((op) => {
            return {op: op};
        });

        this.operations = [];
        this.signatures = [];
        this.signer_private_keys = [];
        proposal_create_options.proposed_ops = proposed_ops;
        this.add_type_operation("proposal_create", proposal_create_options);
        return this;
    }

    has_proposed_operation() {
        let hasProposed = false;
        for (var i = 0; i < this.operations.length; i++) {
            if ("proposed_ops" in this.operations[i][1]) {
                hasProposed = true;
                break;
            }
        }

        return hasProposed;
    }

    /** optional: the fees can be obtained from the witness node */
    set_required_fees(asset_id, removeDuplicates) {
        if (this.tr_buffer) {
            throw new Error(ErrorMessages.ALREADY_FINALIZED);
        }
        if (!this.operations.length) {
            throw new Error("add operations first");
        }

        function isProposal(op) {
            return op[0] === 22;
        }

        let operations = [];
        let proposed_ops = [];
        let feeAssets = [];
        let proposalFeeAssets = [];
        let potentialDuplicates = {};
        function getDuplicateOriginalIndex(op, index) {
            let key = getOperationKey(op);
            let duplicate = potentialDuplicates[key];
            if (!!duplicate) {
                if (duplicate.original === index) return index;
                else if (duplicate.duplicates.indexOf(index) !== -1) {
                    return duplicate.original;
                }
            }
        }
        function getOperationKey(op) {
            let key = null;
            switch (op[0]) {
                case 0: // transfer
                    let memoDummy = new Array(
                        op[1].memo.message.length + 1
                    ).join("a");
                    key = `${op[0]}_${op[1].amount.asset_id}_${memoDummy}`;
                    break;
                default:
            }
            return key;
        }
        for (let i = 0, op; i < this.operations.length; i++) {
            op = this.operations[i];
            let opObject = ops.operation.toObject(op);
            let isDuplicate = false;
            if (removeDuplicates) {
                let key = getOperationKey(opObject);
                if (key) {
                    if (!potentialDuplicates[key])
                        potentialDuplicates[key] = {
                            original: i,
                            duplicates: [],
                        };
                    else {
                        potentialDuplicates[key].duplicates.push(i);
                        isDuplicate = true;
                    }
                }
            }
            /*
             * If the operation creates a proposal, we should check the fee pool
             * of the suggested proposal fee assets to prevent users from creating
             * proposals that will most likely fail due to empty fee pools
             */
            if (isProposal(op)) {
                op[1].proposed_ops.forEach((proposal) => {
                    proposed_ops.push(proposal);
                    const _feeID = proposal.op[1].fee.asset_id;
                    if (proposalFeeAssets.indexOf(_feeID) === -1) {
                        const formattedFeeID = _feeID.includes("1.3.")
                            ? _feeID
                            : `1.3.${_feeID}`;
                        proposalFeeAssets.push(formattedFeeID);
                    }
                });
            }
            if (!isDuplicate) {
                operations.push(opObject);
                if (feeAssets.indexOf(operations[i][1].fee.asset_id) === -1)
                    feeAssets.push(operations[i][1].fee.asset_id);
            }
        }

        if (!asset_id) {
            let op1_fee = operations[0][1].fee;
            if (op1_fee && op1_fee.asset_id !== null) {
                asset_id = op1_fee.asset_id;
            } else {
                asset_id = "1.3.0";
            }
        }

        /*
         * Add the proposal fee asset ids to feeAssets here to fetch their
         * fees and dynamic objects
         */
        if (proposalFeeAssets.length) {
            proposalFeeAssets.forEach((id) => {
                if (feeAssets.indexOf(id) === -1) feeAssets.push(id);
            });
        }
        let promises = [];
        promises.push(
            Promise.all(
                feeAssets.map((id) => {
                    return Apis.instance()
                        .db_api()
                        .exec("get_required_fees", [operations, id]);
                })
            ).catch((err) => {
                console.error("get_required_fees API error: ", err.message);
            })
        );

        if (feeAssets.length > 1 || feeAssets[0] !== "1.3.0") {
            /*
             * If we're paying with any assets other than CORE, we need to fetch
             * the dynamic asset object and check the fee pool of those assets.
             * The dynamic asset object id is equal to the asset id but with
             * 2.3.x instead of 1.3.x
             */
            let dynamicObjectIds = feeAssets.map((a) =>
                a.replace(/^1\./, "2.")
            );
            promises.push(
                Apis.instance()
                    .db_api()
                    .exec("get_required_fees", [operations, "1.3.0"])
            );
            promises.push(
                Apis.instance().db_api().exec("get_objects", [dynamicObjectIds])
            );
        }

        return Promise.all(promises).then((results) => {
            /*
             * allFees and coreFees are arrays containg fee amounts grouped by
             * asset and for each operation in operations
             */
            let [allFees, coreFees, dynamicObjects] = results;
            /*
             * If one of the desired fee assets has an invalid core exchange rate
             * get_required_signatures will fail and the result for all assets
             * will be undefined, if so we just default to coreFees
             */
            if (allFees === undefined) {
                allFees = coreFees;
            }
            /*
             * If the only desired fee asset is CORE, coreFees are not fetched
             * but are equal to allFees
             */
            if (!coreFees) {
                coreFees = allFees[0];
            }

            /* Create a map of fees and proposal fees by asset id */
            let feesByAsset = {};
            let proposalFeesByAsset = {};
            allFees.forEach((feeSet) => {
                let filteredFeeSet = feeSet.map((f) => {
                    if (Array.isArray(f)) {
                        // This operation includes a proposal
                        proposalFeesByAsset[f[1][0].asset_id] = f[1];
                        return f[0];
                    }
                    return f;
                });
                let currentAssetId = filteredFeeSet[0].asset_id;

                feesByAsset[currentAssetId] = filteredFeeSet;
            }, {});

            /* Create a map of fee pools by asset id*/
            let feePoolMap = !!dynamicObjects
                ? dynamicObjects.reduce((map, object) => {
                      map[object.id.replace(/^2\./, "1.")] = object;
                      return map;
                  }, {})
                : {};

            let feeMap = {};
            let proposalFeeMap = {};
            function updateFeeMap(map, asset_id, opIndex, core_fees) {
                if (!map[asset_id]) map[asset_id] = {total: 0, ops: []};
                if (map[asset_id].propIdx) map[asset_id].propIdx.push(opIndex);
                else map[asset_id].ops.push(opIndex);

                if (asset_id !== "1.3.0") {
                    map[asset_id].total += core_fees.length
                        ? core_fees[opIndex].amount
                        : core_fees.amount;
                }
                return map;
            }

            for (let i = 0; i < operations.length; i++) {
                let op = operations[i];
                let feeAssetId = op[1].fee.asset_id;

                if (isProposal(op)) {
                    feeMap = updateFeeMap(
                        feeMap,
                        feeAssetId,
                        i,
                        coreFees[i][0]
                    );

                    op[1].proposed_ops.forEach((prop, y) => {
                        let propFeeAsset = prop.op[1].fee.asset_id;
                        if (!proposalFeeMap[i]) proposalFeeMap[i] = {};
                        if (!proposalFeeMap[i][propFeeAsset])
                            proposalFeeMap[i][propFeeAsset] = {
                                total: 0,
                                ops: [i],
                                propIdx: [],
                            };

                        proposalFeeMap[i] = updateFeeMap(
                            proposalFeeMap[i],
                            propFeeAsset,
                            y,
                            coreFees[i][1]
                        );
                    });
                } else {
                    feeMap = updateFeeMap(feeMap, feeAssetId, i, coreFees[i]);
                }
            }

            /* Check fee pool balances for regular ops */
            function checkPoolBalance(feeMap) {
                if (!Object.keys(feeMap).length) return [];
                let final_fees = [];
                for (let asset in feeMap) {
                    let feePoolBalance = feePoolMap[asset]
                        ? parseInt(feePoolMap[asset].fee_pool, 10)
                        : 0;
                    /* Fee pool balance insufficient, default to core*/
                    if (feeMap[asset].total > feePoolBalance) {
                        feeMap[asset].ops.forEach((opIndex) => {
                            if (
                                coreFees[opIndex].length === 2 &&
                                "propIdx" in feeMap[asset]
                            ) {
                                /* Proposal op */
                                feeMap[asset].propIdx.forEach((prop_idx) => {
                                    final_fees[prop_idx] =
                                        coreFees[opIndex][1][prop_idx];
                                });
                            } else if (coreFees[opIndex].length === 2) {
                                final_fees[opIndex] = coreFees[opIndex][0];
                            } else {
                                final_fees[opIndex] = coreFees[opIndex];
                            }
                        });
                        /* Use the desired fee asset */
                    } else {
                        feeMap[asset].ops.forEach((opIndex) => {
                            if (
                                coreFees[opIndex].length === 2 &&
                                "propIdx" in feeMap[asset]
                            ) {
                                feeMap[asset].propIdx.forEach((prop_idx) => {
                                    final_fees[prop_idx] =
                                        proposalFeesByAsset[asset][prop_idx];
                                });
                            } else {
                                final_fees[opIndex] =
                                    feesByAsset[asset][opIndex];
                            }
                        });
                    }
                }
                return final_fees;
            }

            let finalFees = checkPoolBalance(feeMap);

            let finalProposalFees = {};
            for (let key in proposalFeeMap) {
                finalProposalFees[key] = checkPoolBalance(proposalFeeMap[key]);
            }

            let set_fee = (operation, opIndex) => {
                if (
                    !operation.fee ||
                    operation.fee.amount === 0 ||
                    (operation.fee.amount.toString &&
                        operation.fee.amount.toString() === "0") // Long
                ) {
                    if (removeDuplicates) {
                        let op = ops.operation.toObject(
                            this.operations[opIndex]
                        );
                        let originalIndex = getDuplicateOriginalIndex(
                            op,
                            opIndex
                        );
                        if (originalIndex >= 0) {
                            // it's a duplicate
                            operation.fee = finalFees[originalIndex];
                        } else {
                            operation.fee = finalFees[opIndex];
                        }
                    } else {
                        operation.fee = finalFees[opIndex];
                    }
                }
                if (operation.proposed_ops) {
                    let result = [];
                    /*
                     * Loop over proposed_ops and assign fee asset ids as
                     * determined by the fee pool balance check. If the balance
                     * is sufficient the asset_id is kept, if not it defaults to
                     * "1.3.0"
                     */
                    for (let y = 0; y < operation.proposed_ops.length; y++) {
                        operation.proposed_ops[y].op[1].fee.asset_id =
                            finalProposalFees[opIndex][y].asset_id;
                        operation.proposed_ops[y].op[1].fee.amount =
                            finalProposalFees[opIndex][y].amount;
                    }

                    return result;
                }
            };
            /* We apply the final fees the the operations */
            for (let i = 0; i < this.operations.length; i++) {
                set_fee(this.operations[i][1], i);
            }
        });
        //DEBUG console.log('... get_required_fees',operations,asset_id,flat_fees)
    }

    get_potential_signatures() {
        var tr_object = ops.signed_transaction.toObject(this);
        return Promise.all([
            Apis.instance()
                .db_api()
                .exec("get_potential_signatures", [tr_object]),
            Apis.instance()
                .db_api()
                .exec("get_potential_address_signatures", [tr_object]),
        ]).then(function (results) {
            return {pubkeys: results[0], addys: results[1]};
        });
    }

    get_required_signatures(available_keys) {
        if (!available_keys.length) {
            return Promise.resolve([]);
        }
        var tr_object = ops.signed_transaction.toObject(this);
        //DEBUG console.log('... tr_object',tr_object)
        return Apis.instance()
            .db_api()
            .exec("get_required_signatures", [tr_object, available_keys])
            .then(function (required_public_keys) {
                //DEBUG console.log('... get_required_signatures',required_public_keys)
                return required_public_keys;
            });
    }

    /**
     * Get the post-quantum (ML-DSA / SLH-DSA / ...) keys required to sign this
     * transaction. Calls the same `get_required_signatures` RPC as
     * `get_required_signatures` and splits the result into classical and PQ
     * key sets locally (no PQ-specific RPC exists yet in core).
     *
     * @param {Array} available_keys - array of available PQ public keys
     * @returns {Promise<{classical: Array, pq: Array}>}
     */
    getRequiredSignaturesPq(available_keys) {
        return this.get_required_signatures(available_keys).then(function (
            required_public_keys
        ) {
            var classical = [];
            var pq = [];
            required_public_keys.forEach(function (key) {
                if (typeof key === "string" && key.startsWith("BTS")) {
                    // PQ keys use BTSMLD, BTSMLD65, BTSLHS, BTSCOM, BTSKEM prefixes.
                    if (
                        key.startsWith("BTSMLD") ||
                        key.startsWith("BTSLHS") ||
                        key.startsWith("BTSCOM") ||
                        key.startsWith("BTSKEM")
                    ) {
                        pq.push(key);
                    } else {
                        classical.push(key);
                    }
                } else {
                    classical.push(key);
                }
            });
            return {classical: classical, pq: pq};
        });
    }

    /** Spec v2.0 spelling of getRequiredSignaturesPq. */
    getRequiredSignaturesPQ(available_keys) {
        return this.getRequiredSignaturesPq(available_keys);
    }

    /** Python-style alias for parities in docs and scripts. */
    get_required_signatures_pq(available_keys) {
        return this.getRequiredSignaturesPq(available_keys);
    }

    /**
     * PQ-aware potential signatures (Spec v2.0 Section 13.1).
     *
     * Calls the real core RPC `get_potential_signatures_pq` (database_api,
     * reflected at graphene/app/include/graphene/app/database_api.hpp:1316 /
     * :1709) with the serialized transaction. Core returns every PQ public key
     * that could possibly sign the transaction. PQ keys have no classical
     * address, so `addys` is always empty.
     *
     * This intentionally does NOT delegate to the legacy
     * `get_potential_signatures` RPC, which would return classical-only
     * candidates and mislead callers about what can sign a PQ account (fail
     * loudly, mirroring signTransactionHybrid's no-silent-classical-fallback
     * rule).
     *
     * @returns {Promise<{pubkeys: Array, addys: Array}>}
     */
    getPotentialSignaturesPQ() {
        var tr_object = ops.signed_transaction.toObject(this);
        return Apis.instance()
            .db_api()
            .exec("get_potential_signatures_pq", [tr_object])
            .then(function (result) {
                return {pubkeys: result, addys: []};
            });
    }

    /** Python-style alias for getPotentialSignaturesPQ. */
    get_potential_signatures_pq() {
        return this.getPotentialSignaturesPQ();
    }

    /**
     * Verify that ``keys`` satisfy an account's active authority, accepting
     * both legacy secp256k1 keys and PQ keys (Spec v2.0 Section 13.1).
     *
     * Classical-only key sets delegate to the core RPC
     * `verify_account_authority`. When any PQ key is present the check runs in
     * JavaScript against the account's `active` authority, because core's RPC
     * takes `public_key_type` only. Account authorities and address
     * authorities are not resolved; the check is key-weight only.
     *
     * @param {string} account - account name or id
     * @param {Array} keys - PublicKeyVariant, base58 string, [tag, data], or
     *   legacy PublicKey / base58 string
     * @returns {Promise<boolean>}
     */
    verifyAccountAuthority(account, keys) {
        const keyList = keys || [];
        if (!account) {
            return Promise.resolve(false);
        }
        const hasPqKey =
            Array.isArray(keyList) &&
            keyList.some(
                (key) =>
                    key instanceof PublicKeyVariant ||
                    (Array.isArray(key) && typeof key[0] === "number") ||
                    (key &&
                        typeof key === "object" &&
                        (key.type !== undefined ||
                            typeof key.toKemString === "function"))
            );
        if (!hasPqKey) {
            return Apis.instance()
                .db_api()
                .exec("verify_account_authority", [account, keyList])
                .then((result) => !!result);
        }
        return Apis.instance()
            .db_api()
            .exec("get_accounts", [[account]])
            .then((accounts) => {
                if (!accounts || accounts.length === 0) return false;
                return evaluateAuthority(accounts[0].active, keyList).satisfied;
            });
    }

    /** Python-style alias for verifyAccountAuthority. */
    verify_account_authority(account, keys) {
        return this.verifyAccountAuthority(account, keys);
    }

    /**
     * Add a `witness_create` operation that carries a PQ block signing key
     * (Spec v2.0 Section 13.1).
     *
     * Core appends `new_pq_signing_key` (a gated optional PQ key) to the
     * operation. The checked-in serializer does not declare that field yet, so
     * this method throws instead of silently dropping the key. Regenerate
     * `lib/serializer/src/operations.js` from core's js_operation_serializer,
     * then the method adds the operation.
     *
     * @param {string} witnessAccount - account name or id
     * @param {string} url - witness URL, shorter than 127 bytes
     * @param {object} options - {block_signing_key, pq_signing_key, fee?}
     */
    create_witness_pq(witnessAccount, url, options = {}) {
        if (this.tr_buffer) {
            throw new Error(ErrorMessages.ALREADY_FINALIZED);
        }
        const operation = buildCreateWitnessPq(witnessAccount, url, options);
        this._addPqWitnessOperation(
            "witness_create",
            ChainTypes.operations.witness_create,
            operation
        );
    }

    /** Snake_case alias for create_witness_pq. */
    create_witness_pq_operation(witnessAccount, url, options = {}) {
        return this.create_witness_pq(witnessAccount, url, options);
    }

    /**
     * Add a `witness_update` operation that carries a PQ block signing key.
     *
     * See create_witness_pq for the serializer requirement.
     *
     * @param {string} witness - witness object id (1.6.x)
     * @param {string} witnessAccount - account name or id
     * @param {object} options - {new_url?, new_signing_key?, pq_signing_key,
     *   fee?}
     */
    update_witness_pq(witness, witnessAccount, options = {}) {
        if (this.tr_buffer) {
            throw new Error(ErrorMessages.ALREADY_FINALIZED);
        }
        const operation = buildUpdateWitnessPq(
            witness,
            witnessAccount,
            options
        );
        this._addPqWitnessOperation(
            "witness_update",
            ChainTypes.operations.witness_update,
            operation
        );
    }

    /** Snake_case alias for update_witness_pq. */
    update_witness_pq_operation(witness, witnessAccount, options = {}) {
        return this.update_witness_pq(witness, witnessAccount, options);
    }

    _addPqWitnessOperation(name, operationId, operation) {
        const type = ops[name];
        assert(type, name + " operation not registered");
        assert(operationId !== undefined, "unknown operation: " + name);
        if (!supportsPqSigningKey(type)) {
            throw new PqWitnessError(
                name +
                    " serializer has no new_pq_signing_key field; regenerate lib/serializer/src/operations.js from core programs/js_operation_serializer before adding a PQ witness key"
            );
        }
        this.add_operation([operationId, type.fromObject(operation)]);
    }

    /**
     * Add a key_transfer operation (op 81) to pay an asset to a PQ key hash.
     *
     * @param {string} from - sender account id or name
     * @param {string} bts1addr - bts1 bech32m address (20-byte PQ key hash)
     * @param {string|number} amount - amount in the asset's smallest unit
     * @param {string} asset - asset id or symbol (e.g. "1.3.0" or "CORE")
     * @param {object} [memo] - optional memo object from buildKeyTransferMemo
     */
    create_key_transfer(from, bts1addr, amount, asset, memo = null) {
        if (this.tr_buffer) {
            throw new Error(ErrorMessages.ALREADY_FINALIZED);
        }
        const operation = buildTransferToKey(from, bts1addr, amount, asset, memo);
        const type = ops.key_transfer;
        assert(type, "key_transfer operation not registered");
        this.add_operation([
            ChainTypes.operations.key_transfer,
            type.fromObject(operation),
        ]);
    }

    /** Snake_case alias for create_key_transfer. */
    create_key_transfer_operation(from, bts1addr, amount, asset, memo = null) {
        return this.create_key_transfer(from, bts1addr, amount, asset, memo);
    }

    /**
     * Add a key_claim operation (op 82) to sweep key balances into an account.
     *
     * @param {string} depositAccount - account id or name to receive the balances
     * @param {string|Array} balanceOwnerKey - PQ public key (BTSMLD base58 string
     *   or [tag, data] pair) that authorizes the claim
     * @param {Array<string>} balancesToClaim - key balance ids to claim
     */
    create_key_claim(depositAccount, balanceOwnerKey, balancesToClaim) {
        if (this.tr_buffer) {
            throw new Error(ErrorMessages.ALREADY_FINALIZED);
        }
        const operation = buildClaimKeyBalances(
            depositAccount,
            balanceOwnerKey,
            balancesToClaim
        );
        const type = ops.key_claim;
        assert(type, "key_claim operation not registered");
        this.add_operation([
            ChainTypes.operations.key_claim,
            type.fromObject(operation),
        ]);
    }

    /** Snake_case alias for create_key_claim. */
    create_key_claim_operation(depositAccount, balanceOwnerKey, balancesToClaim) {
        return this.create_key_claim(depositAccount, balanceOwnerKey, balancesToClaim);
    }

    /**
     * Add a key_account_create operation (op 83) to register a PQ-bound account.
     *
     * @param {string} name - account name to register
     * @param {string|Array} key - PQ public key (BTSMLD base58 string or [tag, data])
     * @param {string|null} feePayingAccount - optional account id paying the fee
     */
    create_key_account(name, key, feePayingAccount = null) {
        if (this.tr_buffer) {
            throw new Error(ErrorMessages.ALREADY_FINALIZED);
        }
        const operation = buildKeyAccountCreate(name, key, feePayingAccount);
        const type = ops.key_account_create;
        assert(type, "key_account_create operation not registered");
        this.add_operation([
            ChainTypes.operations.key_account_create,
            type.fromObject(operation),
        ]);
    }

    /** Snake_case alias for create_key_account. */
    create_key_account_operation(name, key, feePayingAccount = null) {
        return this.create_key_account(name, key, feePayingAccount);
    }

    /**
     * Add a key_to_key_transfer operation (op 91) to pay an asset from one PQ
     * key hash to another, authorized by the sender's PQ key.
     *
     * @param {PublicKeyVariant|string|Array} fromKey - sender PQ public key
     *   (PublicKeyVariant, BTSMLD base58 string, or [tag, data] pair). The
     *   ``from`` field is derived from the key as SHA-384(0x00 || data)[0:20].
     * @param {string|Buffer} toKeyHash - recipient key hash: bts1 bech32m
     *   address or a raw 20-byte Buffer
     * @param {string|number} amount - amount in the asset's smallest unit
     * @param {string} asset - asset id or symbol (e.g. "1.3.0" or "CORE")
     * @param {string|number} fromNonce - sender nonce (uint64)
     */
    create_key_to_key_transfer(fromKey, toKeyHash, amount, asset, fromNonce) {
        if (this.tr_buffer) {
            throw new Error(ErrorMessages.ALREADY_FINALIZED);
        }
        const operation = buildKeyToKeyTransfer(
            fromKey,
            toKeyHash,
            amount,
            asset,
            fromNonce
        );
        const type = ops.key_to_key_transfer;
        assert(type, "key_to_key_transfer operation not registered");
        this.add_operation([
            ChainTypes.operations.key_to_key_transfer,
            type.fromObject(operation),
        ]);
    }

    /** Snake_case alias for create_key_to_key_transfer. */
    create_key_to_key_transfer_operation(
        fromKey,
        toKeyHash,
        amount,
        asset,
        fromNonce
    ) {
        return this.create_key_to_key_transfer(
            fromKey,
            toKeyHash,
            amount,
            asset,
            fromNonce
        );
    }

    /**
     * Add a key_to_blind_transfer operation (op 92) to pay an asset from a PQ
     * key to blinded outputs, authorized by the sender's PQ key.
     *
     * @param {PublicKeyVariant|string|Array} fromKey - sender PQ public key
     * @param {string|number} amount - amount in the asset's smallest unit
     * @param {string} asset - asset id or symbol
     * @param {Buffer|string} blindingFactor - 32-byte blinding factor
     * @param {Array} outputs - array of stealth_blind_output objects
     * @param {string|number} fromNonce - sender nonce (uint64)
     */
    create_key_to_blind_transfer(
        fromKey,
        amount,
        asset,
        blindingFactor,
        outputs,
        fromNonce
    ) {
        if (this.tr_buffer) {
            throw new Error(ErrorMessages.ALREADY_FINALIZED);
        }
        const operation = buildKeyToBlindTransfer(
            fromKey,
            amount,
            asset,
            blindingFactor,
            outputs,
            fromNonce
        );
        const type = ops.key_to_blind_transfer;
        assert(type, "key_to_blind_transfer operation not registered");
        this.add_operation([
            ChainTypes.operations.key_to_blind_transfer,
            type.fromObject(operation),
        ]);
    }

    /** Snake_case alias for create_key_to_blind_transfer. */
    create_key_to_blind_transfer_operation(
        fromKey,
        amount,
        asset,
        blindingFactor,
        outputs,
        fromNonce
    ) {
        return this.create_key_to_blind_transfer(
            fromKey,
            amount,
            asset,
            blindingFactor,
            outputs,
            fromNonce
        );
    }

    /**
     * Add a blind_to_key_transfer operation (op 93) to sweep blinded inputs to
     * a PQ key hash. This operation has NO signature field; authorization is
     * via recovery proofs / conservation kernel instead of ML-DSA signing, so
     * signPqSidechainOperations deliberately skips it.
     *
     * @param {Array} inputs - array of stealth_spend_input objects
     * @param {PublicKeyVariant|string|Array} toKey - recipient PQ public key
     * @param {string|Buffer} toKeyHash - recipient key hash: bts1 bech32m
     *   address or a raw 20-byte Buffer
     * @param {string|number} amount - amount in the asset's smallest unit
     * @param {Buffer|string} excess - 32-byte excess value
     * @param {string|number} toNonce - recipient nonce (uint64)
     */
    create_blind_to_key_transfer(
        inputs,
        toKey,
        toKeyHash,
        amount,
        excess,
        toNonce
    ) {
        if (this.tr_buffer) {
            throw new Error(ErrorMessages.ALREADY_FINALIZED);
        }
        const operation = buildBlindToKeyTransfer(
            inputs,
            toKey,
            toKeyHash,
            amount,
            excess,
            toNonce
        );
        const type = ops.blind_to_key_transfer;
        assert(type, "blind_to_key_transfer operation not registered");
        this.add_operation([
            ChainTypes.operations.blind_to_key_transfer,
            type.fromObject(operation),
        ]);
    }

    /** Snake_case alias for create_blind_to_key_transfer. */
    create_blind_to_key_transfer_operation(
        inputs,
        toKey,
        toKeyHash,
        amount,
        excess,
        toNonce
    ) {
        return this.create_blind_to_key_transfer(
            inputs,
            toKey,
            toKeyHash,
            amount,
            excess,
            toNonce
        );
    }

    /**
     * Add a key_to_account_transfer operation (op 94) to pay an asset from a
     * PQ key hash to a legacy account, authorized by the sender's PQ key.
     *
     * @param {PublicKeyVariant|string|Array} fromKey - sender PQ public key
     *   (PublicKeyVariant, BTSMLD base58 string, or [tag, data] pair)
     * @param {string} toAccount - recipient account id (1.2.x)
     * @param {string|number} amount - amount in the asset's smallest unit
     * @param {string} asset - asset id or symbol
     * @param {string|number} fromNonce - sender nonce (uint64)
     */
    create_key_to_account_transfer(fromKey, toAccount, amount, asset, fromNonce) {
        if (this.tr_buffer) {
            throw new Error(ErrorMessages.ALREADY_FINALIZED);
        }
        const operation = buildKeyToAccountTransfer(
            fromKey,
            toAccount,
            amount,
            asset,
            fromNonce
        );
        const type = ops.key_to_account_transfer;
        assert(type, "key_to_account_transfer operation not registered");
        this.add_operation([
            ChainTypes.operations.key_to_account_transfer,
            type.fromObject(operation),
        ]);
    }

    /** Snake_case alias for create_key_to_account_transfer. */
    create_key_to_account_transfer_operation(
        fromKey,
        toAccount,
        amount,
        asset,
        fromNonce
    ) {
        return this.create_key_to_account_transfer(
            fromKey,
            toAccount,
            amount,
            asset,
            fromNonce
        );
    }

    add_signer(
        private_key,
        public_key = private_key.toPublicKey(),
        pqKeyMaterial = null
    ) {
        assert(private_key.d, "required PrivateKey object");

        if (this.signed) {
            throw new Error("already signed");
        }
        if (public_key instanceof PublicKeyVariant) {
            // Post-quantum signer: record the variant key intent together
            // with the ML-DSA secret key and key ref so sign() can emit a
            // tag-3 hybrid envelope via signTransactionHybrid instead of a
            // silent classical 65-byte fallback signature.
            this.signer_private_keys.push([
                private_key,
                public_key,
                pqKeyMaterial || null,
            ]);
            return;
        }
        if (!public_key.Q) {
            public_key = PublicKey.fromPublicKeyString(public_key);
        }
        // prevent duplicates
        let spHex = private_key.toHex();
        for (let sp of this.signer_private_keys) {
            if (sp[0].toHex() === spHex) return;
        }
        this.signer_private_keys.push([private_key, public_key]);
    }

    /**
     * Attach a post-quantum (ML-DSA / SLH-DSA / ...) signature to this
     * transaction. Stored separately from the legacy `signatures` array
     * because signed_transaction.signatures is still
     * array(bytes(65)) until WP-C2 regenerates it as varbytes (AX-J1).
     *
     * @param {SignatureVariant} signature - PQ signature to attach
     */
    add_pq_signature(signature) {
        if (!(signature instanceof SignatureVariant)) {
            throw new Error("add_pq_signature requires a SignatureVariant");
        }
        if (this.signed) {
            throw new Error("already signed");
        }
        this.pq_signatures.push(signature);
        return;
    }

    /**
     * Collect a PQ key auth for later inclusion in an authority object.
     * Use {@link buildPqKeyAuths} from `pq-authority` to convert collected
     * keys into `[[tag, data], weight]` entries for `pq_key_auths`.
     *
     * @param {PublicKeyVariant} key - PQ public key (ML-DSA-87, SLH-DSA, etc.)
     * @param {number} weight - key weight
     */
    addPqKeyAuth(key, weight) {
        if (!(key instanceof PublicKeyVariant)) {
            throw new Error("addPqKeyAuth requires a PublicKeyVariant");
        }
        if (typeof weight !== "number" || weight < 0) {
            throw new Error(
                "addPqKeyAuth: weight must be a non-negative number"
            );
        }
        this._pq_key_auths = this._pq_key_auths || [];
        this._pq_key_auths.push([key, weight]);
        return;
    }

    /** Return collected PQ key auths as [[PublicKeyVariant, weight], ...]. */
    getPqKeyAuths() {
        return this._pq_key_auths || [];
    }

    /**
     * Build and add an account_migrate_pq operation (BSIP-137 / WP-C2).
     * Migrates an account's authority to post-quantum keys.
     *
     * @param {string} account - account id or name (1.2.x)
     * @param {object} options - {owner, active, new_memo_key, fee?}
     *   owner / active: authority objects ({weight_threshold, account_auths,
     *   key_auths, address_auths, pq_key_auths}) or null to leave unchanged.
     *   new_memo_key: a PublicKeyVariant (or [tag, data]) or null.
     *   migrate_address_auths / address_keys: optional address-key migration.
     */
    add_account_migrate_pq_operation(account, options = {}) {
        if (this.tr_buffer) {
            throw new Error(ErrorMessages.ALREADY_FINALIZED);
        }
        assert(account, "account");
        var _type = ops.account_migrate_pq;
        assert(_type, "account_migrate_pq operation not registered");
        var operation_id = ChainTypes.operations.account_migrate_pq;
        assert(
            operation_id !== undefined,
            "unknown operation: account_migrate_pq"
        );

        var new_memo_key = options.new_memo_key;
        if (new_memo_key) {
            const v = PublicKeyVariant.fromObject(new_memo_key);
            // PublicKeyVariant stores ML-KEM memo keys with sentinel tag 0xff,
            // while core's pq_kem_key_type wire tag is 0.
            new_memo_key = [v.type === 0xff ? 0 : v.type, v.data];
        }
        var operation = {
            fee: options.fee || {amount: 0, asset_id: 0},
            account: account,
            owner: options.owner || undefined,
            active: options.active || undefined,
            new_memo_key: new_memo_key || undefined,
            migrate_address_auths: options.migrate_address_auths || false,
            // array(pair(public_key, uint16)); entries are [[publicKey, weight]]
            address_keys: options.address_keys || [],
        };
        var operation_instance = _type.fromObject(operation);
        this.add_operation([operation_id, operation_instance]);
        return;
    }

    /**
     * Sign this transaction.
     *
     * Classical signers (secp256k1 PublicKey) produce a 65-byte compact
     * signature pushed to `this.signatures` via `Signature.signBuffer`.
     * Post-quantum signers (PublicKeyVariant) require `pqKeyMaterial`
     * (passed to `add_signer`) and produce a tag-3 hybrid envelope
     * [65B classical compact][4627B ML-DSA-87] = 4692 bytes pushed to
     * `this.pq_signatures` via `signTransactionHybrid`. No classical 65-byte
     * fallback is pushed for a PQ key.
     *
     * @param {string} chain_id - 32-byte chain id as hex
     * @return {Promise<void>}
     * @throws {Error} if not finalized, already signed, no signers, or a PQ
     *   signer lacks pqKeyMaterial.
     */
    async sign(chain_id = Apis.instance().chain_id) {
        if (!this.tr_buffer) {
            throw new Error("not finalized");
        }
        if (this.signed) {
            throw new Error("already signed");
        }
        // PQ-only signing: allow transactions signed solely via add_pq_signature.
        if (!this.signer_private_keys.length && !this.pq_signatures.length) {
            throw new Error(
                "Transaction was not signed. Do you have a private key? [no_signers]"
            );
        }
        var end = this.signer_private_keys.length;
        for (var i = 0; 0 < end ? i < end : i > end; 0 < end ? i++ : i++) {
            const entry = this.signer_private_keys[i];
            const private_key = entry[0];
            const public_key = entry[1];
            const pqKeyMaterial = entry[2];
            if (public_key instanceof PublicKeyVariant) {
                // Post-quantum signer: emit a tag-3 hybrid envelope into
                // pq_signatures. No classical 65-byte fallback for this key.
                if (!pqKeyMaterial) {
                    throw new Error(
                        "PQ signer requires pqPrivateKey/pqKeyRef; pass pqKeyMaterial to add_signer"
                    );
                }
                await signTransactionHybrid(this, {
                    classicalPrivateKey: private_key,
                    pqPrivateKey: pqKeyMaterial.pqPrivateKey,
                    pqKeyRef: pqKeyMaterial.pqKeyRef,
                }, chain_id);
            } else {
                var sig = Signature.signBuffer(
                    Buffer.concat([Buffer.from(chain_id, "hex"), this.tr_buffer]),
                    private_key,
                    public_key
                );
                this.signatures.push(sig.toBuffer());
            }
        }
        this.signer_private_keys = [];
        this.signed = true;
        return;
    }

    serialize() {
        return ops.signed_transaction.toObject(this);
    }

    toObject() {
        return ops.signed_transaction.toObject(this);
    }

    broadcast(was_broadcast_callback) {
        if (this.tr_buffer) {
            return this._broadcast(was_broadcast_callback);
        } else {
            return this.finalize().then(() => {
                return this._broadcast(was_broadcast_callback);
            });
        }
    }

    /**
     * Get key references for PQ keys (Spec v2.0 Section 13.1).
     *
     * @param {Array} keys - array of PQ public key variants
     * @returns {Promise<Array>} array of account ID sets that reference the keys
     */
    get_key_references_pq(keys) {
        return Apis.instance()
            .db_api()
            .exec("get_key_references_pq", [keys])
            .then(function (result) {
                return result;
            });
    }

    /**
     * Verify that signatures satisfy an account's authority, accepting both
     * classical secp256k1 signatures and PQ signatures (Spec v2.0 Section 13.1).
     *
     * @param {string} account_name_or_id - account name or id
     * @param {Array} signers - array of signer key strings
     * @returns {Promise<boolean>} true if authority is satisfied
     */
    verify_account_authority_pq(account_name_or_id, signers) {
        return Apis.instance()
            .db_api()
            .exec("verify_account_authority_pq", [account_name_or_id, signers])
            .then(function (result) {
                return result;
            });
    }

    /**
     * Get PQ migration statistics (Spec v2.0 Section 13.1).
     *
     * @returns {Promise<object>} migration statistics object
     */
    get_pq_migration_stats() {
        return Apis.instance()
            .db_api()
            .exec("get_pq_migration_stats", [])
            .then(function (result) {
                return result;
            });
    }
}

/**
 * Sign a transaction with the canonical hybrid envelope (signature tag 3):
 *   wire = [65-byte secp256k1 compact signature][4627-byte ML-DSA-87 signature]
 *   total = 4692 bytes.
 *
 * The ML-DSA-87 leg signs the canonical hybrid leg digest, which binds the
 * classical signature bytes into the PQ digest (cross-leg binding, BLOCKER-3).
 * This matches C++ `pq_signature_store::hybrid_leg_digest()`:
 *   SHA-384("BTS-PQ-HYBRID/v1" || chain_id(32) || tx_digest(32) ||
 *           classical_sig(N) || key_ref(32)), full 48 bytes.
 *
 * @param {object} transaction - finalized transaction builder (duck-typed:
 *   must expose tr_buffer, signed, signer_private_keys, add_pq_signature)
 * @param {object} wallet - signing keys:
 *   { classicalPrivateKey?: PrivateKey,   // secp256k1 key; falls back to the
 *                                          // first registered signer when omitted
 *     pqPrivateKey: Buffer,               // ML-DSA-87 secret key (REQUIRED)
 *     pqKeyRef: Buffer }                  // 32-byte key ref (REQUIRED)
 * @param {string} chainId - 32-byte chain id as hex
 * @return {Promise<SignatureVariant>} the tag-3 hybrid signature variant
 * @throws {Error} if already signed, not finalized, missing keys, or PQ
 *   signing is disabled by the policy tier. No silent classical fallback for
 *   PQ keys: a missing PQ signing key throws instead of signing classical-only.
 */
export async function signTransactionHybrid(transaction, wallet, chainId) {
    if (!transaction || typeof transaction.add_pq_signature !== "function") {
        throw new Error(
            "signTransactionHybrid: transaction must expose add_pq_signature"
        );
    }
    if (transaction.signed) {
        throw new Error("signTransactionHybrid: already signed");
    }
    if (!transaction.tr_buffer) {
        throw new Error("signTransactionHybrid: not finalized");
    }
    if (
        !wallet ||
        !Buffer.isBuffer(wallet.pqPrivateKey) ||
        !Buffer.isBuffer(wallet.pqKeyRef)
    ) {
        throw new Error(
            "signTransactionHybrid: wallet must provide pqPrivateKey and pqKeyRef " +
                "(32-byte key ref). No silent classical fallback for PQ keys."
        );
    }
    if (wallet.pqKeyRef.length !== 32) {
        throw new Error(
            `signTransactionHybrid: pqKeyRef must be 32 bytes, got ${wallet.pqKeyRef.length}`
        );
    }

    const chainIdBytes = Buffer.from(chainId, "hex");
    if (chainIdBytes.length !== 32) {
        throw new Error(
            "signTransactionHybrid: chain_id must be 32 bytes (hex)"
        );
    }

    // Classical signer: explicit key overrides the first registered signer.
    let classicalKey = wallet.classicalPrivateKey;
    if (!classicalKey) {
        if (!transaction.signer_private_keys.length) {
            throw new Error(
                "signTransactionHybrid: no classical secp256k1 signer registered " +
                    "(add a signer via add_signer or pass wallet.classicalPrivateKey)"
            );
        }
        classicalKey = transaction.signer_private_keys[0][0];
    }
    if (!classicalKey || typeof classicalKey.toBuffer !== "function") {
        throw new Error(
            "signTransactionHybrid: classicalPrivateKey must be a PrivateKey"
        );
    }

    // 1. Classical secp256k1 compact signature (65 bytes) over the tx digest.
    //    Matches C++ sig_digest(chain_id) = SHA-256(chain_id || packed tx),
    //    which is what Signature.signBuffer hashes internally.
    const signingPreimage = Buffer.concat([
        chainIdBytes,
        transaction.tr_buffer,
    ]);
    const classicalSigBytes = Signature.signBuffer(
        signingPreimage,
        classicalKey
    ).toBuffer();
    if (classicalSigBytes.length !== 65) {
        throw new Error(
            `signTransactionHybrid: classical signature must be 65 bytes, got ${classicalSigBytes.length}`
        );
    }

    // 2. tx_digest = SHA-256(chain_id || tx) = sig_digest(chain_id) (32 bytes).
    const txDigest = hash.sha256(signingPreimage);

    // 3. Hybrid leg digest binding the classical signature bytes (48 bytes).
    const legDigest = pq.hybridLegDigest(
        chainId,
        txDigest.toString("hex"),
        classicalSigBytes,
        wallet.pqKeyRef
    );
    if (legDigest.length !== 48) {
        throw new Error(
            `signTransactionHybrid: hybrid leg digest must be 48 bytes, got ${legDigest.length}`
        );
    }

    // 4. ML-DSA-87 signature over the 48-byte hybrid leg digest.
    //    Throws if PQ signing is disabled by the policy tier (fail loud).
    const mldsaSig = await pq.mldsa87Sign(wallet.pqPrivateKey, legDigest);
    if (mldsaSig.length !== 4627) {
        throw new Error(
            `signTransactionHybrid: ML-DSA-87 signature must be 4627 bytes, got ${mldsaSig.length}`
        );
    }

    // 5. Tag-3 hybrid envelope: [65B classical][4627B PQ] = 4692 bytes.
    const hybridSig = Buffer.concat([classicalSigBytes, mldsaSig]);
    const variant = new SignatureVariant(
        SIG_TYPE_HYBRID,
        wallet.pqKeyRef,
        hybridSig
    );
    transaction.add_pq_signature(variant);

    // Sign each PQ sidechain operation (ops 91, 92, 94) with ML-DSA-87 over
    // its operation-specific canonical message, matching C++ core consensus.
    // fee.asset_id is bound in the signed message, preventing cross-asset
    // fee tampering (B-2 remediation).
    await signPqSidechainOperations(transaction, wallet);

    return variant;
}

var base_expiration_sec = () => {
    var head_block_sec = Math.ceil(getHeadBlockDate().getTime() / 1000);
    var now_sec = Math.ceil(Date.now() / 1000);
    // The head block time should be updated every 3 seconds.  If it isn't
    // then help the transaction to expire (use head_block_sec)
    if (now_sec - head_block_sec > 30) {
        return head_block_sec;
    }
    // If the user's clock is very far behind, use the head block time.
    return Math.max(now_sec, head_block_sec);
};

function _broadcast(was_broadcast_callback) {
    return new Promise(async (resolve, reject) => {
        if (!this.signed) {
            await this.sign();
        }
        if (!this.tr_buffer) {
            throw new Error("not finalized");
        }
        if (!this.signatures.length && !this.pq_signatures.length) {
            throw new Error("not signed");
        }
        if (!this.operations.length) {
            throw new Error("no operations");
        }

        var tr_object = types.scoped_pq_format("current", () =>
            ops.signed_transaction.toObject(this)
        );
        // console.log('... broadcast_transaction_with_callback !!!')
        Apis.instance()
            .network_api()
            .exec("broadcast_transaction_with_callback", [
                function (res) {
                    return resolve(res);
                },
                tr_object,
            ])
            .then(function () {
                //console.log('... broadcast success, waiting for callback')
                if (was_broadcast_callback) was_broadcast_callback();
                return;
            })
            .catch((error) => {
                // console.log may be redundant for network errors, other errors could occur
                var message = error.message;
                if (!message) {
                    message = "Unknown error";
                }
                error.digest = hash.sha256(this.tr_buffer).toString("hex");
                error.transaction = this.tr_buffer.toString("hex");
                console.log(error);
                reject(new Error(message + "\n" + JSON.stringify(error)));
                return;
            });
        return;
    });
}

/**
 * Build a PQ memo envelope for a key-addressed transfer (BTS-KA-1 RK-3).
 *
 * Returns the memo_data fields required for a key_transfer operation (op 81)
 * plus the canonical flat PQ envelope. The caller adds the operation once the
 * key_transfer serializer is regenerated from core (WP-K2 scope).
 *
 * For key-addressed transfers the classical ``from``/``to`` memo fields are
 * 33 zero bytes each (spec section 5). The PQ memo key comes either from a
 * signed receive code, which this helper verifies fail-closed against the
 * target address, or from an explicit ML-KEM-1024 encapsulation key.
 *
 * The canonical envelope (``pq_ciphertext``, matching bitsharesbase/pq/memo.py
 * and lib/ecc/src/pq_memo.js::encodePQMemoRaw byte-for-byte) is:
 *
 *   version(1) || sender_ek(1568) || kem_ct(1568) || nonce(12) || ct_and_tag
 *
 * @param {string} memo - plaintext memo message
 * @param {object} options - exactly one of:
 *   {receiveCode: Buffer, targetAddress: string} - verify the code, extract ek
 *   {explicitEk: Buffer} -1568-byte ML-KEM-1024 encapsulation key
 * @returns {Promise<object>} {from, to, nonce, message, pq_ciphertext} where
 *   from/to are 33 zero-byte Buffers, nonce is 12-byte hex, message is
 *   ct_and_tag hex, pq_ciphertext is the full envelope hex.
 * @throws {Error} when verification fails or options are invalid.
 */
export async function buildKeyTransferMemo(memo, options = {}) {
    const {receiveCode, targetAddress, explicitEk} = options;
    const hasCode = receiveCode !== undefined && receiveCode !== null;
    const hasEk = explicitEk !== undefined && explicitEk !== null;
    assert(
        hasCode !== hasEk,
        "exactly one of receiveCode or explicitEk must be provided"
    );

    let recipientEk;
    if (hasCode) {
        // Sender-side verification, fail closed (spec section8.3): the code's
        // identity key must hash to the targeted bts1 address and the binding
        // signature must verify before any memo key is used.
        assert(
            typeof targetAddress === "string",
            "receiveCode requires a targetAddress string"
        );
        const result = await pqReceiveCode.verifyReceiveCode(
            receiveCode,
            targetAddress
        );
        if (!result.ok) {
            throw new Error(
                "receive code rejected: " + result.reason
            );
        }
        recipientEk = result.memoEk;
    } else {
        recipientEk = explicitEk;
    }
    assert(Buffer.isBuffer(recipientEk), "recipientEk must be a Buffer");
    assert.equal(
        recipientEk.length,
        1568,
        "recipientEk must be 1568 bytes (ML-KEM-1024 encapsulation key)"
    );

    // Canonical flat envelope: version || sender_ek || kem_ct || nonce ||
    // ct_and_tag. encodePQMemoRaw produces exactly the wire layout that
    // core stores in memo_data.pq_ciphertext.
    const envelope = await pqMemo.encodePQMemoRaw(recipientEk, memo);

    const OFF_SENDER_EK = 1;
    const OFF_KEM_CT = OFF_SENDER_EK + 1568; // 1569
    const OFF_NONCE = OFF_KEM_CT + 1568; // 3137
    const OFF_CT_AND_TAG = OFF_NONCE + 12; // 3149
    const nonce = envelope.subarray(OFF_NONCE, OFF_CT_AND_TAG);
    const ctAndTag = envelope.subarray(OFF_CT_AND_TAG);

    return {
        from: Buffer.alloc(33, 0), // classical fields zeroed for key transfers
        to: Buffer.alloc(33, 0),
        nonce: nonce.toString("hex"),
        message: ctAndTag.toString("hex"),
        pq_ciphertext: envelope.toString("hex"),
    };
}

function getHeadBlockDate() {
    return timeStringToDate(head_block_time_string);
}

function timeStringToDate(time_string) {
    if (!time_string) return new Date("1970-01-01T00:00:00.000Z");
    if (!/Z$/.test(time_string))
        //does not end in Z
        // https://github.com/cryptonomex/graphene/issues/368
        time_string = time_string + "Z";
    return new Date(time_string);
}

export default TransactionBuilder;
