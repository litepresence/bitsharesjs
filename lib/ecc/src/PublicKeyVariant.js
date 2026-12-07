import {encode, decode} from "bs58";
import {sha384, ripemd160} from "./hash";
import {ChainConfig} from "bitsharesjs-ws";
import assert from "assert";
import deepEqual from "deep-equal";
const Buffer = require("safe-buffer").Buffer;

// Stable tags mirroring fc::static_variant public_key_type (S-1/S-2).
// These tags must stay in sync with core WP-C2 (graphene::protocol).
// See docs/wp-c2-protocol-variants / BSIP-137.
const KEY_TYPE_LEGACY_SECP256K1 = 0; // 33-byte compressed secp256k1 public key
const KEY_TYPE_MLDSA_87 = 1; // 2592-byte ML-DSA-87 public key
const KEY_TYPE_MLDSA_65 = 2; // 1952-byte ML-DSA-65 public key
const KEY_TYPE_SLH_DSA = 3; // SLH-DSA public key (crypto-agility slot)
const KEY_TYPE_SHA256_COMMITMENT = 4; // 32-byte SHA-256 commitment

// Expected raw byte sizes for the fixed-size variants (used for validation).
const KEY_TYPE_SIZES = {};
KEY_TYPE_SIZES[KEY_TYPE_LEGACY_SECP256K1] = 33;
KEY_TYPE_SIZES[KEY_TYPE_MLDSA_87] = 2592;
KEY_TYPE_SIZES[KEY_TYPE_MLDSA_65] = 1952;
KEY_TYPE_SIZES[KEY_TYPE_SHA256_COMMITMENT] = 32;

// Address prefix selected by key type. Legacy (type 0) keeps the configured
// BTS/CBA prefix with a RIPEMD-160 checksum. PQ signature-key types (1-4)
// use the BTSMLD prefix with a SHA-384-truncated checksum.
const PREFIX_BY_TYPE = {};
PREFIX_BY_TYPE[KEY_TYPE_LEGACY_SECP256K1] = ChainConfig.address_prefix;
PREFIX_BY_TYPE[KEY_TYPE_MLDSA_87] = "BTSMLD";
PREFIX_BY_TYPE[KEY_TYPE_MLDSA_65] = "BTSMLD";
PREFIX_BY_TYPE[KEY_TYPE_SLH_DSA] = "BTSMLD";
PREFIX_BY_TYPE[KEY_TYPE_SHA256_COMMITMENT] = "BTSMLD";

// ML-KEM encapsulation keys are key-establishment (memo/encryption) keys, not
// account-authority key types, so they are not part of the public_key_type
// static_variant. They carry their own BTSKEM prefix with SHA-384 checksum.
const PREFIX_KEM = "BTSKEM";

function writeVarint32(value) {
    // Standard base-128 varint (little-endian groups), identical to
    // bytebuffer::writeVarint32 so the wire format matches core.
    const bytes = [];
    while (value > 0x7f) {
        bytes.push((value & 0x7f) | 0x80);
        value = value >>> 7;
    }
    bytes.push(value & 0x7f);
    return Buffer.from(bytes);
}

function readVarint32(buffer, offset) {
    // Standard base-128 varint reader, identical to bytebuffer::readVarint32.
    let result = 0;
    let shift = 0;
    let byte;
    let pos = offset;
    do {
        byte = buffer[pos];
        result |= (byte & 0x7f) << shift;
        shift += 7;
        pos += 1;
    } while (byte & 0x80);
    return {value: result, next: pos};
}

function checksumBytes(data, useSha384) {
    const digest = useSha384 ? sha384(data) : ripemd160(data);
    return digest.slice(0, 4);
}

function prefixForType(type) {
    const prefix = PREFIX_BY_TYPE[type];
    if (prefix === undefined) {
        throw new Error(`PublicKeyVariant: unknown public key type ${type}`);
    }
    return prefix;
}

/**
 * A post-quantum capable public key mirroring fc::static_variant
 * public_key_type.
 *
 * Wire format (varbytes): [varint32 type][varint32 length][raw key bytes]
 * which is byte-identical to core's static_variant serialization once WP-C2
 * regenerates the serializer (AX-J1).
 *
 * Base58 strings carry a prefix that implies the type:
 *   BTSMLD  -> ML-DSA / SLH-DSA signature key (types 1-4), SHA-384 checksum
 *   BTSKEM  -> ML-KEM encapsulation key, SHA-384 checksum
 *   legacy  -> configured BTS/CBA prefix, RIPEMD-160 checksum (type 0)
 */
class PublicKeyVariant {
    /**
     * @param {number} type - stable variant tag (0=legacy secp256k1,
     *   1=ML-DSA-87, 2=ML-DSA-65, 3=SLH-DSA, 4=SHA-256 commitment)
     * @param {Buffer} data - raw public key bytes
     */
    constructor(type, data) {
        assert.equal(typeof type, "number", "PublicKeyVariant: type must be a number");
        assert(Buffer.isBuffer(data), "PublicKeyVariant: data must be a Buffer");
        // Size is informational: KEM keys and future agility slots are
        // variable-length, so varbytes (not a fixed size) is the source of
        // truth. Do not hard-reject here.
        this.type = type;
        this.data = data;
    }

    /** Append wire format [varint32 type][varint32 length][data] to a ByteBuffer. */
    appendByteBuffer(b) {
        b.append(writeVarint32(this.type));
        b.append(writeVarint32(this.data.length));
        b.append(this.data);
        return this;
    }

    toByteBuffer() {
        const ByteBuffer = require("bytebuffer").ByteBuffer;
        const b = new ByteBuffer(
            ByteBuffer.DEFAULT_CAPACITY,
            ByteBuffer.LITTLE_ENDIAN
        );
        this.appendByteBuffer(b);
        return b.copy(0, b.offset);
    }

    toBuffer() {
        return Buffer.concat([
            writeVarint32(this.type),
            writeVarint32(this.data.length),
            this.data
        ]);
    }

    toHex() {
        return this.toBuffer().toString("hex");
    }

    /** Read wire format [varint32 type][varint32 length][data] from a Buffer. */
    static fromBuffer(buffer) {
        if (!Buffer.isBuffer(buffer)) {
            throw new Error("PublicKeyVariant.fromBuffer: expecting a Buffer");
        }
        const first = readVarint32(buffer, 0);
        const second = readVarint32(buffer, first.next);
        const data = buffer.slice(second.next, second.next + second.value);
        if (data.length !== second.value) {
            throw new Error("PublicKeyVariant: truncated data");
        }
        return new PublicKeyVariant(first.value, data);
    }

    /** Read wire format from a bytebuffer.ByteBuffer. */
    static fromByteBuffer(b) {
        const type = b.readVarint32();
        const len = b.readVarint32();
        const b_copy = b.copy(b.offset, b.offset + len);
        b.skip(len);
        return new PublicKeyVariant(
            type,
            Buffer.from(b_copy.toBinary(), "binary")
        );
    }

    static fromHex(hex) {
        return PublicKeyVariant.fromBuffer(Buffer.from(hex, "hex"));
    }

    /**
     * Convert a serializer/plain-object form into a PublicKeyVariant.
     * Accepts {type, data}, [type, data] (serializer static_variant form),
     * or an existing PublicKeyVariant.
     */
    static fromObject(object) {
        if (object instanceof PublicKeyVariant) {
            return object;
        }
        if (Array.isArray(object)) {
            return new PublicKeyVariant(
                object[0],
                typeof object[1] === "string"
                    ? Buffer.from(object[1], "hex")
                    : object[1]
            );
        }
        return new PublicKeyVariant(
            object.type,
            typeof object.data === "string"
                ? Buffer.from(object.data, "hex")
                : object.data
        );
    }

    /**
     * Base58 string. Prefix defaults to the one implied by the key type.
     * Legacy (type 0) uses RIPEMD-160 checksum; PQ types use SHA-384-truncated.
     */
    toPublicKeyString(address_prefix) {
        const prefix =
            address_prefix === undefined
                ? prefixForType(this.type)
                : address_prefix;
        const useSha384 = this.type !== KEY_TYPE_LEGACY_SECP256K1;
        const checksum = checksumBytes(this.data, useSha384);
        const addy = Buffer.concat([this.data, checksum]);
        return prefix + encode(addy);
    }

    toString(address_prefix) {
        return this.toPublicKeyString(address_prefix);
    }

    /**
     * Parse a base58 public key string. When address_prefix is omitted it is
     * inferred from the leading characters (BTSMLD / BTSKEM / legacy).
     */
    static fromPublicKeyString(public_key, address_prefix) {
        let prefix = address_prefix;
        if (prefix === undefined) {
            if (public_key.startsWith("BTSMLD")) {
                prefix = "BTSMLD";
            } else if (public_key.startsWith("BTSKEM")) {
                prefix = "BTSKEM";
            } else {
                prefix = ChainConfig.address_prefix;
            }
        }
        assert.equal(
            prefix,
            public_key.slice(0, prefix.length),
            `Expecting key to begin with ${prefix}, instead got ${public_key.slice(
                0,
                prefix.length
            )}`
        );
        public_key = public_key.slice(prefix.length);
        const buf = Buffer.from(decode(public_key), "binary");
        const checksum = buf.slice(-4);
        const data = buf.slice(0, -4);
        const useSha384 = prefix === "BTSMLD" || prefix === "BTSKEM";
        const new_checksum = checksumBytes(data, useSha384).slice(0, 4);
        if (!deepEqual(checksum, new_checksum)) {
            throw new Error("Checksum did not match");
        }
        let type;
        if (prefix === "BTSMLD") {
            type = KEY_TYPE_MLDSA_87; // base58 prefix implies ML-DSA family
        } else if (prefix === "BTSKEM") {
            type = KEY_TYPE_MLDSA_87; // KEM keys share the tag slot; distinguished by prefix
        } else {
            type = KEY_TYPE_LEGACY_SECP256K1;
        }
        return new PublicKeyVariant(type, data);
    }

    /** ML-KEM encapsulation key base58 (BTSKEM prefix, SHA-384 checksum). */
    static fromKemPublicKey(data) {
        return new PublicKeyVariant(KEY_TYPE_MLDSA_87, data);
    }

    toKemString() {
        const checksum = checksumBytes(this.data, true);
        const addy = Buffer.concat([this.data, checksum]);
        return PREFIX_KEM + encode(addy);
    }

    static fromKemString(str) {
        return PublicKeyVariant.fromPublicKeyString(str, PREFIX_KEM);
    }

    isPQ() {
        return this.type !== KEY_TYPE_LEGACY_SECP256K1;
    }
}

export default PublicKeyVariant;
export {
    KEY_TYPE_LEGACY_SECP256K1,
    KEY_TYPE_MLDSA_87,
    KEY_TYPE_MLDSA_65,
    KEY_TYPE_SLH_DSA,
    KEY_TYPE_SHA256_COMMITMENT,
    PREFIX_KEM,
    prefixForType,
    writeVarint32,
    readVarint32,
    checksumBytes
};
