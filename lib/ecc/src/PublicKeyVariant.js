import {encode, decode} from "bs58";
import {sha384} from "./hash";
import assert from "assert";
import deepEqual from "deep-equal";
import {ErrorMessages} from "../../errors";
const Buffer = require("safe-buffer").Buffer;

// Stable tags mirroring core's pq_public_key_type (graphene/protocol/types.hpp)
// and Python bitsharesbase/pq/variants.py. These tags are part of the consensus
// wire format and must never change once in use.
//
//   tag 0 = ML-DSA-87, tag 1 = ML-DSA-65, tag 2 = SLH-DSA,
//   tag 3 = SHA-256 commitment.
//
// Legacy secp256k1 is NOT part of the PQ variant namespace. It stays the
// frozen 33-byte `public_key_type` with no tag (BSIP-137 S-1).
const KEY_TYPE_MLDSA_87 = 0; // 2592-byte ML-DSA-87 public key
const KEY_TYPE_MLDSA_65 = 1; // 1952-byte ML-DSA-65 public key (reserved)
const KEY_TYPE_SLH_DSA = 2; // SLH-DSA public key (crypto-agility slot)
const KEY_TYPE_SHA256_COMMITMENT = 3; // 32-byte SHA-256 commitment

// Tag 1 and its BTSMLD65 prefix stay in the tables as recognized but reserved
// entries so longest-prefix matching never mistakes BTSMLD65 for BTSMLD.
// Every decode/construct path rejects tag 1 with this same explicit error.
const RESERVED_TAG1_ERROR =
    "PublicKeyVariant: tag 1 (ML-DSA-65) is reserved, not implemented";

// Expected raw byte sizes for the fixed-size variants (used for validation).
// SLH-DSA is 32 bytes for 128s and 64 bytes for 256s, so it has no entry.
const KEY_TYPE_SIZES = {};
KEY_TYPE_SIZES[KEY_TYPE_MLDSA_87] = 2592;
KEY_TYPE_SIZES[KEY_TYPE_MLDSA_65] = 1952;
KEY_TYPE_SIZES[KEY_TYPE_SHA256_COMMITMENT] = 32;

// Base58 prefix per key type (BSIP-137 S-1). One prefix per tag so decoding
// recovers the tag without a separate tag byte. Longer prefixes are matched
// first so BTSMLD65 wins over BTSMLD.
const PREFIX_MLDSA_87 = "BTSMLD";
const PREFIX_MLDSA_65 = "BTSMLD65";
const PREFIX_SLH_DSA = "BTSLHS";
const PREFIX_SHA256_COMMITMENT = "BTSCOM";

const PREFIX_BY_TYPE = {};
PREFIX_BY_TYPE[KEY_TYPE_MLDSA_87] = PREFIX_MLDSA_87;
PREFIX_BY_TYPE[KEY_TYPE_MLDSA_65] = PREFIX_MLDSA_65;
PREFIX_BY_TYPE[KEY_TYPE_SLH_DSA] = PREFIX_SLH_DSA;
PREFIX_BY_TYPE[KEY_TYPE_SHA256_COMMITMENT] = PREFIX_SHA256_COMMITMENT;

// Reverse mapping: base58 prefix -> variant tag.
const TYPE_BY_PREFIX = {};
TYPE_BY_PREFIX[PREFIX_MLDSA_87] = KEY_TYPE_MLDSA_87;
TYPE_BY_PREFIX[PREFIX_MLDSA_65] = KEY_TYPE_MLDSA_65;
TYPE_BY_PREFIX[PREFIX_SLH_DSA] = KEY_TYPE_SLH_DSA;
TYPE_BY_PREFIX[PREFIX_SHA256_COMMITMENT] = KEY_TYPE_SHA256_COMMITMENT;

// ML-KEM encapsulation keys are key-establishment (memo/encryption) keys, not
// account-authority key types, so they are not part of the pq_public_key_type
// static_variant. They carry their own BTSKEM prefix with SHA-384 checksum.
// Do NOT add PREFIX_KEM to TYPE_BY_PREFIX — BTSKEM keys use a separate
// namespace handled by fromKemString/toKemString, not fromPublicKeyString.
const PREFIX_KEM = "BTSKEM";

// Prefixes ordered longest first for unambiguous decoding.
const PREFIXES_BY_LENGTH = Object.keys(TYPE_BY_PREFIX).sort(
    (a, b) => b.length - a.length
);

// All PQ key encodings use a SHA-384-truncated checksum (BSIP-137).
const USE_SHA384_CHECKSUM = true;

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

function checksumBytes(data, useSha384 = USE_SHA384_CHECKSUM) {
    const digest = useSha384 ? sha384(data) : undefined;
    return digest.slice(0, 4);
}

function prefixForType(type) {
    if (type === KEY_TYPE_MLDSA_65) {
        throw new Error(RESERVED_TAG1_ERROR);
    }
    const prefix = PREFIX_BY_TYPE[type];
    if (prefix === undefined) {
        throw new Error(`PublicKeyVariant: unknown public key type ${type}`);
    }
    return prefix;
}

function typeForPrefix(prefix) {
    // Reject the reserved ML-DSA-65 prefix before returning its tag so no
    // caller can construct a tag-1 PublicKeyVariant.
    if (prefix === PREFIX_MLDSA_65) {
        throw new Error(RESERVED_TAG1_ERROR);
    }
    const type = TYPE_BY_PREFIX[prefix];
    if (type === undefined) {
        if (prefix === PREFIX_KEM) {
            throw new Error(
                "PublicKeyVariant: BTSKEM keys use a separate memo key namespace. " +
                    "Use PublicKeyVariant.fromKemString() instead of fromPublicKeyString()."
            );
        }
        throw new Error(
            `PublicKeyVariant: unknown public key prefix ${prefix}`
        );
    }
    return type;
}

/**
 * A post-quantum public key mirroring core's pq_public_key_type.
 *
 * Wire format (exact-size, no length prefix): [uint8 tag][raw key bytes].
 * Matches core's pq_public_key_type pack: uint8(tag) || data(N bytes).
 *
 * Base58 strings carry a prefix that implies the tag:
 *   BTSMLD   -> ML-DSA-87 (tag 0), SHA-384 checksum
 *   BTSMLD65 -> ML-DSA-65 (tag 1), SHA-384 checksum
 *   BTSLHS   -> SLH-DSA (tag 2), SHA-384 checksum
 *   BTSCOM   -> SHA-256 commitment (tag 3), SHA-384 checksum
 *   BTSKEM   -> ML-KEM encapsulation key, SHA-384 checksum
 *
 * Legacy secp256k1 keys are not represented by this class; they stay the
 * frozen 33-byte public_key_type with no tag.
 */
class PublicKeyVariant {
    /**
     * @param {number} type - stable variant tag (0=ML-DSA-87,
     *   1=ML-DSA-65, 2=SLH-DSA, 3=SHA-256 commitment)
     * @param {Buffer} data - raw public key bytes
     */
    constructor(type, data) {
        assert.equal(
            typeof type,
            "number",
            "PublicKeyVariant: type must be a number"
        );
        assert(
            Buffer.isBuffer(data),
            "PublicKeyVariant: data must be a Buffer"
        );
        // Reject reserved tag 1 (ML-DSA-65) — not implemented
        if (type === KEY_TYPE_MLDSA_65) {
            throw new Error(RESERVED_TAG1_ERROR);
        }
        // Enforce exact per-tag sizes to match core's pq_public_key_type.
        // KEM keys (tag 0xff) are fixed 1568 bytes (ML-KEM-1024 EK).
        let expectedLen;
        if (type === KEY_TYPE_MLDSA_87) {
            expectedLen = 2592;
        } else if (type === KEY_TYPE_SHA256_COMMITMENT) {
            expectedLen = 32;
        } else if (type === KEY_TYPE_SLH_DSA) {
            // SLH-DSA: 32 (128s) or 64 (256s) bytes, no pset byte in data.
            expectedLen = data.length === 32 || data.length === 64
                ? data.length
                : -1;
        } else if (type === 0xff) {
            // KEM encapsulation key (not a pq_public_key_type tag).
            expectedLen = 1568;
        } else {
            throw new Error(`PublicKeyVariant: unknown tag ${type}`);
        }
        if (expectedLen >= 0 && data.length !== expectedLen) {
            throw new Error(
                `PublicKeyVariant: tag ${type} expects ${expectedLen} bytes, got ${data.length}`
            );
        }
        this.type = type;
        this.data = data;
    }

    /** Append wire format [uint8 type][raw key bytes] to a ByteBuffer. */
    appendByteBuffer(b) {
        b.writeUint8(this.type);
        if (this.type === KEY_TYPE_SLH_DSA) {
            // SLH-DSA wire format: tag + pset_byte + key_bytes
            // Core uses pset 0x03 for 128s (32-byte key), 0x07 for 256s (64-byte key).
            const pset = this.data.length === 32 ? 0x03 : 0x07;
            b.writeUint8(pset);
        }
        b.append(this.data.toString("binary"), "binary");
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
        if (this.type === KEY_TYPE_SLH_DSA) {
            // SLH-DSA wire format: tag + pset_byte + key_bytes
            const pset = this.data.length === 32 ? 0x03 : 0x07;
            return Buffer.concat([
                Buffer.from([this.type, pset]),
                this.data,
            ]);
        }
        return Buffer.concat([Buffer.from([this.type]), this.data]);
    }

    toHex() {
        return this.toBuffer().toString("hex");
    }

    /** Read wire format [uint8 tag][raw key bytes] from a Buffer. */
    static fromBuffer(buffer) {
        if (!Buffer.isBuffer(buffer)) {
            throw new Error("PublicKeyVariant.fromBuffer: expecting a Buffer");
        }
        const type = buffer[0];
        if (type === KEY_TYPE_MLDSA_65) {
            throw new Error(RESERVED_TAG1_ERROR);
        }
        // Read exact-size data based on tag (no varint length prefix).
        let len;
        let dataStart = 1; // offset after tag byte
        if (type === KEY_TYPE_MLDSA_87) {
            len = 2592;
        } else if (type === KEY_TYPE_SLH_DSA) {
            if (buffer.length < 2) {
                throw new Error("PublicKeyVariant: truncated SLH-DSA pset");
            }
            const pset = buffer[1]; // read pset byte
            len = pset === 0x03 ? 32 : pset === 0x07 ? 64 : 0;
            if (!len) {
                throw new Error(
                    "PublicKeyVariant: unsupported SLH-DSA parameter set"
                );
            }
            dataStart = 2; // skip tag + pset byte
        } else if (type === KEY_TYPE_SHA256_COMMITMENT) {
            len = 32;
        } else {
            throw new Error(`PublicKeyVariant: unknown tag ${type}`);
        }
        if (buffer.length < dataStart + len) {
            throw new Error("PublicKeyVariant: truncated data");
        }
        const data = buffer.slice(dataStart, dataStart + len);
        return new PublicKeyVariant(type, data);
    }

    /** Read wire format [uint8 tag][raw key bytes] from a ByteBuffer. */
    static fromByteBuffer(b) {
        if (b.limit - b.offset < 1) {
            throw new Error(
                "PublicKeyVariant: insufficient data for tag (need 1 byte)"
            );
        }
        const type = b.readUint8();
        // Reject reserved tag 1 (ML-DSA-65) — not implemented
        if (type === KEY_TYPE_MLDSA_65) {
            throw new Error(RESERVED_TAG1_ERROR);
        }
        // Read exact-size data based on tag (no varint length prefix).
        let len;
        if (type === KEY_TYPE_MLDSA_87) {
            len = 2592;
        } else if (type === KEY_TYPE_SLH_DSA) {
            // SLH-DSA: first byte is parameter-set byte.
            if (b.limit - b.offset < 1) {
                throw new Error("PublicKeyVariant: truncated SLH-DSA pset");
            }
            const pset = b.readUint8();
            len = pset === 0x03 ? 32 : pset === 0x07 ? 64 : 0;
            if (!len) {
                throw new Error(
                    "PublicKeyVariant: unsupported SLH-DSA parameter set"
                );
            }
        } else if (type === KEY_TYPE_SHA256_COMMITMENT) {
            len = 32;
        } else {
            throw new Error(`PublicKeyVariant: unknown tag ${type}`);
        }
        if (b.limit - b.offset < len) {
            throw new Error(
                "PublicKeyVariant: insufficient data for tag " +
                    type +
                    " (need " +
                    len +
                    " bytes, have " +
                    (b.limit - b.offset) +
                    ")"
            );
        }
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
     * Base58 string. The prefix defaults to the one implied by the key tag.
     * All PQ key types use the SHA-384-truncated checksum.
     */
    toPublicKeyString(address_prefix) {
        const prefix =
            address_prefix === undefined
                ? prefixForType(this.type)
                : address_prefix;
        // Core wire format: [tag (1 byte)][data][SHA-384(tag||data)[0:4]]
        const tagged = Buffer.concat([Buffer.from([this.type]), this.data]);
        const checksum = checksumBytes(tagged, USE_SHA384_CHECKSUM);
        const addy = Buffer.concat([tagged, checksum]);
        return prefix + encode(addy);
    }

    toString(address_prefix) {
        return this.toPublicKeyString(address_prefix);
    }

    /**
     * Parse a base58 public key string. When address_prefix is omitted it is
     * inferred from the leading characters. Longer prefixes are matched first.
     */
    static fromPublicKeyString(public_key, address_prefix) {
        let prefix = address_prefix;
        if (prefix === undefined) {
            prefix = PREFIXES_BY_LENGTH.find((p) => public_key.startsWith(p));
            if (prefix === undefined) {
                throw new Error(
                    "PublicKeyVariant: expected a PQ key prefix (BTSMLD, BTSMLD65, BTSLHS, BTSCOM, BTSKEM)"
                );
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
        const type = typeForPrefix(prefix);
        const buf = Buffer.from(decode(public_key), "binary");
        const checksum = buf.slice(-4);
        const tagged = buf.slice(0, -4);
        const wireTag = tagged[0];
        const data = tagged.slice(1);
        const new_checksum = checksumBytes(tagged, USE_SHA384_CHECKSUM).slice(
            0,
            4
        );
        if (!deepEqual(checksum, new_checksum)) {
            throw new Error(ErrorMessages.CHECKSUM_MISMATCH);
        }
        if (wireTag !== type) {
            throw new Error(
                `PublicKeyVariant: prefix tag ${wireTag} does not match key type ${type}`
            );
        }
        return new PublicKeyVariant(type, data);
    }

    /** ML-KEM encapsulation key base58 (BTSKEM prefix, SHA-384 checksum). */
    static fromKemPublicKey(data) {
        // KEM keys use a separate namespace — store with a sentinel tag
        // that is not a valid pq_public_key_type tag.
        return new PublicKeyVariant(0xff, data);
    }

    toKemString() {
        // KEM wire format: [0xff tag][data][SHA-384(0xff||data)[0:4]]
        const tagged = Buffer.concat([Buffer.from([0xff]), this.data]);
        const checksum = checksumBytes(tagged, true);
        const addy = Buffer.concat([tagged, checksum]);
        return PREFIX_KEM + encode(addy);
    }

    static fromKemString(str) {
        const prefix = PREFIX_KEM;
        assert.equal(
            prefix,
            str.slice(0, prefix.length),
            `Expecting key to begin with ${prefix}`
        );
        const encoded = str.slice(prefix.length);
        const buf = Buffer.from(decode(encoded), "binary");
        const checksum = buf.slice(-4);
        const tagged = buf.slice(0, -4);
        const wireTag = tagged[0];
        const data = tagged.slice(1);
        const new_checksum = checksumBytes(tagged, USE_SHA384_CHECKSUM).slice(
            0,
            4
        );
        if (!deepEqual(checksum, new_checksum)) {
            throw new Error(ErrorMessages.CHECKSUM_MISMATCH);
        }
        if (wireTag !== 0xff) {
            throw new Error("KEM string: expected tag 0xff, got " + wireTag);
        }
        return new PublicKeyVariant(0xff, data);
    }

    isPQ() {
        return true;
    }

    /** key_id = SHA-384(tag || data)[:32], matching core's pq_key.cpp key_id(). */
    keyId() {
        const tagged = Buffer.concat([Buffer.from([this.type]), this.data]);
        return sha384(tagged).slice(0, 32);
    }
}

export default PublicKeyVariant;
export {
    KEY_TYPE_MLDSA_87,
    KEY_TYPE_MLDSA_65,
    KEY_TYPE_SLH_DSA,
    KEY_TYPE_SHA256_COMMITMENT,
    PREFIX_MLDSA_87,
    PREFIX_MLDSA_65,
    PREFIX_SLH_DSA,
    PREFIX_SHA256_COMMITMENT,
    PREFIX_KEM,
    TYPE_BY_PREFIX,
    prefixForType,
    typeForPrefix,
    writeVarint32,
    readVarint32,
    checksumBytes,
};
