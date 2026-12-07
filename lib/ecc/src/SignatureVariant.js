import assert from "assert";
const Buffer = require("safe-buffer").Buffer;

// Stable tags mirroring fc::static_variant signature_type (S-1/S-2).
// Must stay in sync with core WP-C2 (graphene::protocol::signature_type).
const SIG_TYPE_LEGACY_SECP256K1 = 0; // 65-byte compact secp256k1 signature
const SIG_TYPE_MLDSA_87 = 1; // 4627-byte ML-DSA-87 signature
const SIG_TYPE_MLDSA_65 = 2; // 3309-byte ML-DSA-65 signature
const SIG_TYPE_SLH_DSA = 3; // SLH-DSA signature (crypto-agility slot)
const SIG_TYPE_SHA256_COMMITMENT = 4; // 32-byte SHA-256 commitment

const SIG_TYPE_SIZES = {};
SIG_TYPE_SIZES[SIG_TYPE_LEGACY_SECP256K1] = 65;
SIG_TYPE_SIZES[SIG_TYPE_MLDSA_87] = 4627;
SIG_TYPE_SIZES[SIG_TYPE_MLDSA_65] = 3309;
SIG_TYPE_SIZES[SIG_TYPE_SHA256_COMMITMENT] = 32;

function writeVarint32(value) {
    const bytes = [];
    while (value > 0x7f) {
        bytes.push((value & 0x7f) | 0x80);
        value = value >>> 7;
    }
    bytes.push(value & 0x7f);
    return Buffer.from(bytes);
}

function readVarint32(buffer, offset) {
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

/**
 * A post-quantum capable signature mirroring fc::static_variant
 * signature_type.
 *
 * Wire format (varbytes): [varint32 type][varint32 length][raw signature
 * bytes], byte-identical to core's static_variant serialization.
 */
class SignatureVariant {
    /**
     * @param {number} type - stable variant tag (0=legacy secp256k1,
     *   1=ML-DSA-87, 2=ML-DSA-65, 3=SLH-DSA, 4=SHA-256 commitment)
     * @param {Buffer} data - raw signature bytes
     */
    constructor(type, data) {
        assert.equal(typeof type, "number", "SignatureVariant: type must be a number");
        assert(Buffer.isBuffer(data), "SignatureVariant: data must be a Buffer");
        // Size is informational: SLH-DSA and future agility slots are
        // variable-length, so varbytes is the source of truth.
        this.type = type;
        this.data = data;
    }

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

    static fromBuffer(buffer) {
        if (!Buffer.isBuffer(buffer)) {
            throw new Error("SignatureVariant.fromBuffer: expecting a Buffer");
        }
        const first = readVarint32(buffer, 0);
        const second = readVarint32(buffer, first.next);
        const data = buffer.slice(second.next, second.next + second.value);
        if (data.length !== second.value) {
            throw new Error("SignatureVariant: truncated data");
        }
        return new SignatureVariant(first.value, data);
    }

    static fromByteBuffer(b) {
        const type = b.readVarint32();
        const len = b.readVarint32();
        const b_copy = b.copy(b.offset, b.offset + len);
        b.skip(len);
        return new SignatureVariant(
            type,
            Buffer.from(b_copy.toBinary(), "binary")
        );
    }

    static fromHex(hex) {
        return SignatureVariant.fromBuffer(Buffer.from(hex, "hex"));
    }

    static fromObject(object) {
        if (object instanceof SignatureVariant) {
            return object;
        }
        if (Array.isArray(object)) {
            return new SignatureVariant(
                object[0],
                typeof object[1] === "string"
                    ? Buffer.from(object[1], "hex")
                    : object[1]
            );
        }
        return new SignatureVariant(
            object.type,
            typeof object.data === "string"
                ? Buffer.from(object.data, "hex")
                : object.data
        );
    }

    isPQ() {
        return this.type !== SIG_TYPE_LEGACY_SECP256K1;
    }
}

export default SignatureVariant;
export {
    SIG_TYPE_LEGACY_SECP256K1,
    SIG_TYPE_MLDSA_87,
    SIG_TYPE_MLDSA_65,
    SIG_TYPE_SLH_DSA,
    SIG_TYPE_SHA256_COMMITMENT
};
