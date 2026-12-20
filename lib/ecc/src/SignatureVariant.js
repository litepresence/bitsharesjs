import assert from "assert";
const Buffer = require("safe-buffer").Buffer;

// Stable tags mirroring core's pq_signature_type
// (graphene/protocol/pq_signature.hpp) and Spec v2.0 Appendix F.3.
//
//   tag 0 = ML-DSA-87, tag 1 = ML-DSA-65, tag 2 = SLH-DSA,
//   tag 3 = Hybrid [65-byte compact][4627-byte ML-DSA-87].
//
// Legacy secp256k1 is NOT part of the PQ variant namespace. It stays the
// frozen 65-byte compact `signature_type` with no tag (BSIP-137 S-1).
const SIG_TYPE_MLDSA_87 = 0; // 4627-byte ML-DSA-87 signature
const SIG_TYPE_MLDSA_65 = 1; // 3309-byte ML-DSA-65 signature
const SIG_TYPE_SLH_DSA = 2; // SLH-DSA signature (crypto-agility slot)
const SIG_TYPE_HYBRID = 3; // 4692-byte hybrid [65-byte classical][4627-byte PQ]
const SIG_TYPE_ABSENT = 0xFF; // Absent PQ signature: tag + key_ref + empty sig

const KEY_REF_SIZE = 32; // SHA-256 of authority public key

/**
 * A post-quantum signature mirroring core's pq_signature_type.
 *
 * Wire format: tag(1 byte) || key_ref(32 bytes) || sig(N bytes).
 * Matches core's pq_signature_type (pq_signature.hpp) exactly.
 *
 *   tag 0 = ML-DSA-87, tag 1 = ML-DSA-65, tag 2 = SLH-DSA,
 *   tag 3 = Hybrid [65-byte classical][4627-byte PQ].
 */
class SignatureVariant {
    /**
     * @param {number} type - stable variant tag (0=ML-DSA-87,
     *   1=ML-DSA-65, 2=SLH-DSA, 3=Hybrid)
     * @param {Buffer} key_ref - 32-byte SHA-256 of authority public key
     * @param {Buffer} sig - raw signature bytes
     */
    constructor(type, key_ref, sig) {
        assert.equal(
            typeof type,
            "number",
            "SignatureVariant: type must be a number"
        );
        assert(
            Buffer.isBuffer(key_ref) && key_ref.length === KEY_REF_SIZE,
            "SignatureVariant: key_ref must be a 32-byte Buffer"
        );
        assert(Buffer.isBuffer(sig), "SignatureVariant: sig must be a Buffer");
        // Reject reserved tag 1 (ML-DSA-65) — not implemented
        if (type === SIG_TYPE_MLDSA_65) {
            throw new Error(
                "SignatureVariant: reserved tag 1 (ML-DSA-65) must not be used"
            );
        }
        // Tag 0xFF (absent) requires empty sig
        if (type === SIG_TYPE_ABSENT && sig.length !== 0) {
            throw new Error(
                "SignatureVariant: absent signature (tag 0xFF) must have empty sig"
            );
        }
        this.type = type;
        this.key_ref = key_ref;
        this.sig = sig;
    }

    appendByteBuffer(b) {
        b.append(Buffer.from([this.type]).toString("binary"), "binary");
        b.append(this.key_ref.toString("binary"), "binary");
        b.append(this.sig.toString("binary"), "binary");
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
            Buffer.from([this.type]),
            this.key_ref,
            this.sig,
        ]);
    }

    toHex() {
        return this.toBuffer().toString("hex");
    }

    static fromBuffer(buffer) {
        if (!Buffer.isBuffer(buffer)) {
            throw new Error("SignatureVariant.fromBuffer: expecting a Buffer");
        }
        if (buffer.length < 1 + KEY_REF_SIZE) {
            throw new Error(
                "SignatureVariant.fromBuffer: buffer too short (need at least " +
                    (1 + KEY_REF_SIZE) +
                    " bytes, got " +
                    buffer.length +
                    ")"
            );
        }
        const type = buffer[0];
        const key_ref = buffer.slice(1, 1 + KEY_REF_SIZE);
        const sig = buffer.slice(1 + KEY_REF_SIZE);
        if (type === SIG_TYPE_MLDSA_65) {
            throw new Error(
                "SignatureVariant: reserved tag 1 (ML-DSA-65) must not be decoded"
            );
        }
        // Tag 0xFF (absent): zero signature bytes
        if (type === SIG_TYPE_ABSENT) {
            if (sig.length !== 0) {
                throw new Error(
                    "SignatureVariant: absent signature (tag 0xFF) must have empty sig"
                );
            }
            return new SignatureVariant(type, key_ref, sig);
        }
        // Exact-size validation per tag.
        if (type === SIG_TYPE_MLDSA_87 && sig.length !== 4627) {
            throw new Error(
                "SignatureVariant: ML-DSA-87 signature must be 4627 bytes, got " +
                    sig.length
            );
        }
        if (type === SIG_TYPE_HYBRID && sig.length !== 4692) {
            throw new Error(
                "SignatureVariant: hybrid signature must be 4692 bytes, got " +
                    sig.length
            );
        }
        return new SignatureVariant(type, key_ref, sig);
    }

    static fromByteBuffer(b) {
        const type = b.readUint8();
        const key_copy = b.copy(b.offset, b.offset + KEY_REF_SIZE);
        b.skip(KEY_REF_SIZE);
        const key_ref = Buffer.from(key_copy.toBinary(), "binary");

        let size;
        if (type === 0) {
            size = 4627;
        } else if (type === 1) {
            size = 3309;
        } else if (type === 3) {
            size = 4692;
        } else if (type === 2) {
            // SLH-DSA: the parameter-set byte is the first signature byte.
            const pset_copy = b.copy(b.offset, b.offset + 1);
            const pset = Buffer.from(pset_copy.toBinary(), "binary")[0];
            if (pset === 0x03) size = 7856;   // SLH-DSA-128s
            else if (pset === 0x07) size = 29792; // SLH-DSA-256s
            else
                throw new Error(
                    `unsupported SLH-DSA parameter set 0x${pset.toString(16)}`
                );
        } else {
            throw new Error(`unknown PQ signature tag ${type}`);
        }

        const sig_copy = b.copy(b.offset, b.offset + size);
        b.skip(size);
        const sig = Buffer.from(sig_copy.toBinary(), "binary");
        return new SignatureVariant(type, key_ref, sig);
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
                    : object[1],
                typeof object[2] === "string"
                    ? Buffer.from(object[2], "hex")
                    : object[2]
            );
        }
        return new SignatureVariant(
            object.type,
            typeof object.key_ref === "string"
                ? Buffer.from(object.key_ref, "hex")
                : object.key_ref,
            typeof object.sig === "string"
                ? Buffer.from(object.sig, "hex")
                : object.sig
        );
    }

    isPQ() {
        return true;
    }

    /** Convert to the [tag, key_ref, sig] array form expected by the serializer. */
    toObject() {
        return [this.type, this.key_ref, this.sig];
    }
}

export default SignatureVariant;
export {
    SIG_TYPE_MLDSA_87,
    SIG_TYPE_MLDSA_65,
    SIG_TYPE_SLH_DSA,
    SIG_TYPE_HYBRID,
    SIG_TYPE_ABSENT,
    KEY_REF_SIZE,
};
