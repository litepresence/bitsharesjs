/**
 * lib/pqc-ui-kit/feeEstimator.js — Headless fee estimator (WP-J4).
 *
 * Pure-JS, framework-agnostic fee estimator for PQ operations. Takes an
 * operation descriptor and fee parameters and returns an estimated fee plus
 * a breakdown. PQ operations (variant signatures, ML-DSA-87 / ML-KEM-1024
 * keys) carry larger byte sizes and are priced accordingly.
 *
 * No DOM, no framework, no network.
 */
const DEFAULT_FEE_PARAMS = {
    base_fee: 10000, // 0.001 BTS in smallest unit
    price_per_kbyte: 1000,
};

// Approximate serialized byte sizes for PQ variants (FIPS 203 / FIPS 204 / FIPS 205).
const PQ_BYTE_SIZES = {
    mldsa87_public_key: 2592,
    mldsa65_public_key: 1952,
    slhdsa128s_public_key: 32,  // + 1 byte parameter set = 33 on wire
    slhdsa256s_public_key: 64,  // + 1 byte parameter set = 65 on wire
    sha256_commitment_public_key: 32,
    mldsa87_signature: 4627,
    mldsa65_signature: 3309,
    slhdsa128s_signature: 7856,
    slhdsa256s_signature: 29792,
    hybrid_signature: 4692, // 65 (legacy) + 4627 (ML-DSA-87)
    mlkem1024_encapsulation_key: 1568,
    mlkem1024_ciphertext: 1568,
    pq_memo_overhead: 1 + 1568 + 1568 + 12 + 16, // version+ek+ct+nonce+tag
    legacy_secp256k1_public_key: 33,
    legacy_secp256k1_signature: 65,
};

/** Serialized byte size for a variant signature type (tag 0..3, 0xFF absent). */
function signatureBytes(sigType) {
    switch (sigType) {
        case 0: // ML-DSA-87
            return PQ_BYTE_SIZES.mldsa87_signature;
        case 1: // ML-DSA-65 (reserved)
            return PQ_BYTE_SIZES.mldsa65_signature;
        case 2: // SLH-DSA - parameter set determines size
            // Default to 128s (more common); caller should pass pset for exact
            return PQ_BYTE_SIZES.slhdsa128s_signature;
        case 3: // Hybrid (legacy + ML-DSA-87)
            return PQ_BYTE_SIZES.hybrid_signature;
        case 0xFF: // Absent/placeholder
            return 0;
        default:
            return PQ_BYTE_SIZES.legacy_secp256k1_signature;
    }
}

/** Serialized byte size for a key type (tag 0..4, "kem"). */
function keyBytes(keyType) {
    switch (keyType) {
        case 0: // ML-DSA-87
            return PQ_BYTE_SIZES.mldsa87_public_key;
        case 1: // ML-DSA-65 (reserved)
            return PQ_BYTE_SIZES.mldsa65_public_key;
        case 2: // SLH-DSA - parameter set byte adds 1 byte
            // Default to 128s (32 + 1 pset)
            return PQ_BYTE_SIZES.slhdsa128s_public_key + 1;
        case 3: // SHA-256 commitment
            return PQ_BYTE_SIZES.sha256_commitment_public_key;
        case 4: // ML-KEM-1024 (kem)
            return PQ_BYTE_SIZES.mlkem1024_encapsulation_key;
        case "kem":
            return PQ_BYTE_SIZES.mlkem1024_encapsulation_key;
        default:
            return PQ_BYTE_SIZES.legacy_secp256k1_public_key;
    }
}

/**
 * Create a fee estimator.
 *
 * @param {object} feeParams — chain fee parameters (base_fee, price_per_kbyte)
 * @returns {{ estimate: (operation: object) => object, setFeeParams: (fp: object) => void }}
 */
export function feeEstimator(feeParams = {}) {
    let params = {...DEFAULT_FEE_PARAMS, ...feeParams};

    function setFeeParams(fp) {
        params = {...DEFAULT_FEE_PARAMS, ...fp};
        return params;
    }

    function getParams() {
        return params;
    }

    /**
     * Estimate the fee for ``operation``.
     *
     * @param {object} operation — { type, variantSignatures?, pqMemo?, keys? }
     * @returns {{ estimatedFee: number, bytes: number, breakdown: object }}
     */
    function estimate(operation = {}) {
        let bytes = 0;
        const breakdown = {};

        // Base transaction overhead.
        const baseBytes = 60;
        bytes += baseBytes;
        breakdown.base = baseBytes;

        if (operation.variantSignatures) {
            const sigBytes = operation.variantSignatures.reduce(
                (sum, s) => sum + signatureBytes(s.type),
                0
            );
            bytes += sigBytes;
            breakdown.variantSignatures = sigBytes;
        }

        if (operation.keys) {
            const keysTotal = operation.keys.reduce(
                (sum, k) => sum + keyBytes(k.type),
                0
            );
            bytes += keysTotal;
            breakdown.keys = keysTotal;
        }

        if (operation.pqMemo) {
            bytes += PQ_BYTE_SIZES.pq_memo_overhead;
            breakdown.pqMemo = PQ_BYTE_SIZES.pq_memo_overhead;
        }

        const kilobytes = Math.ceil(bytes / 1024);
        const estimatedFee =
            params.base_fee + params.price_per_kbyte * kilobytes;

        return {
            estimatedFee,
            bytes,
            kilobytes,
            baseFee: params.base_fee,
            pricePerKbyte: params.price_per_kbyte,
            breakdown,
        };
    }

    return {
        estimate,
        setFeeParams,
        getParams,
        PQ_BYTE_SIZES,
    };
}

export {DEFAULT_FEE_PARAMS, PQ_BYTE_SIZES};
