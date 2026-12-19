/**
 * lib/pqc-ui-kit/keyTypeBadge.js — Headless key-type badge component (WP-J4).
 *
 * Pure-JS, framework-agnostic component source. Renders a plain descriptor
 * object describing how a key-type badge should look; the React/Preact port
 * (published separately as @bitshares/pqc-ui-kit) mounts this descriptor.
 *
 * Accepts a public-key string (BTSMLD / BTSMLD65 / BTSLHS / BTSCOM / BTSKEM /
 * legacy BTS/CBA prefix) and returns { type, prefix, isPQ, label, color, variant, checksumAlgo }.
 */
const TYPE_LABELS = {
    0: "Legacy secp256k1",
    1: "ML-DSA-87",
    2: "ML-DSA-65",
    3: "SLH-DSA",
    4: "SHA-256 commitment",
};

const TYPE_COLORS = {
    0: "#666666", // gray — legacy
    1: "#0e7c7b", // teal — PQ
    2: "#0e7c7b",
    3: "#0e7c7b",
    4: "#0e7c7b",
};

const PREFIX_INFO = {
    BTSMLD:    {type: 1, label: "PQ signing key (ML-DSA-87)", isPQ: true, variant: "ML-DSA-87 (signature)", checksumAlgo: "SHA-384", kem: false},
    BTSMLD65:  {type: 2, label: "PQ signing key (ML-DSA-65)", isPQ: true, variant: "ML-DSA-65 (signature, reserved)", checksumAlgo: "SHA-384", kem: false},
    BTSLHS:    {type: 3, label: "PQ signing key (SLH-DSA)", isPQ: true, variant: "SLH-DSA (signature, agility)", checksumAlgo: "SHA-384", kem: false},
    BTSCOM:    {type: 4, label: "SHA-256 commitment key", isPQ: true, variant: "SHA-256 commitment", checksumAlgo: "SHA-384", kem: false},
    BTSKEM:    {type: 1, label: "PQ memo/encapsulation key", isPQ: true, variant: "ML-KEM-1024 (encapsulation)", checksumAlgo: "SHA-384", kem: true},
};

/**
 * Build a key-type badge descriptor for ``keyString``.
 *
 * @param {string} keyString — base58 public key (BTSMLD / BTSMLD65 / BTSLHS / BTSCOM / BTSKEM / legacy)
 * @returns {{ type: number, prefix: string, isPQ: boolean, label: string,
 *   color: string, variant: string, checksumAlgo: string, kem: boolean }}
 */
export function keyTypeBadge(keyString) {
    if (typeof keyString !== "string") {
        throw new Error("keyTypeBadge: keyString must be a string");
    }

    // Check specific prefixes in order of longest match first
    if (keyString.startsWith("BTSKEM")) {
        const info = PREFIX_INFO.BTSKEM;
        return {
            type: info.type,
            prefix: "BTSKEM",
            isPQ: info.isPQ,
            label: info.label,
            color: TYPE_COLORS[info.type],
            variant: info.variant,
            checksumAlgo: info.checksumAlgo,
            kem: info.kem,
        };
    }
    if (keyString.startsWith("BTSMLD65")) {
        const info = PREFIX_INFO.BTSMLD65;
        return {
            type: info.type,
            prefix: "BTSMLD65",
            isPQ: info.isPQ,
            label: info.label,
            color: TYPE_COLORS[info.type],
            variant: info.variant,
            checksumAlgo: info.checksumAlgo,
            kem: info.kem,
        };
    }
    if (keyString.startsWith("BTSMLD")) {
        const info = PREFIX_INFO.BTSMLD;
        return {
            type: info.type,
            prefix: "BTSMLD",
            isPQ: info.isPQ,
            label: info.label,
            color: TYPE_COLORS[info.type],
            variant: info.variant,
            checksumAlgo: info.checksumAlgo,
            kem: info.kem,
        };
    }
    if (keyString.startsWith("BTSLHS")) {
        const info = PREFIX_INFO.BTSLHS;
        return {
            type: info.type,
            prefix: "BTSLHS",
            isPQ: info.isPQ,
            label: info.label,
            color: TYPE_COLORS[info.type],
            variant: info.variant,
            checksumAlgo: info.checksumAlgo,
            kem: info.kem,
        };
    }
    if (keyString.startsWith("BTSCOM")) {
        const info = PREFIX_INFO.BTSCOM;
        return {
            type: info.type,
            prefix: "BTSCOM",
            isPQ: info.isPQ,
            label: info.label,
            color: TYPE_COLORS[info.type],
            variant: info.variant,
            checksumAlgo: info.checksumAlgo,
            kem: info.kem,
        };
    }

    // Legacy prefix (configured BTS/CBA), RIPEMD-160 checksum, type 0.
    const prefix = keyString.slice(0, 3); // e.g. "BTS" / "CBA"
    return {
        type: 0,
        prefix,
        isPQ: false,
        label: TYPE_LABELS[0],
        color: TYPE_COLORS[0],
        variant: "secp256k1 (33-byte compressed)",
        checksumAlgo: "RIPEMD-160",
        kem: false,
    };
}

export {TYPE_LABELS, TYPE_COLORS, PREFIX_INFO};
