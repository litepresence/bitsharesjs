/**
 * lib/pqc-ui-kit/keyTypeBadge.js — Headless key-type badge component (WP-J4).
 *
 * Pure-JS, framework-agnostic component source. Renders a plain descriptor
 * object describing how a key-type badge should look; the React/Preact port
 * (published separately as @bitshares/pqc-ui-kit) mounts this descriptor.
 *
 * Accepts a public-key string (BTSMLD / BTSKEM / legacy BTS/CBA prefix) and
 * returns { type, prefix, isPQ, label, color, variant, checksumAlgo }.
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
    BTSMLD: { label: "PQ signing key", isPQ: true, variant: 1 },
    BTSKEM: { label: "PQ memo/encapsulation key", isPQ: true, kem: true },
};

/**
 * Build a key-type badge descriptor for ``keyString``.
 *
 * @param {string} keyString — base58 public key (BTSMLD / BTSKEM / legacy)
 * @returns {{ type: number, prefix: string, isPQ: boolean, label: string,
 *   color: string, variant: string|number, checksumAlgo: string }}
 */
export function keyTypeBadge(keyString) {
    if (typeof keyString !== "string") {
        throw new Error("keyTypeBadge: keyString must be a string");
    }

    if (keyString.startsWith("BTSKEM")) {
        return {
            type: 1,
            prefix: "BTSKEM",
            isPQ: true,
            label: PREFIX_INFO.BTSKEM.label,
            color: TYPE_COLORS[1],
            variant: "ML-KEM-1024 (encapsulation)",
            checksumAlgo: "SHA-384",
            kem: true,
        };
    }

    if (keyString.startsWith("BTSMLD")) {
        return {
            type: 1,
            prefix: "BTSMLD",
            isPQ: true,
            label: PREFIX_INFO.BTSMLD.label,
            color: TYPE_COLORS[1],
            variant: "ML-DSA-87 (signature)",
            checksumAlgo: "SHA-384",
            kem: false,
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

export { TYPE_LABELS, TYPE_COLORS, PREFIX_INFO };
