import assert from "assert";
import {sha384} from "./hash";
const Buffer = require("safe-buffer").Buffer;

/** bech32m (BIP-350) charset. */
const CHARSET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l";
const GENERATOR = [0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3];
const BECH32M_CONST = 0x2bc830a3;
const HRP = "bts";
const ADDRESS_SIZE = 20;

/** ML-DSA-87 public key size (FIPS 204). */
const ML_DSA_87_PUBLIC_KEY_SIZE = 2592;

function polymod(values) {
    let chk = 1;
    for (const v of values) {
        const top = chk >> 25;
        chk = ((chk & 0x1ffffff) << 5) ^ v;
        for (let i = 0; i < 5; i += 1) {
            if ((top >> i) & 1) {
                chk ^= GENERATOR[i];
            }
        }
    }
    return chk;
}

function hrpExpand(hrp) {
    return [
        ...[...hrp].map((c) => c.charCodeAt(0) >> 5),
        0,
        ...[...hrp].map((c) => c.charCodeAt(0) & 31),
    ];
}

function convertbits(data, frombits, tobits, pad = true) {
    let acc = 0;
    let bits = 0;
    const out = [];
    for (const value of data) {
        acc = (acc << frombits) | value;
        bits += frombits;
        while (bits >= tobits) {
            bits -= tobits;
            out.push((acc >> bits) & ((1 << tobits) - 1));
        }
    }
    if (pad && bits > 0) {
        out.push((acc << (tobits - bits)) & ((1 << tobits) - 1));
    }
    return out;
}

function bech32mEncode(hrp, data) {
    const fiveBit = convertbits(data, 8, 5, true);
    const combined = hrpExpand(hrp).concat(fiveBit, [0, 0, 0, 0, 0, 0]);
    const checksum = [];
    const poly = polymod(combined) ^ BECH32M_CONST;
    if (process.env.PQADDR_DEBUG) {
        console.error("DBG data:", Buffer.from(data).toString("hex"));
        console.error("DBG fiveBit len:", fiveBit.length);
        console.error("DBG poly:", poly.toString(16));
    }
    for (let i =0; i < 6; i +=1) {
        checksum.push((poly >> (5 * (5 - i))) &31);
    }
    return hrp + "1" + [...fiveBit, ...checksum].map((d) => CHARSET[d]).join("");
}

function bech32mDecode(addr) {
    const lower = addr.toLowerCase();
    const sep = lower.lastIndexOf("1");
    assert(sep !== -1, "missing bech32m separator");
    const hrp = lower.slice(0, sep);
    assert(hrp.length >= 1, "empty hrp");
    const dataPart = lower.slice(sep + 1);
    assert(dataPart.length >= 6, "data part too short");
    const values = Array.from(dataPart).map((c) => {
        const v = CHARSET.indexOf(c);
        assert(v !== -1, `invalid bech32m character: ${c}`);
        return v;
    });
    const combined = hrpExpand(hrp).concat(values);
    assert(
        polymod(combined) === BECH32M_CONST,
        "bech32m checksum mismatch"
    );
    return {hrp, data: convertbits(values.slice(0, -6), 5, 8, false)};
}

/**
 * Derive the bts1 deposit address from an ML-DSA-87 public key (spec §6.2).
 * address = bech32m("bts", SHA-384(0x00 || mldsa_pk)[0:20])
 *
 * @param {Buffer} mldsaPk - 2592-byte ML-DSA-87 public key
 * @returns {string} 42-character bech32m address
 */
export function derivePqAddress(mldsaPk) {
    assert(
        Buffer.isBuffer(mldsaPk) && mldsaPk.length === ML_DSA_87_PUBLIC_KEY_SIZE,
        `mldsaPk must be a ${ML_DSA_87_PUBLIC_KEY_SIZE}-byte Buffer`
    );
    const hash20 = sha384(Buffer.concat([Buffer.from([0x00]), mldsaPk])).slice(0, ADDRESS_SIZE);
    return bech32mEncode(HRP, hash20);
}

/**
 * Parse a bts1 address back to its 20-byte hash payload.
 *
 * @param {string} addr - bech32m address
 * @returns {Buffer} 20-byte hash payload
 */
export function parsePqAddress(addr) {
    assert(typeof addr === "string", "address must be a string");
    const {hrp, data} = bech32mDecode(addr);
    assert.strictEqual(hrp, HRP, `expected HRP "${HRP}", got "${hrp}"`);
    assert(
        data.length === ADDRESS_SIZE,
        `expected ${ADDRESS_SIZE}-byte payload, got ${data.length}`
    );
    return Buffer.from(data);
}
