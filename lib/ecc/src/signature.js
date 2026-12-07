import {sha256} from "./hash";
import assert from "assert";
import PublicKey from "./PublicKey";
import {Point} from "@noble/secp256k1";
const Buffer = require("safe-buffer").Buffer;

// secp256k1 generator
const G = Point.BASE;

function bufferToBigint(buf) {
    return BigInt("0x" + Buffer.from(buf).toString("hex"));
}

function bigintToBuffer32(d) {
    const hex = d.toString(16).padStart(64, "0");
    return Buffer.from(hex, "hex");
}

function configureSecp() {
    const secp = require("@noble/secp256k1");
    const createHash = require("create-hash");
    const createHmac = require("create-hmac");
    secp.hashes.sha256 = (msg) => createHash("sha256").update(msg).digest();
    secp.hashes.hmacSha256 = (key, msg) =>
        createHmac("sha256", key).update(msg).digest();
    return secp;
}

const secp = configureSecp();
const {sign: nobleSign, verify: nobleVerify, recoverPublicKey: nobleRecover} = secp;

class Signature {
    constructor(r1, s1, i1) {
        this.r = r1;
        this.s = s1;
        this.i = i1;
        assert.equal(this.r != null, true, "Missing parameter");
        assert.equal(this.s != null, true, "Missing parameter");
        assert.equal(this.i != null, true, "Missing parameter");
    }

    static fromBuffer(buf) {
        var i, r, s;
        assert.equal(buf.length, 65, "Invalid signature length");
        i = buf.readUInt8(0);
        assert.equal(i - 27, (i - 27) & 7, "Invalid signature parameter");
        r = bufferToBigint(buf.slice(1, 33));
        s = bufferToBigint(buf.slice(33));
        return new Signature(r, s, i);
    }

    toBuffer() {
        var buf;
        buf = Buffer.alloc(65);
        buf.writeUInt8(this.i, 0);
        bigintToBuffer32(this.r).copy(buf, 1);
        bigintToBuffer32(this.s).copy(buf, 33);
        return buf;
    }

    recoverPublicKeyFromBuffer(buffer) {
        return this.recoverPublicKey(sha256(buffer));
    }

    /**
        @return {PublicKey}
    */
    recoverPublicKey(sha256_buffer) {
        let Q, e, i;
        e = bufferToBigint(sha256_buffer);
        i = this.i;
        i -= 27;
        i = i & 3;
        Q = recoverPubKey(e, this, i);
        return PublicKey.fromPoint(Q);
    }

    /**
        @param {Buffer} buf
        @param {PrivateKey} private_key
        @return {Signature}
    */
    static signBuffer(buf, private_key) {
        var _hash = sha256(buf);
        return Signature.signBufferSha256(_hash, private_key);
    }

    /** Sign a buffer of exactally 32 bytes in size (sha256(text))
        @param {Buffer} buf - 32 bytes binary
        @param {PrivateKey} private_key
        @return {Signature}
    */
    static signBufferSha256(buf_sha256, private_key) {
        if (buf_sha256.length !== 32 || !Buffer.isBuffer(buf_sha256))
            throw new Error("buf_sha256: 32 byte buffer requred");
        var ecsignature, i, nonce;
        i = null;
        nonce = 0;
        const privateKeyBytes = private_key.toBuffer(); // 32-byte bigint
        while (true) {
            ecsignature = nobleSign(buf_sha256, privateKeyBytes, {
                prehash: false
            });
            // ecsignature is Uint8Array 64 bytes: r(32) || s(32), low-s enforced
            const r = bufferToBigint(ecsignature.slice(0, 32));
            const s = bufferToBigint(ecsignature.slice(32));
            // recovery param: try all 4 and find the one matching the public key
            const pubKeyBytes = private_key.toPublicKey().toBuffer(); // compressed 33
            let foundI = null;
            for (let cand = 0; cand < 4; cand++) {
                try {
                    const compact = Buffer.concat([
                        Buffer.from([cand + 27]),
                        bigintToBuffer32(r),
                        bigintToBuffer32(s)
                    ]);
                    const recovered = nobleRecover(compact, buf_sha256, cand, {
                        prehash: false
                    });
                    if (Buffer.from(recovered).equals(pubKeyBytes)) {
                        foundI = cand;
                        break;
                    }
                } catch (e) {
                    continue;
                }
            }
            if (foundI === null) {
                nonce++;
                continue;
            }
            i = foundI;
            i += 4; // compressed
            i += 27; // compact
            break;
            if (nonce % 10 === 0) {
                console.log(
                    "WARN: " + nonce + " attempts to find canonical signature"
                );
            }
        }
        return new Signature(r, s, i);
    }

    static sign(string, private_key) {
        return Signature.signBuffer(Buffer.from(string), private_key);
    }

    /**
        @param {Buffer} un-hashed
        @param {./PublicKey}
        @return {boolean}
    */
    verifyBuffer(buf, public_key) {
        var _hash = sha256(buf);
        return this.verifyHash(_hash, public_key);
    }

    verifyHash(hash, public_key) {
        assert.equal(
            hash.length,
            32,
            "A SHA 256 should be 32 bytes long, instead got " + hash.length
        );
        const sigBytes = Buffer.concat([
            bigintToBuffer32(this.r),
            bigintToBuffer32(this.s)
        ]);
        const pubBytes = public_key.toBuffer(); // compressed 33
        return nobleVerify(sigBytes, hash, pubBytes, {prehash: false});
    }

    /* <HEX> */

    toByteBuffer() {
        var b;
        b = new ByteBuffer(
            ByteBuffer.DEFAULT_CAPACITY,
            ByteBuffer.LITTLE_ENDIAN
        );
        this.appendByteBuffer(b);
        return b.copy(0, b.offset);
    }

    static fromHex(hex) {
        return Signature.fromBuffer(Buffer.from(hex, "hex"));
    }

    toHex() {
        return this.toBuffer().toString("hex");
    }

    static signHex(hex, private_key) {
        var buf;
        buf = Buffer.from(hex, "hex");
        return Signature.signBuffer(buf, private_key);
    }

    verifyHex(hex, public_key) {
        var buf;
        buf = Buffer.from(hex, "hex");
        return this.verifyBuffer(buf, public_key);
    }
}

/**
 * Recover a public key from a signature.
 *
 * See SEC 1: Elliptic Curve Cryptography, section 4.1.6, "Public
 * Key Recovery Operation".
 */
function recoverPubKey(e, signature, i) {
    assert.strictEqual(i & 3, i, "Recovery param is more than two bits");

    var r = signature.r;
    var s = signature.s;

    assert(r.signum() > 0 && r < CURVE_N, "Invalid r value");
    assert(s.signum() > 0 && s < CURVE_N, "Invalid s value");

    // A set LSB signifies that the y-coordinate is odd
    var isYOdd = i & 1;

    // The more significant bit specifies whether we should use the
    // first or second candidate key.
    var isSecondKey = i >> 1;

    // 1.1 Let x = r + jn
    var x = isSecondKey ? r + CURVE_N : r;
    var R = curvePointFromX(isYOdd, x);

    // 1.4 Check that nR is at infinity
    var nR = R.multiply(CURVE_N);
    assert(R.is0() === false && nR.is0(), "nR is not a valid curve point");

    // Compute -e from e
    var eNeg = (CURVE_N - e) % CURVE_N;

    // 1.6.1 Compute Q = r^-1 (sR - eG)
    //               Q = r^-1 (sR + -eG)
    var rInv = modInverse(r, CURVE_N);

    var Q = R.multiply(s).add(G.multiply(eNeg)).multiply(rInv);

    return Q;
}

/**
 * Calculate pubkey extraction parameter.
 */
function calcPubKeyRecoveryParam(curve, e, signature, Q) {
    for (var i = 0; i < 4; i++) {
        var Qprime = recoverPubKey(e, signature, i);

        // 1.6.2 Verify Q
        if (Qprime.equals(Q)) {
            return i;
        }
    }

    throw new Error("Unable to find valid recovery factor");
}

function curvePointFromX(isYOdd, x) {
    // Recover point from x coordinate using @noble Point.fromBytes is not
    // directly possible (needs full encoding). Instead derive via
    // scalar multiplication: find the point on the curve with this x.
    // secp256k1: y^2 = x^3 + 7 mod p
    const p =
        BigInt(
            "0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F"
        );
    const x2 = (x * x) % p;
    const x3 = (x2 * x) % p;
    const rhs = (x3 + 7n) % p;
    // Tonelli-Shanks for p ≡ 3 (mod 4): y = rhs^((p+1)/4)
    const exp = (p + 1n) / 4n;
    let y = modPow(rhs, exp, p);
    if ((y % 2n) !== isYOdd) {
        y = p - y;
    }
    return Point.fromAffine(x, y);
}

function modInverse(a, m) {
    // extended euclid
    if (a < 0) a = (a % m + m) % m;
    let x = 0,
        lastx = 1;
    let y = 1,
        lasty = 0;
    let mm = m;
    while (mm !== 0n) {
        const q = a / mm;
        [a, mm] = [mm, a - q * mm];
        [x, lastx] = [lastx - q * x, x];
        [y, lasty] = [lasty - q * y, y];
    }
    return lastx;
}

function modPow(base, exp, mod) {
    let result = 1n;
    base = base % mod;
    while (exp > 0n) {
        if (exp % 2n === 1n) result = (result * base) % mod;
        base = (base * base) % mod;
        exp = exp / 2n;
    }
    return result;
}

export default Signature;
