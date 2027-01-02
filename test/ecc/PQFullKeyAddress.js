import assert from "assert";
import {pqAddress} from "../../lib/ecc";
const {deriveFullKeyAddress, parseFullKeyAddress, bech32mDecode, bech32mEncode} = pqAddress;

const ML_DSA_87_PUBLIC_KEY_SIZE = 2592;
const ML_KEM_1024_EK_LEN = 1568;

const PK_42 = Buffer.from("42".repeat(2592), "hex");
const EK_43 = Buffer.from("43".repeat(1568), "hex");

describe("bts1k full-key codec (WP-F3)", function () {
    it("derives the bts1k address from ML-DSA-87 pk and ML-KEM-1024 ek", function () {
        const addr = deriveFullKeyAddress(PK_42, EK_43);
        assert.strictEqual(addr.slice(0, 5), "bts1k");
        assert.ok(addr.length > 42);
    });

    it("parses a valid bts1k address back to PK and EK", function () {
        const addr = deriveFullKeyAddress(
            Buffer.from("42".repeat(2592), "hex"),
            Buffer.from("43".repeat(1568), "hex")
        );
        const {mldsaPk, mlkemEk} = parseFullKeyAddress(addr);
        assert.strictEqual(mldsaPk.length, 2592);
        assert.strictEqual(mlkemEk.length, 1568);
    });

    it("round-trips derive then parse", function () {
        const addr = deriveFullKeyAddress(
            Buffer.from("42".repeat(2592), "hex"),
            Buffer.from("43".repeat(1568), "hex")
        );
        const {mldsaPk, mlkemEk} = parseFullKeyAddress(addr);
        assert.deepStrictEqual(mldsaPk, Buffer.from("42".repeat(2592), "hex"));
        assert.deepStrictEqual(mlkemEk, Buffer.from("43".repeat(1568), "hex"));
    });

    it("rejects a wrong HRP", function () {
        const addr = deriveFullKeyAddress(
            Buffer.from("42".repeat(2592), "hex"),
            Buffer.from("43".repeat(1568), "hex")
        );
        const badAddr = "bc1k" + addr.slice(5);
        assert.throws(() => parseFullKeyAddress(badAddr));
    });

    it("rejects a wrong payload length", function () {
        assert.throws(() => parseFullKeyAddress("bts1k" + "0".repeat(100)));
    });

    it("rejects wrong ML-DSA tag", function () {
        const addr = deriveFullKeyAddress(
            Buffer.from("42".repeat(2592), "hex"),
            Buffer.from("43".repeat(1568), "hex")
        );
        const {data} = bech32mDecode(addr);
        const badData = Buffer.from([0x01, ...data.slice(1)]);
        const badAddr = bech32mEncode("bts1k", badData);
        assert.throws(() => parseFullKeyAddress(badAddr));
    });

    it("rejects wrong ML-KEM tag", function () {
        const addr = deriveFullKeyAddress(
            Buffer.from("42".repeat(2592), "hex"),
            Buffer.from("43".repeat(1568), "hex")
        );
        const {data} = bech32mDecode(addr);
        const tagIdx = 1 + 2592;
        const badData = Buffer.from(data);
        badData[tagIdx] = 0x01;
        const badAddr = bech32mEncode("bts1k", badData);
        assert.throws(() => parseFullKeyAddress(badAddr));
    });

    it("rejects wrong ML-DSA key size", function () {
        const shortPk = Buffer.from("42".repeat(2591), "hex");
        const ek = Buffer.from("43".repeat(1568), "hex");
        assert.throws(() => deriveFullKeyAddress(shortPk, ek));
    });

    it("rejects wrong ML-KEM key size", function () {
        const pk = Buffer.from("42".repeat(2592), "hex");
        const shortEk = Buffer.from("43".repeat(1567), "hex");
        assert.throws(() => deriveFullKeyAddress(pk, shortEk));
    });
});
