import "regenerator-runtime/runtime";
import {
    WalletV2,
    WalletV2Error,
    WalletV2Locked,
    KeyError,
} from "../../lib/wallet/WalletV2";
import assert from "assert";
import fs from "fs";
import os from "os";
import path from "path";
import { PublicKeyVariant } from "../../lib/ecc";

const TEST_WIF = "5KQwrPbwdL6PhXujxW37FSSQZ1JiwsST4cqQzDeyXtP79zkvFD3";
const TEST_WIF_2 = "5KCBDTcyDqzsqehcb52tW5nU6pXife6V2rX9Yf7c3saYSzbDZ5W";

// Throwaway PQ public keys used only as key identifiers in the wallet.
const TEST_PUBKEY_VAR = new PublicKeyVariant(0, Buffer.alloc(2592, 0x11));
const TEST_PUBKEY = TEST_PUBKEY_VAR.toPublicKeyString();
const TEST_PUBKEY_2_VAR = new PublicKeyVariant(0, Buffer.alloc(2592, 0x22));
const TEST_PUBKEY_2 = TEST_PUBKEY_2_VAR.toPublicKeyString();

class MockV1Store {
    constructor(keys) {
        this._keys = dict(keys);
    }
    getPublicKeys() {
        return Object.keys(this._keys);
    }
    getPrivateKeyForPublicKey(pub) {
        return this._keys[pub];
    }
}

function dict(obj) {
    return obj;
}

describe("Wallet v2 (WP-J3 AX-J3, Section 7.2)", function () {
    this.timeout(120000);

    let tmpdir;
    before(function () {
        tmpdir = fs.mkdtempSync(path.join(os.tmpdir(), "bts-wallet-v2-"));
    });

    function walletPath(name) {
        return path.join(tmpdir, name);
    }

    it("create -> save -> load -> unlock round trip", async function () {
        const p = walletPath("wallet.json");
        const w = await WalletV2.create("correct passphrase", p);
        assert.equal(w.locked, false);
        w.addKey(TEST_WIF, TEST_PUBKEY);
        w.addKey(TEST_WIF_2, TEST_PUBKEY_2);
        w.save(p);
        w.lock();
        assert.equal(w.locked, true);

        // reload from disk (locked)
        const w2 = WalletV2.load(p);
        assert.equal(w2.locked, true);
        assert.throws(() => w2.getPrivateKey(TEST_PUBKEY), WalletV2Locked);

        // unlock with correct passphrase
        await w2.unlock("correct passphrase");
        assert.equal(w2.locked, false);
        assert.equal(w2.getPrivateKey(TEST_PUBKEY), TEST_WIF);
        assert.equal(w2.getPrivateKey(TEST_PUBKEY_2), TEST_WIF_2);
        assert.deepEqual(
            new Set(w2.getPublicKeys()),
            new Set([TEST_PUBKEY, TEST_PUBKEY_2])
        );
    });

    it("wrong passphrase rejected and wallet stays locked", async function () {
        const p = walletPath("wallet2.json");
        await WalletV2.create("correct passphrase", p);
        const w = WalletV2.load(p);
        await assert.rejects(w.unlock("wrong passphrase"), WalletV2Error);
        assert.equal(w.locked, true);
    });

    it("unknown key raises KeyError", async function () {
        const p = walletPath("wallet3.json");
        await WalletV2.create("correct passphrase", p);
        const w = WalletV2.load(p);
        await w.unlock("correct passphrase");
        assert.throws(() => w.getPrivateKey(TEST_PUBKEY), KeyError);
    });

    it("locked operations raise before unlock", async function () {
        const p = walletPath("wallet4.json");
        await WalletV2.create("correct passphrase", p);
        const w = WalletV2.load(p);
        assert.throws(() => w.getPrivateKey(TEST_PUBKEY), WalletV2Locked);
        assert.throws(() => w.addKey(TEST_WIF, TEST_PUBKEY), WalletV2Locked);
    });

    it("file format version and kdf params", async function () {
        const p = walletPath("wallet5.json");
        await WalletV2.create("correct passphrase", p);
        const data = JSON.parse(fs.readFileSync(p, "utf8"));
        assert.equal(data.version, 2);
        assert.equal(data.kdf, "argon2id");
        assert.equal(data.kdf_params.memory_cost, 65536);
        assert.equal(data.kdf_params.time_cost, 3);
        assert.equal(data.kdf_params.parallelism, 1);
        assert.equal(data.kdf_params.length, 32);
        assert.equal(data.salt.length, 32); // 16 bytes hex
        assert.ok(data.master_key);
        assert.ok(data.keys);
    });

    it("import v1 from mock store", async function () {
        const v1 = new MockV1Store({
            [TEST_PUBKEY]: TEST_WIF,
            [TEST_PUBKEY_2]: TEST_WIF_2,
        });
        const p = walletPath("imported.json");
        const w = await WalletV2.importV1(v1, "v1-passphrase", "v2-passphrase", p);
        assert.equal(w.locked, false);
        assert.equal(w.getPrivateKey(TEST_PUBKEY), TEST_WIF);
        assert.equal(w.getPrivateKey(TEST_PUBKEY_2), TEST_WIF_2);
    });

    it("import_pq_memo_key / export_pq_memo_key round trip", async function () {
        const p = walletPath("wallet-pq.json");
        const w = await WalletV2.create("correct passphrase", p);

        // import a PQ memo key
        const imported = w.importKey(TEST_PUBKEY, "1.2.123");
        assert.equal(imported.public_key, TEST_PUBKEY);
        assert.equal(imported.account, "1.2.123");
        assert.equal(imported.is_mine, true);

        // export the same key
        const exported = w.export_pq_memo_key(TEST_PUBKEY);
        assert.equal(exported, TEST_PUBKEY);

        // snake_case alias
        const exported2 = w.export_key(TEST_PUBKEY);
        assert.equal(exported2, TEST_PUBKEY);

        // key is listed in getPqMemoKeys
        assert.ok(w.getPqMemoKeys().includes(TEST_PUBKEY));

        // isMinePqMemoKey returns true
        assert.ok(w.isMinePqMemoKey(TEST_PUBKEY));

        // getPqMemoKeyAccount returns the account
        assert.equal(w.getPqMemoKeyAccount(TEST_PUBKEY), "1.2.123");
    });

    it("export_pq_memo_key throws for unimported key", async function () {
        const p = walletPath("wallet-pq2.json");
        const w = await WalletV2.create("correct passphrase", p);

        assert.throws(() => w.export_pq_memo_key(TEST_PUBKEY), WalletV2Error);
        assert.throws(() => w.export_key(TEST_PUBKEY), WalletV2Error);
    });
});
