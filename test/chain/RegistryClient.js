import "regenerator-runtime/runtime";
import {
    RegistryClient,
    RegistryClientError,
    computeFingerprint,
    encodeRegistryEntry,
    decodeRegistryEntry,
} from "../../lib/chain/registry-client";
import {PublicKeyVariant} from "../../lib/ecc";
import assert from "assert";

describe("Registry client (WP-J3 AX-J3, BSIP-140)", function () {
    const kem = PublicKeyVariant.fromKemPublicKey(Buffer.alloc(1568, 0x07));
    const kemStr = kem.toKemString();

    describe("computeFingerprint", function () {
        it("derives an 8-hex-char fingerprint from a BTSKEM key", function () {
            const fp = computeFingerprint(kemStr);
            assert.equal(fp.length, 8);
            assert.equal(/^[0-9a-f]{8}$/.test(fp), true);
        });

        it("is deterministic", function () {
            assert.equal(
                computeFingerprint(kemStr),
                computeFingerprint(kemStr)
            );
        });

        it("differs for different keys", function () {
            const kem2 = PublicKeyVariant.fromKemPublicKey(
                Buffer.alloc(1568, 0x08)
            );
            assert.notEqual(
                computeFingerprint(kemStr),
                computeFingerprint(kem2.toKemString())
            );
        });
    });

    describe("encodeRegistryEntry / decodeRegistryEntry", function () {
        it("round-trips a registry entry", function () {
            const entry = {
                account: "1.2.101",
                pqMemoKey: kemStr,
                fingerprint: "my-fp",
                witnessQuorum: [],
            };
            const bytes = encodeRegistryEntry(entry);
            assert(Buffer.isBuffer(bytes));
            const back = decodeRegistryEntry(bytes);
            assert.equal(back.account, "1.2.101");
            assert.equal(back.pqMemoKey, kemStr);
            assert.equal(back.fingerprint, "my-fp");
            assert.deepEqual(back.witnessQuorum, []);
        });

        it("rejects missing account", function () {
            assert.throws(
                () => encodeRegistryEntry({pqMemoKey: kemStr}),
                RegistryClientError
            );
        });

        it("rejects missing pqMemoKey", function () {
            assert.throws(
                () => encodeRegistryEntry({account: "1.2.101"}),
                RegistryClientError
            );
        });

        it("rejects non-BTSKEM key", function () {
            assert.throws(
                () =>
                    encodeRegistryEntry({
                        account: "1.2.101",
                        pqMemoKey:
                            "BTSMLD7" + Buffer.alloc(2585, 0).toString("hex"),
                    }),
                RegistryClientError
            );
        });

        it("rejects invalid entry bytes", function () {
            assert.throws(
                () => decodeRegistryEntry(Buffer.from("not-json")),
                RegistryClientError
            );
        });
    });

    describe("RegistryClient with mock chain API", function () {
        const mockApi = {
            async get_registry_entry({account}) {
                if (account === "1.2.101") {
                    return {
                        account: "1.2.101",
                        pq_memo_key: kemStr,
                        fingerprint: "my-fp",
                    };
                }
                return null;
            },
        };
        const client = new RegistryClient(mockApi, {opId: 42});

        it("resolves memo key and fingerprint for an account", async function () {
            const result = await client.getMemoKey("1.2.101");
            assert.equal(result.account, "1.2.101");
            assert.equal(result.pqMemoKey, kemStr);
            assert.equal(result.fingerprint, "my-fp");
        });

        it("returns null when no entry exists", async function () {
            const result = await client.getMemoKey("1.2.999");
            assert.equal(result, null);
        });

        it("throws when API lacks the lookup method", function () {
            const badClient = new RegistryClient({}, {opId: 42});
            assert.rejects(
                badClient.getMemoKey("1.2.101"),
                RegistryClientError
            );
        });

        it("publishEntry builds custom operation data fields", function () {
            const entry = {
                account: "1.2.101",
                pqMemoKey: kemStr,
                fingerprint: "fp",
            };
            const opData = client.publishEntry("1.2.101", entry);
            assert.equal(opData.id, 42);
            assert.equal(opData.payer, "1.2.101");
            assert.deepEqual(opData.required_auths, ["1.2.101"]);
            assert.equal(Array.isArray(opData.data), true);
            const back = decodeRegistryEntry(Buffer.from(opData.data));
            assert.equal(back.account, "1.2.101");
            assert.equal(back.pqMemoKey, kemStr);
        });

        it("throws on publishEntry without opId", function () {
            const noIdClient = new RegistryClient(mockApi);
            assert.throws(
                () =>
                    noIdClient.publishEntry("1.2.101", {
                        account: "1.2.101",
                        pqMemoKey: kemStr,
                    }),
                RegistryClientError
            );
        });
    });
});
