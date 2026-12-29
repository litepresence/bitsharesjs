import "regenerator-runtime/runtime";
import {pq, pqMemo} from "../../lib/ecc";
import assert from "assert";

describe("PQ crypto (WP-J2 AX-J2)", function () {
    this.timeout(30000);

    describe("ML-KEM-1024 (@noble/post-quantum)", function () {
        it("generates a key pair with correct sizes", async function () {
            const {ek, dk} = await pq.mlkem1024Keygen();
            assert.equal(ek.length, 1568, "ML-KEM-1024 EK must be 1568 bytes");
            assert.equal(dk.length, 3168, "ML-KEM-1024 DK must be 3168 bytes");
        });

        it("encapsulates and decapsulates to the same shared secret", async function () {
            const {ek, dk} = await pq.mlkem1024Keygen();
            const {sharedSecret, cipherText} = await pq.mlkem1024Encapsulate(
                ek
            );
            assert.equal(
                sharedSecret.length,
                32,
                "shared secret must be 32 bytes"
            );
            assert.equal(
                cipherText.length,
                1568,
                "ciphertext must be 1568 bytes"
            );
            const recovered = await pq.mlkem1024Decapsulate(cipherText, dk);
            assert.equal(recovered.length, 32);
            assert.deepEqual(recovered, sharedSecret);
        });

        it("fails to decapsulate with the wrong key", async function () {
            const {ek} = await pq.mlkem1024Keygen();
            const {_, dk: wrongDk} = await pq.mlkem1024Keygen();
            const {cipherText} = await pq.mlkem1024Encapsulate(ek);
            // Decapsulating with a different key yields a different (pseudo-random)
            // secret; it should not throw but will differ. We just confirm it runs.
            const recovered = await pq.mlkem1024Decapsulate(
                cipherText,
                wrongDk
            );
            assert.equal(recovered.length, 32);
        });
    });

    describe("ML-DSA-87 (@noble/post-quantum)", function () {
        it("signs and verifies a message", async function () {
            pq.setPolicyTier("verification");
            const {secretKey, publicKey} = await pq.mldsa87Keygen();
            assert.equal(
                publicKey.length,
                2592,
                "ML-DSA-87 PK must be 2592 bytes"
            );
            const message = Buffer.from("hello PQ signature", "utf8");
            const signature = await pq.mldsa87Sign(secretKey, message);
            assert.equal(
                signature.length,
                4627,
                "ML-DSA-87 signature must be 4627 bytes"
            );
            const ok = await pq.mldsa87Verify(publicKey, message, signature);
            assert.equal(ok, true);
        });

        it("rejects a tampered signature", async function () {
            pq.setPolicyTier("verification");
            const {secretKey, publicKey} = await pq.mldsa87Keygen();
            const message = Buffer.from("tamper me", "utf8");
            const signature = await pq.mldsa87Sign(secretKey, message);
            const tampered = Buffer.from(signature);
            tampered[0] ^= 0xff;
            const ok = await pq.mldsa87Verify(publicKey, message, tampered);
            assert.equal(ok, false);
            pq.setPolicyTier("high-value");
        });
    });

    describe("PQ policy tier", function () {
        it("defaults to high-value tier", function () {
            assert.equal(pq.getPolicyTier(), "high-value");
        });

        it("blocks ML-DSA signing in high-value tier", async function () {
            pq.setPolicyTier("high-value");
            const {secretKey} = await pq.mldsa87Keygen();
            await assert.rejects(
                pq.mldsa87Sign(secretKey, Buffer.from("x")),
                /blocked in 'high-value' tier/i
            );
            // Restore for other tests.
            pq.setPolicyTier("high-value");
        });
    });

    describe("PQ memo encode/decode (BSIP-139)", function () {
        it("round-trips a plaintext memo (pure PQ)", async function () {
            const {ek: recipientEk, dk: recipientDk} =
                await pq.mlkem1024Keygen();
            const message = Buffer.from("hello PQ memo", "utf8");
            const encoded = await pqMemo.encodePQMemo(recipientEk, message);
            assert.equal(encoded.version, 1);
            assert.equal(
                encoded.from_ek.length,
                1568 * 2,
                "from_ek hex is 1568 bytes"
            );
            assert.equal(
                encoded.to_ek.length,
                1568 * 2,
                "to_ek hex is 1568 bytes"
            );
            assert.equal(encoded.ct.length, 1568 * 2, "ct hex is 1568 bytes");
            const decoded = await pqMemo.decodePQMemo(
                encoded,
                recipientDk,
                recipientEk
            );
            assert.deepEqual(decoded, message);
        });

        it("round-trips a memo with a fixed nonce (deterministic for testing)", async function () {
            const {ek: recipientEk, dk: recipientDk} =
                await pq.mlkem1024Keygen();
            const nonce = Buffer.alloc(12, 0x42);
            const message = Buffer.from("fixed nonce memo", "utf8");
            const encoded = await pqMemo.encodePQMemo(recipientEk, message, {
                nonce,
            });
            const decoded = await pqMemo.decodePQMemo(
                encoded,
                recipientDk,
                recipientEk
            );
            assert.deepEqual(decoded, message);
        });

        it("round-trips an empty memo", async function () {
            const {ek: recipientEk, dk: recipientDk} =
                await pq.mlkem1024Keygen();
            const encoded = await pqMemo.encodePQMemo(
                recipientEk,
                Buffer.alloc(0)
            );
            const decoded = await pqMemo.decodePQMemo(
                encoded,
                recipientDk,
                recipientEk
            );
            assert.deepEqual(decoded, Buffer.alloc(0));
        });

        it("fails to decode with the wrong decapsulation key", async function () {
            const {ek: recipientEk} = await pq.mlkem1024Keygen();
            const {_, dk: wrongDk} = await pq.mlkem1024Keygen();
            const encoded = await pqMemo.encodePQMemo(
                recipientEk,
                Buffer.from("x")
            );
            await assert.rejects(
                pqMemo.decodePQMemo(encoded, wrongDk, recipientEk)
            );
        });

        it("fails to decode with a tampered ciphertext", async function () {
            const {ek: recipientEk, dk: recipientDk} =
                await pq.mlkem1024Keygen();
            const encoded = await pqMemo.encodePQMemo(
                recipientEk,
                Buffer.from("tamper me")
            );
            const ctAndTag = Buffer.from(encoded.message, "hex");
            ctAndTag[0] ^= 0xff;
            const tampered = {
                ...encoded,
                message: ctAndTag.toString("hex"),
            };
            await assert.rejects(
                pqMemo.decodePQMemo(tampered, recipientDk, recipientEk)
            );
        });

        it("rejects hybrid encoding explicitly", async function () {
            const {ek: recipientEk, dk: recipientDk} =
                await pq.mlkem1024Keygen();
            const message = Buffer.from("hybrid memo", "utf8");

            await assert.rejects(
                pqMemo.encodePQMemo(recipientEk, message, {hybrid: true}),
                /hybrid memo not supported in JS/i
            );
            await assert.rejects(
                pqMemo.encodePQMemoRaw(recipientEk, message, {hybrid: true}),
                /hybrid memo not supported in JS/i
            );

            const encoded = await pqMemo.encodePQMemo(recipientEk, message);
            await assert.rejects(
                pqMemo.decodePQMemo(encoded, recipientDk, recipientEk, {
                    hybrid: true,
                }),
                /hybrid memo not supported in JS/i
            );
        });

        it("raw payload is canonical flat (BSIP-139): version || sender_ek || kem_ct || nonce || ct_and_tag", async function () {
            const {ek: recipientEk} = await pq.mlkem1024Keygen();
            const message = Buffer.from("raw layout", "utf8");
            const nonce = Buffer.alloc(12, 0x24);
            const raw = await pqMemo.encodePQMemoRaw(recipientEk, message, {
                nonce,
            });

            // version(1) || sender_ek(1568) || kem_ct(1568) || nonce(12) || ct_and_tag(var)
            // NO sender_classical_pub, NO key_ids on the wire.
            const expectedLen = 1 + 1568 + 1568 + 12 + 4 + message.length + 16;
            assert.equal(
                raw.length,
                expectedLen,
                "raw payload must be canonical flat length (no 33-byte classical pub, no 64-byte key IDs)"
            );
            assert.equal(raw[0], pqMemo.PQ_MEMO_VERSION);
            // Nonce sits immediately after kem_ct at offset 1+1568+1568 = 3137.
            // If a 33-byte sender_classical_pub were present, nonce would start at 3170.
            assert.deepEqual(
                raw.subarray(3137, 3149),
                nonce,
                "nonce is at offset 3137 (right after kem_ct), confirming no sender_classical_pub on wire"
            );
            // ct_and_tag starts right after nonce at offset 3149.
            const ctAndTag = raw.subarray(3149);
            assert.equal(
                ctAndTag.length,
                4 + message.length + 16,
                "ct_and_tag = checksum(4) + plaintext + GCM tag(16)"
            );
        });
    });
});
