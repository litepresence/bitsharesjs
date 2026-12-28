/**
 * SDK-1: TransactionBuilder.sign() dispatch.
 *
 * PQ signers (PublicKeyVariant added via add_signer with pqKeyMaterial) must
 * emit a tag-3 hybrid envelope [65B classical compact][4627B ML-DSA-87] =
 * 4692 bytes into `this.pq_signatures` with NO classical 65-byte fallback
 * pushed to `this.signatures`. Classical signers keep 65-byte signatures.
 */

import "regenerator-runtime/runtime";
import {describe, it} from "mocha";
import assert from "assert";
import TransactionBuilder from "../lib/chain/src/TransactionBuilder";
import {
    setPolicyTier,
    mldsa87KeygenFromSeed,
    mldsa87Verify,
    hybridLegDigest,
} from "../lib/ecc/src/pq";
import {PrivateKey, hash} from "../lib/ecc";
import {PublicKeyVariant} from "../lib/ecc";

const CHAIN_ID = "aa".repeat(32); // 32-byte chain id as hex

function buildFinalizedBuilder() {
    const tr = new TransactionBuilder();
    tr.expiration = 1600000000;
    tr.ref_block_num = 1;
    tr.ref_block_prefix = 0x01020304;
    tr.add_type_operation("transfer", {
        fee: {amount: 0, asset_id: 0},
        from: "1.2.1",
        to: "1.2.2",
        amount: {amount: 50000, asset_id: "1.3.0"},
    });
    return tr;
}

describe("SDK-1: TransactionBuilder.sign() PQ dispatch", function () {
    before(function () {
        // @noble/post-quantum signing is blocked in the default 'high-value'
        // tier; enable 'verification' tier for this test suite only.
        setPolicyTier("verification");
    });

    it("emits a tag-3 hybrid envelope for a PQ signer and a 65B classical signature only for a classical signer", async function () {
        const classicalKey = PrivateKey.fromSeed("sdk-1-dispatch-classical");
        const pq = await mldsa87KeygenFromSeed(Buffer.alloc(32, 0xee));
        const pqKeyRef = hash.sha384(pq.publicKey).slice(0, 32);
        const pqPublicKey = PublicKeyVariant.fromObject([0, pq.publicKey]);

        const tr = buildFinalizedBuilder();
        await tr.finalize();

        tr.add_signer(classicalKey, classicalKey.toPublicKey());
        tr.add_signer(
            PrivateKey.fromSeed("sdk-1-dispatch-pq-leg"),
            pqPublicKey,
            {
                pqPrivateKey: pq.secretKey,
                pqKeyRef,
            }
        );

        await tr.sign(CHAIN_ID);

        // classical signer: exactly one 65-byte classical signature
        assert.equal(tr.signatures.length, 1, "exactly one classical signature");
        assert.equal(
            tr.signatures[0].length,
            65,
            "classical signature must be 65 bytes"
        );

        // PQ signer: exactly one tag-3 hybrid envelope, no classical fallback
        assert.equal(tr.pq_signatures.length, 1, "exactly one PQ signature");
        const variant = tr.pq_signatures[0];
        assert.equal(variant.type, 3, "envelope tag must be 3 (Hybrid)");
        assert.equal(
            variant.sig.length,
            4692,
            "hybrid envelope must be 65 + 4627 = 4692 bytes"
        );
        assert.equal(
            variant.sig.slice(0, 65).length,
            65,
            "first 65 bytes must be the classical compact signature"
        );
        assert.equal(
            variant.sig.slice(65).length,
            4627,
            "last 4627 bytes must be the ML-DSA-87 signature"
        );

        // ML-DSA leg verifies over the hybrid leg digest that was actually
        // signed (the classical leg bytes are embedded in the envelope).
        const txDigest = hash.sha256(
            Buffer.concat([Buffer.from(CHAIN_ID, "hex"), tr.tr_buffer])
        );
        const legDigest = hybridLegDigest(
            CHAIN_ID,
            txDigest.toString("hex"),
            variant.sig.slice(0, 65),
            pqKeyRef
        );
        assert.equal(legDigest.length, 48, "leg digest must be 48 bytes");
        const ok = await mldsa87Verify(
            pq.publicKey,
            legDigest,
            variant.sig.slice(65)
        );
        assert.equal(ok, true, "ML-DSA leg must verify over the leg digest");
    });

    it("throws when a PQ signer lacks pqKeyMaterial and pushes nothing", async function () {
        const pqPublicKey = PublicKeyVariant.fromObject([
            0,
            Buffer.alloc(2592, 0x01),
        ]);

        const tr = buildFinalizedBuilder();
        await tr.finalize();

        const pk = PrivateKey.fromSeed("sdk-1-dispatch-nopq");
        tr.add_signer(pk, pqPublicKey); // no pqKeyMaterial

        await assert.rejects(
            tr.sign(CHAIN_ID),
            /PQ signer requires pqPrivateKey\/pqKeyRef/
        );

        assert.equal(tr.pq_signatures.length, 0, "no PQ signature pushed");
        assert.equal(tr.signatures.length, 0, "no classical signature pushed");
        assert.ok(!tr.signed, "transaction must not be marked signed");
    });
});
