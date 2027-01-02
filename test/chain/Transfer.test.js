import "regenerator-runtime/runtime";
import assert from "assert";
import {Transfer, TransferError, send} from "../../lib/chain";

describe("Transfer.send facade (WP-F5)", function () {
    it("exports Transfer, TransferError, and send", function () {
        assert.strictEqual(typeof Transfer, "object");
        assert.strictEqual(typeof TransferError, "object");
        assert.strictEqual(typeof send, "function");
    });

    it("defines error taxonomy", function () {
        assert.strictEqual(TransferError.MEMO_KEY_REQUIRED, "MEMO_KEY_REQUIRED");
        assert.strictEqual(TransferError.NONCE_STALE, "NONCE_STALE");
        assert.strictEqual(TransferError.LATCH_NOT_ACTIVE, "LATCH_NOT_ACTIVE");
        assert.strictEqual(TransferError.INSUFFICIENT_KEY_BALANCE, "INSUFFICIENT_KEY_BALANCE");
        assert.strictEqual(TransferError.INSUFFICIENT_NOTES, "INSUFFICIENT_NOTES");
        assert.strictEqual(TransferError.SUBSIDY_UNAVAILABLE, "SUBSIDY_UNAVAILABLE");
        assert.strictEqual(TransferError.BINDING_MISMATCH, "BINDING_MISMATCH");
        assert.strictEqual(TransferError.ASSET_NOT_FOUND, "ASSET_NOT_FOUND");
        assert.strictEqual(TransferError.AUTH_MISSING, "AUTH_MISSING");
    });

    it("exports send as Transfer.transfer and Transfer.send", function () {
        const {Transfer: T} = require("../../lib/chain");
        assert.strictEqual(typeof T.send, "function");
        assert.strictEqual(typeof T.transfer, "function");
        assert.strictEqual(typeof T.Transfer, "function");
    });
});
