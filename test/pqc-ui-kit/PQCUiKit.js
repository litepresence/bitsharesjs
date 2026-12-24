import "regenerator-runtime/runtime";
import {
    keyTypeBadge,
    TYPE_LABELS,
    TYPE_COLORS,
    migrationWizard,
    pqMemoComposer,
    feeEstimator,
    sunsetCountdown,
    formatCountdown,
    MS_PER_DAY,
} from "../../lib/pqc-ui-kit";
import assert from "assert";

describe("pqc-ui-kit components (WP-J4 AX-J4)", function () {
    describe("keyTypeBadge", function () {
        it("badges a BTSKEM key as PQ encapsulation", function () {
            const kemStr = "BTSKEM" + Buffer.alloc(1562, 0x07).toString("hex"); // 1568 bytes total
            const badge = keyTypeBadge(kemStr);
            assert.equal(badge.prefix, "BTSKEM");
            assert.equal(badge.isPQ, true);
            assert.equal(badge.kem, true);
            assert.equal(badge.label, "PQ memo/encapsulation key");
            assert.equal(badge.checksumAlgo, "SHA-384");
        });

        it("badges a BTSMLD key as PQ signature", function () {
            const mldStr = "BTSMLD" + Buffer.alloc(2586, 0x01).toString("hex"); // 2592 bytes total
            const badge = keyTypeBadge(mldStr);
            assert.equal(badge.prefix, "BTSMLD");
            assert.equal(badge.isPQ, true);
            assert.equal(badge.kem, false);
            assert.equal(badge.label, "PQ signing key (ML-DSA-87)");
            assert.equal(badge.checksumAlgo, "SHA-384");
        });

        it("badges a legacy key as secp256k1", function () {
            const badge = keyTypeBadge(
                "BTS" + Buffer.alloc(30, 0x02).toString("hex")
            );
            assert.equal(badge.prefix, "BTS");
            assert.equal(badge.isPQ, false);
            assert.equal(badge.label, "Legacy secp256k1");
            assert.equal(badge.checksumAlgo, "RIPEMD-160");
        });

        it("rejects non-string input", function () {
            assert.throws(
                () => keyTypeBadge(null),
                /keyString must be a string/
            );
        });
    });

    describe("TYPE_LABELS / TYPE_COLORS", function () {
        it("labels all five key types", function () {
            assert.equal(TYPE_LABELS[0], "Legacy secp256k1");
            assert.equal(TYPE_LABELS[1], "ML-DSA-87");
            assert.equal(TYPE_LABELS[4], "SHA-256 commitment");
        });

        it("colors PQ types teal and legacy gray", function () {
            assert.equal(TYPE_COLORS[1], "#0e7c7b");
            assert.equal(TYPE_COLORS[0], "#666666");
        });
    });

    describe("migrationWizard", function () {
        it("progresses idle -> generate-keys -> review -> confirm -> submit -> complete", function () {
            const w = migrationWizard({account: "1.2.101"});
            assert.equal(w.getState().step, "idle");

            w.transition("START");
            assert.equal(w.getState().step, "generate-keys");

            w.transition("KEYS_GENERATED", {
                mldsaPublicKey:
                    "BTSMLD" + Buffer.alloc(2586, 0x01).toString("hex"),
                mlkemPublicKey:
                    "BTSKEM" + Buffer.alloc(1562, 0x07).toString("hex"),
                fingerprint: "abcd1234",
            });
            assert.equal(w.getState().step, "review");
            assert.equal(w.getState().fingerprint, "abcd1234");

            w.transition("REVIEW_CONFIRMED");
            assert.equal(w.getState().step, "confirm");

            w.transition("SUBMIT", {fee: 50000});
            assert.equal(w.getState().step, "submit");

            w.transition("SUBMIT_SUCCESS");
            assert.equal(w.getState().step, "complete");
            assert.equal(w.getState().submitted, true);
            assert.equal(w.isComplete(), true);
        });

        it("reports error on submit failure", function () {
            const w = migrationWizard({account: "1.2.101"});
            w.transition("START");
            w.transition("KEYS_GENERATED", {
                mldsaPublicKey: "x",
                mlkemPublicKey: "y",
            });
            w.transition("REVIEW_CONFIRMED");
            w.transition("SUBMIT");
            w.transition("SUBMIT_FAILURE", {error: "network error"});
            assert.equal(w.getState().step, "error");
            assert.equal(w.getState().error, "network error");
            assert.equal(w.isError(), true);
        });

        it("requires an account to start", function () {
            const w = migrationWizard({});
            w.transition("START");
            assert.equal(w.getState().step, "error");
            assert.equal(w.getState().error, "account required");
        });

        it("reset returns to idle", function () {
            const w = migrationWizard({account: "1.2.101"});
            w.transition("START");
            w.transition("RESET");
            assert.equal(w.getState().step, "idle");
            assert.equal(w.getState().account, "1.2.101");
        });
    });

    describe("pqMemoComposer", function () {
        it("starts idle with empty message", function () {
            const c = pqMemoComposer();
            assert.equal(c.getState().status, "idle");
            assert.equal(c.getState().message, "");
            assert.equal(c.isEncrypted(), false);
        });

        it("sets recipient EK and message", function () {
            const c = pqMemoComposer();
            c.setRecipientEk(
                "BTSKEM" + Buffer.alloc(1562, 0x07).toString("hex")
            );
            c.setMessage("hello PQ memo");
            assert.equal(c.getState().recipientEk.slice(0, 6), "BTSKEM");
            assert.equal(c.getState().message, "hello PQ memo");
        });

        it("rejects non-BTSKEM recipient on encrypt", async function () {
            const c = pqMemoComposer();
            c.setRecipientEk(
                "BTSMLD" + Buffer.alloc(2586, 0x01).toString("hex")
            );
            await c.encrypt(async () => ({}));
            assert.equal(c.hasError(), true);
            assert.equal(c.isEncrypted(), false);
        });

        it("encrypts successfully with a valid BTSKEM key", async function () {
            const c = pqMemoComposer();
            c.setRecipientEk(
                "BTSKEM" + Buffer.alloc(1562, 0x07).toString("hex")
            );
            c.setMessage("test memo");
            await c.encrypt(async () => ({
                version: 1,
                message: "deadbeef",
                nonce: "123",
                from_ek: "abc",
                to_ek: "def",
                ct: "ghi",
            }));
            assert.equal(c.isEncrypted(), true);
            assert.equal(c.getState().memo.message, "deadbeef");
        });

        it("clear resets to idle", function () {
            const c = pqMemoComposer({
                recipientEk:
                    "BTSKEM" + Buffer.alloc(1562, 0x07).toString("hex"),
            });
            c.clear();
            assert.equal(c.getState().status, "idle");
            assert.equal(c.getState().message, "");
        });
    });

    describe("feeEstimator", function () {
        it("estimates a legacy transfer fee", function () {
            const f = feeEstimator();
            const result = f.estimate({});
            // 60 bytes -> 1 KB -> base_fee(10000) + price_per_kbyte(1000)
            assert.equal(result.estimatedFee, 11000);
            assert.equal(result.bytes, 60);
            assert.equal(result.kilobytes, 1);
        });

        it("prices an ML-DSA-87 signature higher", function () {
            const f = feeEstimator();
            // Legacy signature is not a variant signature; use default case (type 99)
            const legacy = f.estimate({variantSignatures: [{type: 99}]});
            // ML-DSA-87 is variant signature type 0
            const pq = f.estimate({variantSignatures: [{type: 0}]});
            assert(
                pq.bytes > legacy.bytes,
                "PQ signature should add more bytes"
            );
            assert(pq.estimatedFee >= legacy.estimatedFee);
        });

        it("adds PQ memo overhead", function () {
            const f = feeEstimator();
            const without = f.estimate({});
            const withMemo = f.estimate({pqMemo: true});
            assert(withMemo.bytes > without.bytes);
            assert.equal(withMemo.breakdown.pqMemo, 3165); // 1+1568+1568+12+16
        });

        it("uses custom fee params", function () {
            const f = feeEstimator({base_fee: 50000, price_per_kbyte: 2000});
            const result = f.estimate({});
            assert.equal(result.baseFee, 50000);
            assert.equal(result.pricePerKbyte, 2000);
        });
    });

    describe("sunsetCountdown", function () {
        it("reports expired when sunset passed", function () {
            const cd = sunsetCountdown(Date.now() - 1000);
            assert.equal(cd.expired, true);
            assert.equal(cd.totalSeconds, 0);
            assert.equal(formatCountdown(cd), "Legacy sunset expired");
        });

        it("computes days/hours/minutes/seconds remaining", function () {
            const now = Date.now();
            const sunset = now + 90000; // 90 seconds from now
            const cd = sunsetCountdown(sunset, now);
            assert.equal(cd.expired, false);
            assert.equal(cd.minutes, 1);
            assert.equal(cd.seconds, 30);
        });

        it("computes days remaining for a far sunset", function () {
            const now = Date.now();
            const sunset = now + 2 * MS_PER_DAY + 3600000; // 2 days + 1 hour
            const cd = sunsetCountdown(sunset, now);
            assert.equal(cd.days, 2);
            assert.equal(cd.hours, 1);
        });

        it("rejects non-finite sunsetMs", function () {
            assert.throws(() => sunsetCountdown(NaN), /finite number/);
        });
    });
});
