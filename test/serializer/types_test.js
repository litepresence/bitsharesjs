import Convert from "../../lib/serializer/src/convert";
import {Long} from "bytebuffer";

import assert from "assert";
import p from "../../lib/serializer/src/precision";
import th from "./test_helper";

import {types} from "../../lib";
import {ChainConfig} from "bitsharesjs-ws";

describe("types", function () {
    it("vote_id", function () {
        var toHex = function (id) {
            var vote = types.vote_id.fromObject(id);
            return Convert(types.vote_id).toHex(vote);
        };
        assert.equal("ff000000", toHex("255:0"));
        assert.equal("00ffffff", toHex("0:" + 0xffffff));
        var out_of_range = function (id) {
            try {
                toHex(id);
                return assert(false, "should have been out of range");
            } catch (e) {
                return assert(e.message.indexOf("out of range") !== -1);
            }
        };
        out_of_range("0:" + (0xffffff + 1));
        out_of_range("256:0");
    });

    it("set sort", function () {
        var bool_set = types.set(types.bool);
        // Note, 1,0 sorts to 0,1
        assert.equal("020001", Convert(bool_set).toHex([1, 0]));
        th.error("duplicate (set)", function () {
            return Convert(bool_set).toHex([1, 1]);
        });
    });

    it("string sort", function () {
        var setType = types.set(types.string);
        var set = setType.fromObject(["a", "z", "m"]);
        var setObj = setType.toObject(set);
        assert.deepEqual(["a", "m", "z"], setObj, "not sorted");
    });

    it("map sort", function () {
        var bool_map = types.map(types.bool, types.bool);
        // 1,1 0,0   sorts to   0,0  1,1
        assert.equal(
            "0200000101",
            Convert(bool_map).toHex([
                [1, 1],
                [0, 0],
            ])
        );
        th.error("duplicate (map)", function () {
            return Convert(bool_map).toHex([
                [1, 1],
                [1, 1],
            ]);
        });
    });

    before(function () {
        ChainConfig.setPrefix("TEST");
    });

    it("public_key sort", function () {
        let mapType = types.map(types.public_key, types.uint16);
        let map = mapType.fromObject([
            //not sorted
            ["TEST6FHYdi17RhcUXJZr5fxZm1wvVCpXPekiHeAEwRHSEBmiR3yceK", 0],
            ["TEST5YdgWfAejDdSuq55xfguqFTtbRKLi2Jcz1YtTsCzYgdUYXs92c", 0],
            ["TEST7AGnzGCAGVfFnyvPziN67mfuHx9rx89r2zVoRGW1Aawim1f3Qt", 0],
        ]);
        let mapObject = mapType.toObject(map);
        assert.deepEqual(mapObject, [
            // sorted ascending by raw public_key bytes, matching core's
            // public_key_type operator< (not by base58 string or address).
            ["TEST5YdgWfAejDdSuq55xfguqFTtbRKLi2Jcz1YtTsCzYgdUYXs92c", 0],
            ["TEST6FHYdi17RhcUXJZr5fxZm1wvVCpXPekiHeAEwRHSEBmiR3yceK", 0],
            ["TEST7AGnzGCAGVfFnyvPziN67mfuHx9rx89r2zVoRGW1Aawim1f3Qt", 0],
        ]);
    });

    it("type_id sort", function () {
        // map (protocol_id_type "account"), (uint16)
        let t = types.map(types.protocol_id_type("account"), types.uint16);
        assert.deepEqual(
            t.fromObject([
                [1, 1],
                [0, 0],
            ]),
            [
                [0, 0],
                [1, 1],
            ],
            "did not sort"
        );
        assert.deepEqual(
            t.fromObject([
                [0, 0],
                [1, 1],
            ]),
            [
                [0, 0],
                [1, 1],
            ],
            "did not sort"
        );
    });

    it("precision number strings", function () {
        var check = function (input_string, precision, output_string) {
            return assert.equal(
                output_string,
                p._internal.decimal_precision_string(input_string, precision)
            );
        };

        check(
            "12345678901234567890123456789012345678901234567890.12345",
            5,
            "1234567890123456789012345678901234567890123456789012345"
        );
        check("", 0, "0");
        check("0", 0, "0");
        check("-0", 0, "0");
        check("-00", 0, "0");
        check("-0.0", 0, "0");
        check("-", 0, "0");
        check("1", 0, "1");
        check("11", 0, "11");

        overflow(function () {
            return check(".1", 0, "");
        });
        overflow(function () {
            return check("-.1", 0, "");
        });
        overflow(function () {
            return check("0.1", 0, "");
        });
        overflow(function () {
            return check("1.1", 0, "");
        });
        overflow(function () {
            return check("1.11", 1, "");
        });

        check("", 1, "00");
        check("1", 1, "10");
        check("1.1", 1, "11");
        check("-1", 1, "-10");
        check("-1.1", 1, "-11");
    });

    it("precision number long", function () {
        assert.equal(
            Long.MAX_VALUE.toString(),
            p.to_bigint64(Long.MAX_VALUE.toString(), 0).toString(),
            "to_bigint64 MAX_VALUE mismatch"
        );

        // Signed
        // Long.MAX_VALUE.toString()    =  9223372036854775807
        // Long.MAX_VALUE.toString() +1 =  9223372036854775808
        // Unsigned
        // Long.MAX_VALUE.toString()    = 18446744073709551615
        // Long.MAX_VALUE.toString() +1 = 18446744073709551616

        overflow(function () {
            return p.to_bigint64("18446744073709551616", 0);
        });

        assert.equal("0", p.to_string64(Long.ZERO, 0));
        assert.equal("00", p.to_string64(Long.ZERO, 1));

        overflow(function () {
            return p.to_bigint64("184467440737095516155", 1);
        });
    });

    it("defaults to current format and scoped_pq_format switches and restores", function () {
        const gated = types.pq_gated(types.uint16);

        // Default format is "current": gated fields emit their inner type.
        assert.equal(
            Convert(gated).toHex(42),
            "2a00",
            "default current format serializes inner type"
        );

        // scoped_pq_format switches to "legacy": emits zero bytes.
        types.scoped_pq_format("legacy", function () {
            assert.equal(
                Convert(gated).toHex(42),
                "",
                "legacy format emits zero bytes for pq_gated"
            );
        });

        // Format is restored to current after scoped_pq_format returns.
        assert.equal(
            Convert(gated).toHex(42),
            "2a00",
            "format restored to current after scoped_pq_format"
        );
    });

    it("scoped_pq_format restores format even when callback throws", function () {
        const gated = types.pq_gated(types.uint16);

        assert.throws(function () {
            types.scoped_pq_format("legacy", function () {
                throw new Error("boom");
            });
        }, /boom/);

        // Format restored despite exception (back to current default)
        assert.equal(
            Convert(gated).toHex(42),
            "2a00",
            "format restored to current after exception in scoped_pq_format"
        );
    });

    it("scoped_pq_format supports nested scopes", function () {
        const gated = types.pq_gated(types.uint16);

        types.scoped_pq_format("legacy", function () {
            assert.equal(
                Convert(gated).toHex(42),
                "",
                "outer legacy scope: zero bytes"
            );
            types.scoped_pq_format("current", function () {
                assert.equal(
                    Convert(gated).toHex(42),
                    "2a00",
                    "inner current scope: serializes inner type"
                );
            });
            assert.equal(
                Convert(gated).toHex(42),
                "",
                "back to outer legacy scope: zero bytes"
            );
        });

        assert.equal(
            Convert(gated).toHex(42),
            "2a00",
            "fully restored to current default after nested scopes"
        );
    });

    it("scoped_pq_format isolates interleaved async serializers", async function () {
        const gated = types.pq_gated(types.uint16);
        const tick = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

        const legacyTask = types.scoped_pq_format("legacy", async function () {
            await tick(5);
            const first = Convert(gated).toHex(42);
            await tick(20);
            return [first, Convert(gated).toHex(43)];
        });
        const currentTask = types.scoped_pq_format("current", async function () {
            await tick(10);
            const first = Convert(gated).toHex(42);
            await tick(20);
            return [first, Convert(gated).toHex(43)];
        });

        const [legacyResult, currentResult] = await Promise.all([
            legacyTask,
            currentTask,
        ]);
        assert.deepEqual(legacyResult, ["", ""]);
        assert.deepEqual(currentResult, ["2a00", "2b00"]);
        // Outside both scopes the default current format is intact.
        assert.equal(Convert(gated).toHex(99), "6300");
    });
});

var overflow = function (f) {
    return th.error("overflow", f);
};
