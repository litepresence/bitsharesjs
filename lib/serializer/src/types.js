// Low-level types that make up operations

import v from "./SerializerValidation";
import fp from "./FastParser";

import ChainTypes from "../../chain/src/ChainTypes";
import ObjectId from "../../chain/src/ObjectId";

import {PublicKey, Address} from "../../ecc";
import {sha384} from "../../ecc/src/hash";
import {ChainConfig} from "bitsharesjs-ws";

import ByteBuffer from "bytebuffer";
import {decode as bs58Decode} from "bs58";
const Buffer = require("safe-buffer").Buffer;

var Types = {};

const HEX_DUMP = process.env.npm_config__graphene_serializer_hex_dump;

Types.uint8 = {
    fromByteBuffer(b) {
        return b.readUint8();
    },
    appendByteBuffer(b, object) {
        v.require_range(0, 0xff, object, `uint8 ${object}`);
        b.writeUint8(object);
        return;
    },
    fromObject(object) {
        v.require_range(0, 0xff, object, `uint8 ${object}`);
        return object;
    },
    toObject(object, debug = {}) {
        if (debug.use_default && object === undefined) {
            return 0;
        }
        v.require_range(0, 0xff, object, `uint8 ${object}`);
        return parseInt(object);
    },
};

Types.uint16 = {
    fromByteBuffer(b) {
        return b.readUint16();
    },
    appendByteBuffer(b, object) {
        v.require_range(0, 0xffff, object, `uint16 ${object}`);
        b.writeUint16(object);
        return;
    },
    fromObject(object) {
        v.require_range(0, 0xffff, object, `uint16 ${object}`);
        return object;
    },
    toObject(object, debug = {}) {
        if (debug.use_default && object === undefined) {
            return 0;
        }
        v.require_range(0, 0xffff, object, `uint16 ${object}`);
        return parseInt(object);
    },
};

Types.uint32 = {
    fromByteBuffer(b) {
        return b.readUint32();
    },
    appendByteBuffer(b, object) {
        v.require_range(0, 0xffffffff, object, `uint32 ${object}`);
        b.writeUint32(object);
        return;
    },
    fromObject(object) {
        v.require_range(0, 0xffffffff, object, `uint32 ${object}`);
        return object;
    },
    toObject(object, debug = {}) {
        if (debug.use_default && object === undefined) {
            return 0;
        }
        v.require_range(0, 0xffffffff, object, `uint32 ${object}`);
        return parseInt(object);
    },
};

var MIN_SIGNED_32 = -1 * Math.pow(2, 31);
var MAX_SIGNED_32 = Math.pow(2, 31) - 1;

Types.varint32 = {
    fromByteBuffer(b) {
        return b.readVarint32();
    },
    appendByteBuffer(b, object) {
        v.require_range(
            MIN_SIGNED_32,
            MAX_SIGNED_32,
            object,
            `uint32 ${object}`
        );
        b.writeVarint32(object);
        return;
    },
    fromObject(object) {
        v.require_range(
            MIN_SIGNED_32,
            MAX_SIGNED_32,
            object,
            `uint32 ${object}`
        );
        return object;
    },
    toObject(object, debug = {}) {
        if (debug.use_default && object === undefined) {
            return 0;
        }
        v.require_range(
            MIN_SIGNED_32,
            MAX_SIGNED_32,
            object,
            `uint32 ${object}`
        );
        return parseInt(object);
    },
};

Types.int64 = {
    fromByteBuffer(b) {
        return b.readInt64();
    },
    appendByteBuffer(b, object) {
        v.required(object);
        b.writeInt64(v.to_long(object));
        return;
    },
    fromObject(object) {
        v.required(object);
        return v.to_long(object);
    },
    toObject(object, debug = {}) {
        if (debug.use_default && object === undefined) {
            return "0";
        }
        v.required(object);
        return v.to_long(object).toString();
    },
};

Types.uint64 = {
    fromByteBuffer(b) {
        return b.readUint64();
    },
    appendByteBuffer(b, object) {
        b.writeUint64(v.to_long(v.unsigned(object), undefined, true));
        return;
    },
    fromObject(object) {
        return v.to_long(v.unsigned(object), undefined, true);
    },
    toObject(object, debug = {}) {
        if (debug.use_default && object === undefined) {
            return "0";
        }
        return v.to_long(object, undefined, true).toString();
    },
};

// Weight types matching core's authority wire format:
//   threshold=uint32, key weights=uint16 in ALL formats.
// Only pq_key_auths map is format-gated.
Types.pq_threshold_type = {
    fromByteBuffer(b) {
        return b.readUint32();
    },
    appendByteBuffer(b, object) {
        v.require_range(0, 0xffffffff, object, `pq_threshold ${object}`);
        b.writeUint32(object);
        return;
    },
    fromObject(object) {
        return object;
    },
    toObject(object, debug = {}) {
        if (debug.use_default && object === undefined) {
            return "0";
        }
        return parseInt(object);
    },
};

Types.pq_key_weight_type = {
    fromByteBuffer(b) {
        return b.readUint16();
    },
    appendByteBuffer(b, object) {
        v.require_range(0, 0xffff, object, `pq_key_weight ${object}`);
        b.writeUint16(object);
        return;
    },
    fromObject(object) {
        return object;
    },
    toObject(object, debug = {}) {
        if (debug.use_default && object === undefined) {
            return "0";
        }
        return parseInt(object);
    },
};

Types.varuint64 = {
    fromByteBuffer(b) {
        return b.readVarint64();
    },
    appendByteBuffer(b, object) {
        b.writeVarint64(v.to_long(v.unsigned(object), undefined, true));
        return;
    },
    fromObject(object) {
        return v.to_long(v.unsigned(object), undefined, true);
    },
    toObject(object, debug = {}) {
        if (debug.use_default && object === undefined) {
            return "0";
        }
        return v.to_long(object, undefined, true).toString();
    },
};

Types.string = {
    fromByteBuffer(b) {
        var b_copy;
        var len = b.readVarint32();
        (b_copy = b.copy(b.offset, b.offset + len)), b.skip(len);
        return Buffer.from(b_copy.toBinary(), "binary");
    },
    appendByteBuffer(b, object) {
        v.required(object);
        b.writeVarint32(object.length);
        b.append(object.toString("binary"), "binary");
        return;
    },
    fromObject(object) {
        v.required(object);
        return Buffer.from(object);
    },
    toObject(object, debug = {}) {
        if (debug.use_default && object === undefined) {
            return "";
        }
        return object.toString();
    },
};

Types.bytes = function (size) {
    return {
        fromByteBuffer(b) {
            if (size === undefined) {
                var b_copy;
                var len = b.readVarint32();
                if (b.offset + len > b.limit) {
                    throw new Error(
                        `Types.bytes: insufficient data, need ${len} bytes, have ${b.limit - b.offset}`
                    );
                }
                (b_copy = b.copy(b.offset, b.offset + len)), b.skip(len);
                return Buffer.from(b_copy.toBinary(), "binary");
            } else {
                if (b.offset + size > b.limit) {
                    throw new Error(
                        `Types.bytes(${size}): insufficient data, need ${size} bytes, have ${b.limit - b.offset}`
                    );
                }
                (b_copy = b.copy(b.offset, b.offset + size)), b.skip(size);
                return Buffer.from(b_copy.toBinary(), "binary");
            }
        },
        appendByteBuffer(b, object) {
            v.required(object);
            if (typeof object === "string") object = Buffer.from(object, "hex");

            if (size !== undefined && object.length !== size) {
                throw new Error(
                    `Types.bytes(${size}): expected ${size} bytes, got ${object.length}`
                );
            }
            if (size === undefined) {
                b.writeVarint32(object.length);
            }
            b.append(object.toString("binary"), "binary");
            return;
        },
        fromObject(object) {
            v.required(object);
            if (Buffer.isBuffer(object)) return object;

            return Buffer.from(object, "hex");
        },
        toObject(object, debug = {}) {
            if (debug.use_default && object === undefined) {
                var zeros = function (num) {
                    return new Array(num).join("00");
                };
                return zeros(size);
            }
            v.required(object);
            return object.toString("hex");
        },
    };
};

Types.bool = {
    fromByteBuffer(b) {
        return b.readUint8() === 1;
    },
    appendByteBuffer(b, object) {
        // supports boolean or integer
        b.writeUint8(JSON.parse(object) ? 1 : 0);
        return;
    },
    fromObject(object) {
        return JSON.parse(object) ? true : false;
    },
    toObject(object, debug = {}) {
        if (debug.use_default && object === undefined) {
            return false;
        }
        return JSON.parse(object) ? true : false;
    },
};

Types.void = {
    fromByteBuffer(_b) {
        throw new Error("(void) undefined type");
    },
    appendByteBuffer(_b, _object) {
        throw new Error("(void) undefined type");
    },
    fromObject(_object) {
        throw new Error("(void) undefined type");
    },
    toObject(object, debug = {}) {
        if (debug.use_default && object === undefined) {
            return undefined;
        }
        throw new Error("(void) undefined type");
    },
};

Types.array = function (st_operation) {
    return {
        fromByteBuffer(b) {
            var size = b.readVarint32();
            if (HEX_DUMP) {
                console.log("varint32 size = " + size.toString(16));
            }
            var result = [];
            for (
                var i = 0;
                0 < size ? i < size : i > size;
                0 < size ? i++ : i++
            ) {
                result.push(st_operation.fromByteBuffer(b));
            }
            return sortOperation(result, st_operation);
        },
        appendByteBuffer(b, object) {
            v.required(object);
            object = sortOperation(object, st_operation);
            b.writeVarint32(object.length);
            for (var i = 0, o; i < object.length; i++) {
                o = object[i];
                st_operation.appendByteBuffer(b, o);
            }
        },
        fromObject(object) {
            v.required(object);
            object = sortOperation(object, st_operation);
            var result = [];
            for (var i = 0, o; i < object.length; i++) {
                o = object[i];
                result.push(st_operation.fromObject(o));
            }
            return result;
        },
        toObject(object, debug = {}) {
            if (debug.use_default && object === undefined) {
                return [st_operation.toObject(object, debug)];
            }
            v.required(object);
            object = sortOperation(object, st_operation);

            var result = [];
            for (var i = 0, o; i < object.length; i++) {
                o = object[i];
                result.push(st_operation.toObject(o, debug));
            }
            return result;
        },
    };
};

Types.time_point_sec = {
    fromByteBuffer(b) {
        return b.readUint32();
    },
    appendByteBuffer(b, object) {
        if (typeof object !== "number")
            object = Types.time_point_sec.fromObject(object);

        b.writeUint32(object);
        return;
    },
    fromObject(object) {
        v.required(object);

        if (typeof object === "number") return object;

        if (object.getTime) return Math.floor(object.getTime() / 1000);

        if (typeof object !== "string")
            throw new Error("Unknown date type: " + object);

        if (/T[0-2][0-9]:[0-5][0-9]:[0-5][0-9]$/.test(object))
            object = object + "Z";

        return Math.floor(new Date(object).getTime() / 1000);
    },
    toObject(object, debug = {}) {
        if (debug.use_default && object === undefined)
            return new Date(0).toISOString().split(".")[0];

        v.required(object);

        if (typeof object === "string") return object;

        if (object.getTime) return object.toISOString().split(".")[0];

        var int = parseInt(object);
        v.require_range(0, 0xffffffff, int, `uint32 ${object}`);
        return new Date(int * 1000).toISOString().split(".")[0];
    },
};

Types.set = function (st_operation) {
    return {
        validate(array) {
            var dup_map = {};
            for (var i = 0, o; i < array.length; i++) {
                o = array[i];
                var ref;
                if (
                    ((ref = typeof o), ["string", "number"].indexOf(ref) >= 0)
                ) {
                    if (dup_map[o] !== undefined) {
                        throw new Error("duplicate (set)");
                    }
                    dup_map[o] = true;
                }
            }
            return sortOperation(array, st_operation);
        },
        fromByteBuffer(b) {
            var size = b.readVarint32();
            if (HEX_DUMP) {
                console.log("varint32 size = " + size.toString(16));
            }
            return this.validate(
                (() => {
                    var result = [];
                    for (
                        var i = 0;
                        0 < size ? i < size : i > size;
                        0 < size ? i++ : i++
                    ) {
                        result.push(st_operation.fromByteBuffer(b));
                    }
                    return result;
                })()
            );
        },
        appendByteBuffer(b, object) {
            if (!object) {
                object = [];
            }
            b.writeVarint32(object.length);
            var iterable = this.validate(object);
            for (var i = 0, o; i < iterable.length; i++) {
                o = iterable[i];
                st_operation.appendByteBuffer(b, o);
            }
            return;
        },
        fromObject(object) {
            if (!object) {
                object = [];
            }
            return this.validate(
                (() => {
                    var result = [];
                    for (var i = 0, o; i < object.length; i++) {
                        o = object[i];
                        result.push(st_operation.fromObject(o));
                    }
                    return result;
                })()
            );
        },
        toObject(object, debug = {}) {
            if (debug.use_default && object === undefined) {
                return [st_operation.toObject(object, debug)];
            }
            if (!object) {
                object = [];
            }
            return this.validate(
                (() => {
                    var result = [];
                    for (var i = 0, o; i < object.length; i++) {
                        o = object[i];
                        result.push(st_operation.toObject(o, debug));
                    }
                    return result;
                })()
            );
        },
    };
};

// global_parameters_update_operation current_fees
Types.fixed_array = function (count, st_operation) {
    return {
        fromByteBuffer: function (b) {
            var j, ref, results;
            results = [];
            for (j = 0, ref = count; j < ref; j += 1) {
                results.push(st_operation.fromByteBuffer(b));
            }
            return sortOperation(results, st_operation);
        },
        appendByteBuffer: function (b, object) {
            var j, ref;
            if (count !== 0) {
                v.required(object);
                object = sortOperation(object, st_operation);
            }
            for (j = 0, ref = count; j < ref; j += 1) {
                st_operation.appendByteBuffer(b, object[j]);
            }
        },
        fromObject: function (object) {
            var j, ref, results;
            if (count !== 0) {
                v.required(object);
            }
            results = [];
            for (j = 0, ref = count; j < ref; j += 1) {
                results.push(st_operation.fromObject(object[j]));
            }
            return results;
        },
        toObject: function (object, debug) {
            var i, j, k, ref, ref1, results, results1;
            if (debug == null) {
                debug = {};
            }
            if (debug.use_default && object === void 0) {
                results = [];
                for (j = 0, ref = count; j < ref; j += 1) {
                    results.push(st_operation.toObject(void 0, debug));
                }
                return results;
            }
            if (count !== 0) {
                v.required(object);
            }
            results1 = [];
            for (i = k = 0, ref1 = count; k < ref1; i = k += 1) {
                results1.push(st_operation.toObject(object[i], debug));
            }
            return results1;
        },
    };
};

/* Supports instance numbers (11) or object types (1.2.11).  Object type
Validation is enforced when an object type is used. */
var id_type = function (reserved_spaces, object_type) {
    v.required(reserved_spaces, "reserved_spaces");
    v.required(object_type, "object_type");
    return {
        fromByteBuffer(b) {
            return b.readVarint32();
        },
        appendByteBuffer(b, object) {
            v.required(object);
            if (object.resolve !== undefined) {
                object = object.resolve;
            }
            // convert 1.2.n into just n
            if (/^[0-9]+\.[0-9]+\.[0-9]+$/.test(object)) {
                object = v.get_instance(reserved_spaces, object_type, object);
            }
            b.writeVarint32(v.to_number(object));
            return;
        },
        fromObject(object) {
            v.required(object);
            if (object.resolve !== undefined) {
                object = object.resolve;
            }
            if (v.is_digits(object)) {
                return v.to_number(object);
            }
            return v.get_instance(reserved_spaces, object_type, object);
        },
        toObject(object, debug = {}) {
            var object_type_id = ChainTypes.object_type[object_type];
            if (debug.use_default && object === undefined) {
                return `${reserved_spaces}.${object_type_id}.0`;
            }
            v.required(object);
            if (object.resolve !== undefined) {
                object = object.resolve;
            }
            if (/^[0-9]+\.[0-9]+\.[0-9]+$/.test(object)) {
                object = v.get_instance(reserved_spaces, object_type, object);
            }

            return `${reserved_spaces}.${object_type_id}.` + object;
        },
    };
};

Types.protocol_id_type = function (name) {
    v.required(name, "name");
    return id_type(ChainTypes.reserved_spaces.protocol_ids, name);
};

Types.object_id_type = {
    fromByteBuffer(b) {
        return ObjectId.fromByteBuffer(b);
    },
    appendByteBuffer(b, object) {
        v.required(object);
        if (object.resolve !== undefined) {
            object = object.resolve;
        }
        object = ObjectId.fromString(object);
        object.appendByteBuffer(b);
        return;
    },
    fromObject(object) {
        v.required(object);
        if (object.resolve !== undefined) {
            object = object.resolve;
        }
        return ObjectId.fromString(object);
    },
    toObject(object, debug = {}) {
        if (debug.use_default && object === undefined) {
            return "0.0.0";
        }
        v.required(object);
        if (object.resolve !== undefined) {
            object = object.resolve;
        }
        object = ObjectId.fromString(object);
        return object.toString();
    },
};

Types.vote_id = {
    TYPE: 0x000000ff,
    ID: 0xffffff00,
    fromByteBuffer(b) {
        var value = b.readUint32();
        return {
            type: value & this.TYPE,
            id: value & this.ID,
        };
    },
    appendByteBuffer(b, object) {
        v.required(object);
        if (object === "string") object = Types.vote_id.fromObject(object);

        var value = (object.id << 8) | object.type;
        b.writeUint32(value);
        return;
    },
    fromObject(object) {
        v.required(object, "(type vote_id)");
        if (typeof object === "object") {
            v.required(object.type, "type");
            v.required(object.id, "id");
            return object;
        }
        v.require_test(/^[0-9]+:[0-9]+$/, object, `vote_id format ${object}`);
        var [type, id] = object.split(":");
        v.require_range(0, 0xff, type, `vote type ${object}`);
        v.require_range(0, 0xffffff, id, `vote id ${object}`);
        return {type, id};
    },
    toObject(object, debug = {}) {
        if (debug.use_default && object === undefined) {
            return "0:0";
        }
        v.required(object);
        if (typeof object === "string")
            object = Types.vote_id.fromObject(object);

        return object.type + ":" + object.id;
    },
    compare(a, b) {
        if (typeof a !== "object") a = Types.vote_id.fromObject(a);
        if (typeof b !== "object") b = Types.vote_id.fromObject(b);
        return parseInt(a.id) - parseInt(b.id);
    },
};

Types.optional = function (st_operation) {
    // Core's optional<void_t> is emitted as `optional(null)` by the
    // js_operation_serializer reflector (null_ext fields). Treat the literal
    // as the empty `void` codec so the optional wrapper is valid.
    if (st_operation === null) st_operation = Types.void;
    v.required(st_operation, "st_operation");
    return {
        fromByteBuffer(b) {
            if (!(b.readUint8() === 1)) {
                return undefined;
            }
            return st_operation.fromByteBuffer(b);
        },
        appendByteBuffer(b, object) {
            if (object !== null && object !== undefined) {
                b.writeUint8(1);
                st_operation.appendByteBuffer(b, object);
            } else {
                b.writeUint8(0);
            }
            return;
        },
        fromObject(object) {
            if (object === undefined) {
                return undefined;
            }
            return st_operation.fromObject(object);
        },
        toObject(object, debug = {}) {
            // toObject is only null save if use_default is true
            var result_object = (() => {
                if (!debug.use_default && object === undefined) {
                    return undefined;
                } else {
                    return st_operation.toObject(object, debug);
                }
            })();

            if (debug.annotate) {
                if (typeof result_object === "object") {
                    result_object.__optional = "parent is optional";
                } else {
                    result_object = {__optional: result_object};
                }
            }
            return result_object;
        },
    };
};

Types.extension = function (fields_def) {
    // fields_def is an array
    v.require_array(fields_def, (r) => {
        v.string(r.name);
        v.required(r.type, "st_operation");
    });
    //v.required(st_operation, "st_operation");
    return {
        fromByteBuffer(b) {
            let count = b.readVarint32();
            if (count === 0) {
                return undefined;
            }
            let o = {};
            if (count > fields_def.length) {
                throw new Error("two many fields");
            }
            while (count > 0) {
                let index = b.readVarint32();
                if (index >= fields_def.length) {
                    throw new Error("index out of range");
                }
                let operation = fields_def[index];
                o[operation.name] = operation.type.fromByteBuffer(b);
                count--;
            }
            return o;
            // return st_operation.fromByteBuffer(b);
        },
        appendByteBuffer(b, object) {
            //let tempBuffer = new Buffer([]);
            let tempBuffer = new ByteBuffer(
                ByteBuffer.DEFAULT_CAPACITY,
                ByteBuffer.LITTLE_ENDIAN
            );
            var count = 0;
            if (object) {
                fields_def.forEach((f, i) => {
                    if (
                        object[f.name] !== undefined &&
                        object[f.name] !== null
                    ) {
                        tempBuffer.writeVarint32(i);
                        f.type.appendByteBuffer(tempBuffer, object[f.name]);
                        count++;
                    }
                });
            }
            b.writeVarint32(count);
            tempBuffer.flip();
            b.append(tempBuffer);

            return;
        },
        fromObject(object) {
            if (object === undefined) {
                return undefined;
            }
            /*
            return st_operation.fromObject(object);
            */
            var result = {};
            fields_def.forEach((f) => {
                if (object[f.name] !== undefined && object[f.name] !== null) {
                    result[f.name] = f.type.fromObject(object[f.name]);
                }
            });
            return result;
        },
        toObject(object, debug = {}) {
            // toObject is only null save if use_default is true
            var result_object = (() => {
                if (object === undefined) {
                    return undefined;
                } else {
                    // return st_operation.toObject(object, debug);
                    let result = {};
                    fields_def.forEach((f) => {
                        if (
                            object[f.name] !== undefined &&
                            object[f.name] !== null
                        ) {
                            result[f.name] = f.type.toObject(
                                object[f.name],
                                debug
                            );
                        }
                    });
                    return result;
                }
            })();

            if (debug.annotate) {
                if (typeof result_object === "object") {
                    result_object.__optional = "parent is optional";
                } else {
                    result_object = {__optional: result_object};
                }
            }
            return result_object;
        },
    };
};

// Lazily build a codec on first use. Generated static_variants can be mutually
// recursive with the serializers that reference them (for example
// restriction.argument includes vector<restriction>), so the element list must
// not be evaluated until after the module has finished loading.
Types.lazy = function (factory) {
    var inner;
    function get() {
        if (!inner) inner = factory();
        return inner;
    }
    var proxy = {
        get nosort() {
            return get().nosort;
        },
        get st_operations() {
            return get().st_operations;
        },
        get compare() {
            return get().compare;
        },
        fromByteBuffer(b) {
            return get().fromByteBuffer(b);
        },
        appendByteBuffer(b, object) {
            return get().appendByteBuffer(b, object);
        },
        fromObject(object) {
            return get().fromObject(object);
        },
        toObject(object, debug = {}) {
            return get().toObject(object, debug);
        },
    };
    return proxy;
};

Types.static_variant = function (_st_operations) {
    return {
        nosort: true,
        st_operations: _st_operations,
        fromByteBuffer(b) {
            var type_id = b.readVarint32();
            var st_operation = this.st_operations[type_id];
            if (HEX_DUMP) {
                console.error(
                    `static_variant id 0x${type_id.toString(16)} (${type_id})`
                );
            }
            v.required(st_operation, `operation ${type_id}`);
            return [type_id, st_operation.fromByteBuffer(b)];
        },
        appendByteBuffer(b, object) {
            v.required(object);
            var type_id = object[0];
            var st_operation = this.st_operations[type_id];
            v.required(st_operation, `operation ${type_id}`);
            b.writeVarint32(type_id);
            st_operation.appendByteBuffer(b, object[1]);
            return;
        },
        fromObject(object) {
            v.required(object);
            var type_id = object[0];
            var st_operation = this.st_operations[type_id];
            v.required(st_operation, `operation ${type_id}`);
            return [type_id, st_operation.fromObject(object[1])];
        },
        toObject(object, debug = {}) {
            if (debug.use_default && object === undefined) {
                return [0, this.st_operations[0].toObject(undefined, debug)];
            }
            v.required(object);
            var type_id = object[0];
            var st_operation = this.st_operations[type_id];
            v.required(st_operation, `operation ${type_id}`);
            return [type_id, st_operation.toObject(object[1], debug)];
        },
    };
};

Types.map = function (key_st_operation, value_st_operation) {
    return {
        validate(array) {
            if (!Array.isArray(array)) {
                throw new Error("expecting array");
            }
            var dup_map = {};
            for (var i = 0, o; i < array.length; i++) {
                o = array[i];
                var ref;
                if (!(o.length === 2)) {
                    throw new Error("expecting two elements");
                }
                if (
                    ((ref = typeof o[0]),
                    ["number", "string"].indexOf(ref) >= 0)
                ) {
                    if (dup_map[o[0]] !== undefined) {
                        throw new Error("duplicate (map)");
                    }
                    dup_map[o[0]] = true;
                }
            }
            return sortOperation(array, key_st_operation);
        },

        fromByteBuffer(b) {
            var result = [];
            var end = b.readVarint32();
            for (var i = 0; 0 < end ? i < end : i > end; 0 < end ? i++ : i++) {
                result.push([
                    key_st_operation.fromByteBuffer(b),
                    value_st_operation.fromByteBuffer(b),
                ]);
            }
            return this.validate(result);
        },

        appendByteBuffer(b, object) {
            this.validate(object);
            b.writeVarint32(object.length);
            for (var i = 0, o; i < object.length; i++) {
                o = object[i];
                key_st_operation.appendByteBuffer(b, o[0]);
                value_st_operation.appendByteBuffer(b, o[1]);
            }
            return;
        },
        fromObject(object) {
            v.required(object);
            var result = [];
            for (var i = 0, o; i < object.length; i++) {
                o = object[i];
                result.push([
                    key_st_operation.fromObject(o[0]),
                    value_st_operation.fromObject(o[1]),
                ]);
            }
            return this.validate(result);
        },
        toObject(object, debug = {}) {
            if (debug.use_default && object === undefined) {
                return [
                    [
                        key_st_operation.toObject(undefined, debug),
                        value_st_operation.toObject(undefined, debug),
                    ],
                ];
            }
            v.required(object);
            object = this.validate(object);
            var result = [];
            for (var i = 0, o; i < object.length; i++) {
                o = object[i];
                result.push([
                    key_st_operation.toObject(o[0], debug),
                    value_st_operation.toObject(o[1], debug),
                ]);
            }
            return result;
        },
    };
};

Types.pair = function (first_st_operation, second_st_operation) {
    return {
        fromByteBuffer(b) {
            return [
                first_st_operation.fromByteBuffer(b),
                second_st_operation.fromByteBuffer(b),
            ];
        },
        appendByteBuffer(b, object) {
            v.required(object);
            first_st_operation.appendByteBuffer(b, object[0]);
            second_st_operation.appendByteBuffer(b, object[1]);
            return;
        },
        fromObject(object) {
            v.required(object);
            return [
                first_st_operation.fromObject(object[0]),
                second_st_operation.fromObject(object[1]),
            ];
        },
        toObject(object, debug = {}) {
            if (debug.use_default && object === undefined) {
                return [
                    first_st_operation.toObject(undefined, debug),
                    second_st_operation.toObject(undefined, debug),
                ];
            }
            v.required(object);
            return [
                first_st_operation.toObject(object[0], debug),
                second_st_operation.toObject(object[1], debug),
            ];
        },
    };
};

Types.public_key = {
    toPublic(object) {
        if (object.resolve !== undefined) {
            object = object.resolve;
        }
        if (object == null) {
            return object;
        }
        if (object.Q) {
            return object;
        }
        // Accept raw 33-byte Buffer for wire compatibility with C++ public_key_type
        if (Buffer.isBuffer(object) && object.length === 33) {
            return { toBuffer: () => object };
        }
        return PublicKey.fromStringOrThrow(object);
    },
    fromByteBuffer(b) {
        return fp.public_key(b);
    },
    appendByteBuffer(b, object) {
        v.required(object);
        fp.public_key(b, Types.public_key.toPublic(object));
        return;
    },
    fromObject(object) {
        v.required(object);
        if (object.Q) {
            return object;
        }
        return Types.public_key.toPublic(object);
    },
    toObject(object, debug = {}) {
        if (debug.use_default && object === undefined) {
            return (
                ChainConfig.address_prefix +
                "859gxfnXyUriMgUeThh1fWv3oqcpLFyHa3TfFYC4PK2HqhToVM"
            );
        }
        v.required(object);
        // Handle raw buffer wrapper
        if (object.toBuffer && !object.Q) {
            const buf = object.toBuffer();
            return "0x" + buf.toString("hex");
        }
        return object.toString();
    },
    compare(a, b) {
        return Types.public_key
            .fromObject(a)
            .toBuffer()
            .compare(Types.public_key.fromObject(b).toBuffer());
    },
};

Types.address = {
    _to_address(object) {
        v.required(object);
        if (object.addy) {
            return object;
        }
        return Address.fromString(object);
    },
    fromByteBuffer(b) {
        return new Address(fp.ripemd160(b));
    },
    appendByteBuffer(b, object) {
        fp.ripemd160(b, Types.address._to_address(object).toBuffer());
        return;
    },
    fromObject(object) {
        return Types.address._to_address(object);
    },
    toObject(object, debug = {}) {
        if (debug.use_default && object === undefined) {
            return (
                ChainConfig.address_prefix + "664KmHxSuQyDsfwo4WEJvWpzg1QKdg67S"
            );
        }
        return Types.address._to_address(object).toString();
    },
    compare(a, b) {
        return strCmp(a.toString(), b.toString());
    },
};

/**
 * no_special_authority - empty struct for PQ key variant
 */
Types.no_special_authority = {
    fromByteBuffer(b) {
        return null;
    },
    appendByteBuffer(b, object) {
        // No fields to write
        return;
    },
    fromObject(object) {
        return null;
    },
    toObject(object, debug = {}) {
        return null;
    },
};

/**
 * top_holders_special_authority - struct with asset and uint32
 */
Types.top_holders_special_authority = {
    fromByteBuffer(b) {
        return {
            asset: Types.asset.fromByteBuffer(b),
            num_top_holders: b.readUint32(),
        };
    },
    appendByteBuffer(b, object) {
        Types.asset.appendByteBuffer(b, object.asset);
        b.writeUint32(object.num_top_holders);
        return;
    },
    fromObject(object) {
        return {
            asset: Types.asset.fromObject(object.asset),
            num_top_holders: Types.uint32.fromObject(object.num_top_holders),
        };
    },
    toObject(object, debug = {}) {
        return {
            asset: Types.asset.toObject(object.asset, debug),
            num_top_holders: Types.uint32.toObject(object.num_top_holders, debug),
        };
    },
};

/**
 * special_authority - variant<no_special_authority, top_holders_special_authority>
 * Wire format: uint8(tag) || data
 *   tag 0 = no_special_authority (no data)
 *   tag 1 = top_holders_special_authority
 */
Types.special_authority = {
    fromByteBuffer(b) {
        var tag = b.readUint8();
        if (tag === 0) {
            return { no_special_authority: null };
        }
        if (tag === 1) {
            return { top_holders_special_authority: Types.top_holders_special_authority.fromByteBuffer(b) };
        }
        throw new Error(`special_authority: unknown tag ${tag}`);
    },
    appendByteBuffer(b, object) {
        var tag = object[0];
        b.writeUint8(tag);
        if (tag === 0) {
            return;
        }
        if (tag === 1) {
            Types.top_holders_special_authority.appendByteBuffer(b, object.top_holders_special_authority);
            return;
        }
        throw new Error(`special_authority: unknown tag ${tag}`);
    },
    fromObject(object) {
        var tag = object[0];
        if (tag === 0) {
            return { no_special_authority: null };
        }
        if (tag === 1) {
            return { top_holders_special_authority: Types.top_holders_special_authority.fromObject(object.top_holders_special_authority) };
        }
        throw new Error(`special_authority: unknown tag ${tag}`);
    },
    toObject(object, debug = {}) {
        var tag = object[0];
        if (tag === 0) {
            return { no_special_authority: null };
        }
        if (tag === 1) {
            return { top_holders_special_authority: Types.top_holders_special_authority.toObject(object.top_holders_special_authority, debug) };
        }
        throw new Error(`special_authority: unknown tag ${tag}`);
    },
};

/**
 * buyback_account_options - struct with asset_to_buy, asset_to_buy_issuer, markets
 */
Types.buyback_account_options = {
    fromByteBuffer(b) {
        return {
            asset_to_buy: Types.asset.fromByteBuffer(b),
            asset_to_buy_issuer: Types.asset_id_type.fromByteBuffer(b),
            markets: Types.array(Types.asset_id_type).fromByteBuffer(b),
        };
    },
    appendByteBuffer(b, object) {
        Types.asset.appendByteBuffer(b, object.asset_to_buy);
        Types.asset_id_type.appendByteBuffer(b, object.asset_to_buy_issuer);
        Types.array(Types.asset_id_type).appendByteBuffer(b, object.markets);
        return;
    },
    fromObject(object) {
        return {
            asset_to_buy: Types.asset.fromObject(object.asset_to_buy),
            asset_to_buy_issuer: Types.asset_id_type.fromObject(object.asset_to_buy_issuer),
            markets: Types.array(Types.asset_id_type).fromObject(object.markets),
        };
    },
    toObject(object, debug = {}) {
        return {
            asset_to_buy: Types.asset.toObject(object.asset_to_buy, debug),
            asset_to_buy_issuer: Types.asset_id_type.toObject(object.asset_to_buy_issuer, debug),
            markets: Types.array(Types.asset_id_type).toObject(object.markets, debug),
        };
    },
};

/**
 * Post-quantum public key variant mirroring core's pq_public_key_type.
 *
 * Wire format: uint8(tag) || data(exact size for tag), with no length prefix.
 * This differs from static_variant, which writes varint32(tag) || varint32(len)
 * || data.
 *
 * Tags match core's pq_public_key_type (types.hpp) and Python variants.py:
 *   tag 0 = ML-DSA-87, tag 1 = ML-DSA-65, tag 2 = SLH-DSA,
 *   tag 3 = SHA-256 commitment.
 *
 * Legacy secp256k1 is not a variant tag. It stays the frozen 33-byte
 * public_key_type.
 *
 * The JS object form is [tag, dataBuffer] where tag is a number (0-3)
 * and dataBuffer is a Buffer of raw key bytes.
 */

// PQ base58 prefixes (longest matched first so BTSMLD65 wins over BTSMLD).
const PQ_KEY_PREFIXES = ["BTSMLD65", "BTSMLD", "BTSLHS", "BTSCOM"];
const PQ_PREFIX_TO_TAG = {
    BTSMLD: 0,          // ML-DSA-87
    BTSMLD65: 1,        // ML-DSA-65 (reserved)
    BTSLHS: 2,          // SLH-DSA
    BTSCOM: 3,          // SHA-256 commitment
};
// Exact raw-data sizes for fixed-size PQ key tags (wire = tag byte + data).
// SLH-DSA (tag 2) is variable: 1-byte pset + 32/64-byte key.
const PQ_KEY_DATA_SIZES = {
    0: 2592,   // ML-DSA-87
    3: 32,     // SHA-256 commitment
};

/**
 * Decode a base58 PQ key string into the serializer [tag, dataBuffer] form.
 * Matches core: base58 decodes to [tag][data][SHA-384(tag||data)[:4]].
 * Rejects reserved tag 1 (ML-DSA-65) and validates exact data sizes.
 */
function _pq_public_key_from_base58(str) {
    if (typeof str !== "string") {
        throw new Error(
            "public_key_variant: base58 key must be a string, got " + typeof str
        );
    }
    // Longest prefix first so "BTSMLD65" takes precedence over "BTSMLD".
    var prefix = null;
    for (var i = 0; i < PQ_KEY_PREFIXES.length; i++) {
        if (str.startsWith(PQ_KEY_PREFIXES[i])) {
            prefix = PQ_KEY_PREFIXES[i];
            break;
        }
    }
    if (prefix === null) {
        throw new Error(
            "public_key_variant: unknown PQ key prefix (expected BTSMLD, BTSMLD65, BTSLHS, or BTSCOM), got " +
            str.slice(0, 16)
        );
    }
    var tag = PQ_PREFIX_TO_TAG[prefix];
    // Reject reserved tag 1 (ML-DSA-65) — not implemented
    if (tag === 1) {
        throw new Error(
            "public_key_variant: reserved tag 1 (ML-DSA-65) must not be decoded from base58"
        );
    }
    var body = str.slice(prefix.length);
    var buf = Buffer.from(bs58Decode(body), "binary");
    if (buf.length < 5) {
        throw new Error(
            "public_key_variant: base58 payload too short for checksum"
        );
    }
    var payload = buf.slice(0, -4); // [tag][data]
    var checksum = buf.slice(-4);
    var expected = sha384(payload).slice(0, 4);
    var match = true;
    for (var j = 0; j < 4; j++) {
        if (expected[j] !== checksum[j]) {
            match = false;
            break;
        }
    }
    if (!match) {
        throw new Error(
            "public_key_variant: base58 checksum did not match"
        );
    }
    var wireTag = payload[0];
    if (wireTag !== tag) {
        throw new Error(
            "public_key_variant: prefix tag " +
            tag +
            " does not match wire tag " +
            wireTag
        );
    }
    var data = payload.slice(1);
    // Validate exact data sizes (matches core consensus wire format)
    var expectedSize = PQ_KEY_DATA_SIZES[tag];
    if (expectedSize !== undefined && data.length !== expectedSize) {
        throw new Error(
            "public_key_variant: tag " +
            tag +
            " expects " +
            expectedSize +
            " bytes, got " +
            data.length
        );
    }
    if (tag === 2) {
        // SLH-DSA: data = pset(1) + key(32 or 64)
        if (data.length < 1) {
            throw new Error(
                "public_key_variant: SLH-DSA missing parameter-set byte"
            );
        }
        var pset = data[0];
        var keyLen = pset === 0x03 ? 32 : pset === 0x07 ? 64 : 0;
        if (!keyLen || data.length !== keyLen + 1) {
            throw new Error(
                "public_key_variant: invalid SLH-DSA key length"
            );
        }
    }
    return [tag, data];
}

Types.public_key_variant = {
    // Sorted by (tag, data) to match core's flat_map<pq_public_key_type, uint16> ordering.
    compare(a, b) {
        if (a[0] !== b[0]) {
            return a[0] - b[0];
        }
        var ba = Buffer.isBuffer(a[1]) ? a[1] : Buffer.from(a[1], "hex");
        var bb = Buffer.isBuffer(b[1]) ? b[1] : Buffer.from(b[1], "hex");
        var len = Math.min(ba.length, bb.length);
        for (var i = 0; i < len; i++) {
            if (ba[i] !== bb[i]) {
                return ba[i] - bb[i];
            }
        }
        return ba.length - bb.length;
    },
    fromByteBuffer(b) {
        var tag = b.readUint8();
        // Reject reserved tag 1 (ML-DSA-65) — core rejects it on the wire.
        if (tag === 1) {
            throw new Error(
                "public_key_variant: reserved tag 1 (ML-DSA-65) must not be decoded"
            );
        }
        if (tag === 2) {
            // SLH-DSA: tag(1) || param_set(1) || data(32 or 64)
            if (b.remaining() < 1)
                throw new Error(
                    "SLH-DSA public key: missing parameter set byte"
                );
            var pset = b.readUint8();
            var data_len = pset === 0x03 ? 32 : pset === 0x07 ? 64 : 0;
            if (!data_len)
                throw new Error(
                    "Unsupported SLH-DSA parameter set: 0x" + pset.toString(16)
                );
            if (b.remaining() < data_len)
                throw new Error("SLH-DSA public key: insufficient data");
            var data_copy = b.copy(b.offset, b.offset + data_len);
            b.skip(data_len);
            var data = Buffer.from(data_copy.toBinary(), "binary");
            return [2, Buffer.concat([Buffer.from([pset]), data])];
        }
        var st_operation = this.st_operations[tag];
        v.required(st_operation, `operation ${tag}`);
        return [tag, st_operation.fromByteBuffer(b)];
    },
    appendByteBuffer(b, object) {
        v.required(object);
        // Accept a base58 PQ key string and convert to [tag, dataBuffer]
        if (typeof object === "string") {
            object = _pq_public_key_from_base58(object);
        }
        var tag = object[0];
        if (tag === 2) {
            // SLH-DSA: tag(1) || param_set(1) || data
            var data = Buffer.isBuffer(object[1])
                ? object[1]
                : Buffer.from(object[1], "hex");
            if (data.length < 1)
                throw new Error(
                    "SLH-DSA public key: missing parameter set byte"
                );
            var pset = data[0];
            var expected_len = pset === 0x03 ? 33 : pset === 0x07 ? 65 : 0;
            if (!expected_len)
                throw new Error(
                    "Unsupported SLH-DSA parameter set: 0x" + pset.toString(16)
                );
            if (data.length !== expected_len)
                throw new Error("Invalid SLH-DSA public key length");
            b.writeUint8(2);
            b.append(data.toString("binary"), "binary");
            return;
        }
        var tag = object[0];
        var st_operation = this.st_operations[tag];
        v.required(st_operation, `operation ${tag}`);
        b.writeUint8(tag);
        st_operation.appendByteBuffer(b, object[1]);
        return;
    },
    fromObject(object) {
        v.required(object);
        // Accept a base58 PQ key string (e.g. "BTSMLD...") and convert it to
        // the serializer [tag, dataBuffer] form.
        if (typeof object === "string") {
            return _pq_public_key_from_base58(object);
        }
        var tag = object[0];
        if (tag === 2) {
            var data = object[1];
            if (Buffer.isBuffer(data)) data = data.toString("hex");
            if (typeof data === "string") data = Buffer.from(data, "hex");
            if (data.length < 1)
                throw new Error(
                    "SLH-DSA public key: missing parameter set byte"
                );
            var pset = data[0];
            var expected_len = pset === 0x03 ? 33 : pset === 0x07 ? 65 : 0;
            if (!expected_len)
                throw new Error(
                    "Unsupported SLH-DSA parameter set: 0x" + pset.toString(16)
                );
            if (data.length !== expected_len)
                throw new Error("Invalid SLH-DSA public key length");
            return [2, data];
        }
        var st_operation = this.st_operations[tag];
        v.required(st_operation, `operation ${tag}`);
        return [tag, st_operation.fromObject(object[1])];
    },
    toObject(object, debug = {}) {
        if (debug.use_default && object === undefined) {
            return [0, this.st_operations[0].toObject(undefined, debug)];
        }
        v.required(object);
        var tag = object[0];
        if (tag === 2) {
            var data = object[1];
            if (Buffer.isBuffer(data)) data = data.toString("hex");
            if (typeof data === "string") data = Buffer.from(data, "hex");
            if (data.length < 1)
                throw new Error(
                    "SLH-DSA public key: missing parameter set byte"
                );
            var pset = data[0];
            var expected_len = pset === 0x03 ? 33 : pset === 0x07 ? 65 : 0;
            if (!expected_len)
                throw new Error(
                    "Unsupported SLH-DSA parameter set: 0x" + pset.toString(16)
                );
            if (data.length !== expected_len)
                throw new Error("Invalid SLH-DSA public key length");
            return [2, data];
        }
        var st_operation = this.st_operations[tag];
        v.required(st_operation, `operation ${tag}`);
        return [tag, st_operation.toObject(object[1], debug)];
    },
    st_operations: [
        Types.bytes(2592), // 0 ML-DSA-87 (2592 bytes)
        Types.bytes(1952), // 1 ML-DSA-65 (1952 bytes)
        Types.void, // 2 SLH-DSA (handled specially above)
        Types.bytes(32), // 3 SHA-256 commitment (32 bytes)
    ],
};

/**
 * Post-quantum KEM key mirroring core's pq_kem_key_type.
 *
 * Wire format: uint8(tag=0) || data(1568 bytes), with no length prefix.
 * Matches core's pq_kem_key_type tag 0x00 (1568-byte ML-KEM-1024 EK).
 *
 * The JS object form is [tag, dataBuffer] where tag is always 0
 * and dataBuffer is a Buffer of 1568 raw key bytes.
 */
Types.pq_kem_key = {
    nosort: true,
    fromByteBuffer(b) {
        var tag = b.readUint8();
        if (tag !== 0)
            throw new Error(
                "pq_kem_key: expected tag 0, got " + tag
            );
        if (b.remaining() < 1568)
            throw new Error("pq_kem_key: insufficient data");
        var data = b.copy(b.offset, b.offset + 1568);
        b.skip(1568);
        return [0, Buffer.from(data.toBinary(), "binary")];
    },
    appendByteBuffer(b, object) {
        v.required(object);
        var tag = object[0];
        if (tag !== 0)
            throw new Error("pq_kem_key: expected tag 0, got " + tag);
        var data = Buffer.isBuffer(object[1])
            ? object[1]
            : Buffer.from(object[1], "hex");
        if (data.length !== 1568)
            throw new Error("Invalid pq_kem_key length");
        b.writeUint8(0);
        b.append(data.toString("binary"), "binary");
        return;
    },
    fromObject(object) {
        v.required(object);
        var tag = object[0];
        if (tag !== 0)
            throw new Error("pq_kem_key: expected tag 0, got " + tag);
        var data = object[1];
        if (Buffer.isBuffer(data)) data = data.toString("hex");
        if (typeof data === "string") data = Buffer.from(data, "hex");
        if (data.length !== 1568)
            throw new Error("Invalid pq_kem_key length");
        return [0, data];
    },
    toObject(object, debug = {}) {
        if (debug.use_default && object === undefined) {
            return [0, Buffer.alloc(1568, 0)];
        }
        v.required(object);
        return object;
    },
};

// Alias used by the generated serializer (core reflects the C++ type name
// `pq_kem_key_type`); both names refer to the same exact-size codec.
Types.pq_kem_key_type = Types.pq_kem_key;

// 20-byte PQ key hash mirroring core's pq_key_hash_type:
//   SHA-384([tag][data])[:20], serialized as exact-size 20 bytes with no
//   length prefix.
Types.pq_key_hash_type = Types.bytes(20);

/**
 * Post-quantum public key type mirroring core's pq_public_key_type.
 *
 * Wire format: uint8(tag) || data(exact size for tag), with no length prefix.
 *
 * Tags match core's pq_public_key_type (types.hpp) and Python variants.py:
 *   tag 0 = ML-DSA-87 (2592 bytes), tag 1 = ML-DSA-65 (1952 bytes),
 *   tag 2 = SLH-DSA (1+32 or 1+64), tag 3 = SHA-256 commitment (32 bytes).
 *
 * The JS object form is {tag: number, data: Buffer}.
 */
Types.pq_public_key_type = {
    fromByteBuffer(b) {
        var tag = b.readUint8();
        if (tag === 2) {
            // SLH-DSA: tag(1) || param_set(1) || data(32 or 64)
            if (b.remaining() < 1)
                throw new Error("SLH-DSA public key: missing parameter set byte");
            var pset = b.readUint8();
            var data_len = pset === 0x03 ? 32 : pset === 0x07 ? 64 : 0;
            if (!data_len)
                throw new Error("Unsupported SLH-DSA parameter set: 0x" + pset.toString(16));
            if (b.remaining() < data_len)
                throw new Error("SLH-DSA public key: insufficient data");
            var data_copy = b.copy(b.offset, b.offset + data_len);
            b.skip(data_len);
            var data = Buffer.from(data_copy.toBinary(), "binary");
            return {tag: tag, data: Buffer.concat([Buffer.from([pset]), data])};
        }
        var size = PQ_KEY_DATA_SIZES[tag];
        if (size === undefined)
            throw new Error("Unknown PQ public key tag: " + tag);
        if (b.remaining() < size)
            throw new Error("PQ public key: insufficient data for tag " + tag);
        var data_copy = b.copy(b.offset, b.offset + size);
        b.skip(size);
        var data = Buffer.from(data_copy.toBinary(), "binary");
        return {tag: tag, data: data};
    },
    appendByteBuffer(b, object) {
        v.required(object);
        var tag = object.tag;
        b.writeUint8(tag);
        if (tag === 2) {
            var data = Buffer.isBuffer(object.data) ? object.data : Buffer.from(object.data, "hex");
            if (data.length < 1)
                throw new Error("SLH-DSA public key: missing parameter set byte");
            var pset = data[0];
            var expected_len = pset === 0x03 ? 33 : pset === 0x07 ? 65 : 0;
            if (!expected_len)
                throw new Error("Unsupported SLH-DSA parameter set: 0x" + pset.toString(16));
            if (data.length !== expected_len)
                throw new Error("Invalid SLH-DSA public key length");
            b.append(data.toString("binary"), "binary");
            return;
        }
        var size = PQ_KEY_DATA_SIZES[tag];
        if (size === undefined)
            throw new Error("Unknown PQ public key tag: " + tag);
        var data = Buffer.isBuffer(object.data) ? object.data : Buffer.from(object.data, "hex");
        if (data.length !== size)
            throw new Error("PQ public key tag " + tag + ": expected " + size + " bytes, got " + data.length);
        b.append(data.toString("binary"), "binary");
    },
    fromObject(object) {
        v.required(object);
        var tag = object.tag;
        if (tag === 2) {
            var data = object.data;
            if (Buffer.isBuffer(data)) data = data.toString("hex");
            if (typeof data === "string") data = Buffer.from(data, "hex");
            if (data.length < 1)
                throw new Error("SLH-DSA public key: missing parameter set byte");
            var pset = data[0];
            var expected_len = pset === 0x03 ? 33 : pset === 0x07 ? 65 : 0;
            if (!expected_len)
                throw new Error("Unsupported SLH-DSA parameter set: 0x" + pset.toString(16));
            if (data.length !== expected_len)
                throw new Error("Invalid SLH-DSA public key length");
            return {tag: tag, data: data};
        }
        var size = PQ_KEY_DATA_SIZES[tag];
        if (size === undefined)
            throw new Error("Unknown PQ public key tag: " + tag);
        var data = object.data;
        if (Buffer.isBuffer(data)) data = data.toString("hex");
        if (typeof data === "string") data = Buffer.from(data, "hex");
        if (data.length !== size)
            throw new Error("PQ public key tag " + tag + ": expected " + size + " bytes, got " + data.length);
        return {tag: tag, data: data};
    },
    toObject(object, debug = {}) {
        if (debug.use_default && object === undefined) {
            return {tag: 0, data: Buffer.alloc(2592, 0)};
        }
        v.required(object);
        var tag = object.tag;
        var data = object.data;
        if (Buffer.isBuffer(data)) data = data.toString("hex");
        if (typeof data === "string") data = Buffer.from(data, "hex");
        return {tag: tag, data: data};
    },
    toHex(object) {
        var b = new ByteBuffer(ByteBuffer.DEFAULT_CAPACITY, ByteBuffer.LITTLE_ENDIAN);
        this.appendByteBuffer(b, object);
        return b.copy(0, b.offset).toHex();
    },
};

/**
 * Post-quantum signature type mirroring core's pq_signature_type.
 *
 * Wire format: uint8(tag) || key_ref(32) || sig(exact size for tag).
 *
 * Tags match core's pq_signature_type and Spec v2.0 Appendix F.3:
 *   tag 0 = ML-DSA-87 (4627 bytes), tag 1 = ML-DSA-65 (3309 bytes),
 *   tag 2 = SLH-DSA (variable), tag 3 = Hybrid (4692 bytes).
 *   tag 0xFF = absent signature (no sig bytes).
 *
 * The JS object form is {tag: number, key_ref: Buffer, sig: Buffer}.
 */
Types.pq_signature_type = {
    fromByteBuffer(b) {
        if (b.remaining() < 1) {
            throw new Error("PQ signature: insufficient data for tag (need 1 byte)");
        }
        var tag = b.readUint8();
        if (b.remaining() < 32) {
            throw new Error("PQ signature: insufficient data for key_ref (need 32 bytes)");
        }
        var key_copy = b.copy(b.offset, b.offset + 32);
        b.skip(32);
        var key_ref = Buffer.from(key_copy.toBinary(), "binary");
        var sig;
        if (tag === 0xFF) {
            if (b.remaining() !== 0) {
                throw new Error("PQ signature: tag 0xFF accepts no trailing bytes after key_ref");
            }
            sig = Buffer.alloc(0);
        } else if (tag === 0) {
            if (b.remaining() < 4627) {
                throw new Error("PQ signature: insufficient data for ML-DSA-87 signature (need 4627 bytes)");
            }
            sig = Types.bytes(4627).fromByteBuffer(b);
        } else if (tag === 1) {
            if (b.remaining() < 3309) {
                throw new Error("PQ signature: insufficient data for ML-DSA-65 signature (need 3309 bytes)");
            }
            sig = Types.bytes(3309).fromByteBuffer(b);
        } else if (tag === 2) {
            if (b.remaining() < 1) {
                throw new Error("SLH-DSA signature: missing parameter set byte");
            }
            var pset = b.readUint8();
            var total = pset === 0x03 ? 7856 : pset === 0x07 ? 29792 : 0;
            if (!total)
                throw new Error("unsupported SLH-DSA parameter set 0x" + pset.toString(16));
            if (b.remaining() < total - 1) {
                throw new Error("SLH-DSA signature: insufficient data for parameter set 0x" + pset.toString(16) + " (need " + (total - 1) + " bytes)");
            }
            var rest = Types.bytes(total - 1).fromByteBuffer(b);
            sig = Buffer.concat([Buffer.from([pset]), rest]);
        } else if (tag === 3) {
            if (b.remaining() < 4692) {
                throw new Error("PQ signature: insufficient data for hybrid signature (need 4692 bytes)");
            }
            sig = Types.bytes(4692).fromByteBuffer(b);
        } else {
            throw new Error("unknown PQ signature tag " + tag);
        }
        if (b.remaining() !== 0) {
            throw new Error("PQ signature: unexpected trailing bytes after signature");
        }
        return {tag: tag, key_ref: key_ref, sig: sig};
    },
    appendByteBuffer(b, object) {
        v.required(object);
        var tag = object.tag;
        b.writeUint8(tag);
        var key_ref = Buffer.isBuffer(object.key_ref) ? object.key_ref : Buffer.from(object.key_ref, "hex");
        if (key_ref.length !== 32)
            throw new Error("PQ signature key_ref must be 32 bytes");
        b.append(key_ref.toString("binary"), "binary");
        var sig = Buffer.isBuffer(object.sig) ? object.sig : Buffer.from(object.sig, "hex");
        if (tag === 0xFF) {
            if (sig.length !== 0)
                throw new Error("PQ signature tag 0xFF must have empty sig");
        } else if (tag === 0) {
            if (sig.length !== 4627)
                throw new Error("PQ signature tag 0 (ML-DSA-87) must have 4627-byte sig");
        } else if (tag === 1) {
            if (sig.length !== 3309)
                throw new Error("PQ signature tag 1 (ML-DSA-65) must have 3309-byte sig");
        } else if (tag === 2) {
            if (sig.length < 1)
                throw new Error("SLH-DSA signature: missing parameter set byte");
            var pset = sig[0];
            var total = pset === 0x03 ? 7856 : pset === 0x07 ? 29792 : 0;
            if (!total)
                throw new Error("unsupported SLH-DSA parameter set 0x" + pset.toString(16));
            if (sig.length !== total)
                throw new Error("SLH-DSA signature tag 2: expected " + total + " bytes, got " + sig.length);
        } else if (tag === 3) {
            if (sig.length !== 4692)
                throw new Error("PQ signature tag 3 (Hybrid) must have 4692-byte sig");
        } else {
            throw new Error("unknown PQ signature tag " + tag);
        }
        b.append(sig.toString("binary"), "binary");
    },
    fromObject(object) {
        v.required(object);
        var tag = object.tag;
        var key_ref = object.key_ref;
        if (Buffer.isBuffer(key_ref)) key_ref = key_ref.toString("hex");
        if (typeof key_ref === "string") key_ref = Buffer.from(key_ref, "hex");
        var sig = object.sig;
        if (Buffer.isBuffer(sig)) sig = sig.toString("hex");
        if (typeof sig === "string") sig = Buffer.from(sig, "hex");
        return {tag: tag, key_ref: key_ref, sig: sig};
    },
    toObject(object, debug = {}) {
        if (debug.use_default && object === undefined) {
            return {tag: 0, key_ref: Buffer.alloc(32, 0), sig: Buffer.alloc(4627, 0)};
        }
        v.required(object);
        var tag = object.tag;
        var key_ref = object.key_ref;
        if (Buffer.isBuffer(key_ref)) key_ref = key_ref.toString("hex");
        if (typeof key_ref === "string") key_ref = Buffer.from(key_ref, "hex");
        var sig = object.sig;
        if (Buffer.isBuffer(sig)) sig = sig.toString("hex");
        if (typeof sig === "string") sig = Buffer.from(sig, "hex");
        return {tag: tag, key_ref: key_ref, sig: sig};
    },
    toHex(object) {
        var b = new ByteBuffer(ByteBuffer.DEFAULT_CAPACITY, ByteBuffer.LITTLE_ENDIAN);
        this.appendByteBuffer(b, object);
        return b.copy(0, b.offset).toHex();
    },
};

/**
 * Post-quantum signature mirroring core's pq_signature_type (tags 0-3).
 *
 * Wire format: uint8(tag) || key_ref(32) || sig(exact size for tag).
 *
 * Tags match core's pq_signature_type and Spec v2.0 Appendix F.3:
 *   tag 0 = ML-DSA-87, tag 1 = ML-DSA-65, tag 2 = SLH-DSA,
 *   tag 3 = Hybrid.
 *
 * Legacy secp256k1 is not a variant tag. It stays the frozen 65-byte
 * compact signature_type.
 */
Types.signature_variant = {
    nosort: true,
    /**
     * Exact-size `pq_signature_type` codec (BSIP-137 / core pq_signature.hpp):
     *   tag(1) || key_ref(32) || sig(exact size for tag)
     *
     * Tag 2 (SLH-DSA) selects its signature size from the leading
     * parameter-set byte (0x03 = 7856 B total, 0x07 = 29792 B total).
     */
    fromByteBuffer(b) {
        // Check we have at least 1 byte for the tag.
        if (b.remaining() < 1) {
            throw new Error("PQ signature: insufficient data for tag (need 1 byte)");
        }
        var tag = b.readUint8();
        // Check we have at least 32 bytes for key_ref
        if (b.remaining() < 32) {
            throw new Error("PQ signature: insufficient data for key_ref (need 32 bytes)");
        }
        var key_copy = b.copy(b.offset, b.offset + 32);
        b.skip(32);
        var key_ref = Buffer.from(key_copy.toBinary(), "binary");
        var sig;
        switch (tag) {
            case 0xFF:
                // Absent signature: tag(1) || key_ref(32) || no signature bytes.
                // Reject any trailing bytes beyond key_ref.
                if (b.remaining() !== 0) {
                    throw new Error(
                        "PQ signature: tag 0xFF accepts no trailing bytes after key_ref"
                    );
                }
                sig = Buffer.alloc(0);
                break;
            case 0:
                if (b.remaining() < 4627) {
                    throw new Error("PQ signature: insufficient data for ML-DSA-87 signature (need 4627 bytes)");
                }
                sig = Types.bytes(4627).fromByteBuffer(b);
                break;
            case 1:
                if (b.remaining() < 3309) {
                    throw new Error("PQ signature: insufficient data for ML-DSA-65 signature (need 3309 bytes)");
                }
                sig = Types.bytes(3309).fromByteBuffer(b);
                break;
            case 2: {
                if (b.remaining() < 1) {
                    throw new Error("SLH-DSA signature: missing parameter set byte");
                }
                var pset = b.readUint8();
                var total = pset === 0x03 ? 7856 : pset === 0x07 ? 29792 : 0;
                if (!total)
                    throw new Error(
                        `unsupported SLH-DSA parameter set 0x${pset.toString(
                            16
                        )}`
                    );
                // total includes the pset byte; rest = total - 1
                if (b.remaining() < total - 1) {
                    throw new Error(
                        `SLH-DSA signature: insufficient data for parameter set 0x${pset.toString(
                            16
                        )} (need ${total - 1} bytes)`
                    );
                }
                var rest = Types.bytes(total - 1).fromByteBuffer(b);
                sig = Buffer.concat([Buffer.from([pset]), rest]);
                break;
            }
            case 3:
                if (b.remaining() < 4692) {
                    throw new Error("PQ signature: insufficient data for hybrid signature (need 4692 bytes)");
                }
                sig = Types.bytes(4692).fromByteBuffer(b);
                break;
            default:
                throw new Error(`unknown PQ signature tag ${tag}`);
        }
        // Reject trailing bytes after the signature.
        if (b.remaining() !== 0) {
            throw new Error("PQ signature: unexpected trailing bytes after signature");
        }
        return [tag, key_ref, sig];
    },
    appendByteBuffer(b, object) {
        v.required(object);
        // Accept SignatureVariant instances (they have toObject()) or [tag, key_ref, sig] arrays.
        if (typeof object.toObject === "function") {
            object = object.toObject();
        }
        var tag = object[0];
        var key_ref = Buffer.isBuffer(object[1])
            ? object[1]
            : Buffer.from(object[1], "hex");
        var sig = Buffer.isBuffer(object[2])
            ? object[2]
            : Buffer.from(object[2], "hex");
        if (!tag_ref_ok(tag, key_ref, sig))
            throw new Error("invalid PQ signature variant");
        b.writeUint8(tag);
        b.append(key_ref.toString("binary"), "binary");
        b.append(sig.toString("binary"), "binary");
        return;
    },
    fromObject(object) {
        v.required(object);
        // Accept SignatureVariant instances (they have toObject()) or [tag, key_ref, sig] arrays.
        if (typeof object.toObject === "function") {
            object = object.toObject();
        }
        var tag = object[0];
        var key_ref = Buffer.isBuffer(object[1])
            ? object[1]
            : Buffer.from(object[1], "hex");
        var sig = Buffer.isBuffer(object[2])
            ? object[2]
            : Buffer.from(object[2], "hex");
        if (!tag_ref_ok(tag, key_ref, sig))
            throw new Error("invalid PQ signature variant");
        return [tag, key_ref, sig];
    },
    toObject(object, debug = {}) {
        if (debug.use_default && object === undefined) {
            // Return undefined for absent signature instead of fabricating zeroed bytes.
            // The caller should handle the absent case explicitly.
            return undefined;
        }
        v.required(object);
        // Accept SignatureVariant instances (they have toObject()) or [tag, key_ref, sig] arrays.
        if (typeof object.toObject === "function") {
            object = object.toObject();
        }
        var tag = object[0];
        var key_ref = Buffer.isBuffer(object[1])
            ? object[1]
            : Buffer.from(object[1], "hex");
        var sig = Buffer.isBuffer(object[2])
            ? object[2]
            : Buffer.from(object[2], "hex");
        // Validate tag/key_ref/sig consistency before returning.
        if (!tag_ref_ok(tag, key_ref, sig))
            throw new Error("invalid PQ signature variant in toObject");
        return [tag, key_ref, sig];
    },
};

function tag_ref_ok(tag, key_ref, sig) {
    if (!Buffer.isBuffer(key_ref) || key_ref.length !== 32) return false;
    if (!Buffer.isBuffer(sig)) return false;
    switch (tag) {
        case 0xFF:
            // Absent signature: empty sig bytes
            return sig.length === 0;
        case 0:
            return sig.length === 4627;
        case 1:
            return sig.length === 3309;
        case 2: {
            if (sig.length < 1) return false;
            var pset = sig[0];
            return (
                (pset === 0x03 && sig.length === 7856) ||
                (pset === 0x07 && sig.length === 29792)
            );
        }
        case 3:
            return sig.length === 4692;
        default:
            return false;
    }
}

let strCmp = (a, b) => (a > b ? 1 : a < b ? -1 : 0);
let firstEl = (el) => (Array.isArray(el) ? el[0] : el);
let sortOperation = (array, st_operation) => {
    if (st_operation.nosort) {
        return array;
    }
    if (st_operation.compare) {
        return array.sort((a, b) =>
            st_operation.compare(firstEl(a), firstEl(b))
        ); // custom compare operation
    }
    return array.sort((a, b) => {
        if (typeof firstEl(a) === "number" && typeof firstEl(b) === "number") {
            return firstEl(a) - firstEl(b);
        }
        // A binary string compare does not work. Performance is very good so
        // HEX is used. localeCompare is another option.
        if (Buffer.isBuffer(firstEl(a)) && Buffer.isBuffer(firstEl(b))) {
            return strCmp(
                firstEl(a).toString("hex"),
                firstEl(b).toString("hex")
            );
        }
        return strCmp(firstEl(a).toString(), firstEl(b).toString());
    });
};

// P2P protocol version for message framing. Legacy (1) = secp256k1 only;
// Current (2) = BTS-PQ-1 with PQ fields in user_data.
// Default to legacy wire format for backward compatibility.
// Code targeting post-latch chains must opt into "current" via scoped_pq_format("current", ...).
Types.pq_format = "legacy";

// Async-safe PQ format context using AsyncLocalStorage (Node >= 20).
// scoped_pq_format stores the format in an async-local storage slot so
// concurrent async operations do not bleed into each other's format state.
let pqFormatStore;
try {
    const {AsyncLocalStorage} = require("async_hooks");
    pqFormatStore = new AsyncLocalStorage();
} catch (_) {
    pqFormatStore = null; // non-Node environments fall back to process-global
}

// Read the active PQ format from async-local storage, falling back to the
// process-global default.
function _getPqFormat() {
    if (pqFormatStore) {
        const store = pqFormatStore.getStore();
        if (store && store.pq_format !== undefined) {
            return store.pq_format;
        }
    }
    return Types.pq_format;
}

// PQ-gated serializer: under "current" format, serializes the inner type;
// under "legacy" format, emits zero bytes (for backward-compatible replay).
Types.pq_gated = function (innerType) {
    return {
        fromByteBuffer(b) {
            if (_getPqFormat() === "current") {
                return innerType.fromByteBuffer(b);
            }
            return undefined;
        },
        appendByteBuffer(b, object) {
            if (_getPqFormat() === "current" && object !== undefined) {
                innerType.appendByteBuffer(b, object);
            }
            // Legacy: emit nothing.
        },
        fromObject(object) {
            if (_getPqFormat() === "current" && object !== undefined) {
                return innerType.fromObject(object);
            }
            return undefined;
        },
        toObject(object, debug = {}) {
            if (_getPqFormat() === "current" && object !== undefined) {
                return innerType.toObject(object, debug);
            }
            if (debug.use_default) {
                return undefined;
            }
            return object;
        },
    };
};

// PQ format scope guard: temporarily sets the PQ format for the duration
// of `fn`, then restores the previous value. Matches C++'s
// fc::raw::scoped_pq_format RAII pattern. Async-safe via AsyncLocalStorage
// when available; falls back to process-global mutation otherwise.
Types.scoped_pq_format = function (format, fn) {
    if (pqFormatStore) {
        return pqFormatStore.run({pq_format: format}, fn);
    }
    const previous = Types.pq_format;
    Types.pq_format = format;
    try {
        return fn();
    } finally {
        Types.pq_format = previous;
    }
};

export default Types;
