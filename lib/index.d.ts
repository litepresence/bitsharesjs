// TypeScript declarations for the bitsharesjs public API.
//
// Source of truth for runtime values: lib/index.js, which re-exports the
// serializer (lib/serializer/src/*), the ecc module (lib/ecc/src/*) and the
// chain module (lib/chain/src/*).  Complex return types (bytebuffer objects,
// immutable maps, etc.) are deliberately typed as `any` here so the type
// surface stays accurate without pulling in every transitive type.
//
// These declarations describe the PUBLISHED public API, not the internal
// serializer type objects (Types.uint8, Types.public_key, ...).

export interface Point {
    readonly x: bigint;
    readonly y: bigint;
    readonly is0: () => boolean;
    add(other: Point): Point;
    multiply(scalar: bigint): Point;
    multiplyTwo(u1: bigint, Q: Point, u2: bigint): Point;
    toBytes(compressed?: boolean): number[];
    equals(other: Point): boolean;
}

export interface BufferLike {
    readonly [index: number]: number;
    readonly length: number;
    slice(start?: number, end?: number): Buffer;
    toString(encoding?: string): string;
    toJSON(): { type: string; data: number[] };
}

/* ---------------- ECC ---------------- */

export class PrivateKey {
    constructor(d: bigint);
    readonly d: bigint;
    static fromBuffer(buf: Buffer | BufferLike): PrivateKey;
    static fromSeed(seed: string): PrivateKey;
    static fromWif(private_wif: string): PrivateKey;
    static fromHex(hex: string): PrivateKey;
    toWif(): string;
    toPublicKeyPoint(): Point;
    toPublicKey(): PublicKey;
    toBuffer(): Buffer;
    toHex(): string;
    get_shared_secret(public_key: PublicKey | string | BufferLike, legacy?: boolean): Buffer;
    child(offset: Buffer | BufferLike): PrivateKey;
    toByteBuffer(): any;
}

export class PublicKey {
    constructor(Q: Point | null);
    readonly Q: Point | null;
    static fromBinary(bin: string): PublicKey;
    static fromBuffer(buffer: Buffer | BufferLike): PublicKey;
    static fromPoint(point: Point): PublicKey;
    static fromHex(hex: string): PublicKey;
    static fromPublicKeyString(public_key: string, address_prefix?: string): PublicKey | null;
    static fromStringOrThrow(public_key: string, address_prefix?: string): PublicKey;
    static fromPublicKeyStringHex(hex: string): PublicKey;
    toBuffer(compressed?: boolean): Buffer;
    toUncompressed(): PublicKey;
    toBlockchainAddress(): Buffer;
    toString(address_prefix?: string): string;
    toPublicKeyString(address_prefix?: string): string;
    toAddressString(address_prefix?: string): string;
    toPtsAddy(): string;
    toHex(): string;
    child(offset: Buffer | BufferLike): PublicKey;
    toByteBuffer(): any;
}

export class Signature {
    constructor(r: bigint, s: bigint, i: number);
    readonly r: bigint;
    readonly s: bigint;
    readonly i: number;
    static fromBuffer(buf: Buffer | BufferLike): Signature;
    static fromHex(hex: string): Signature;
    static signBuffer(buf: Buffer | BufferLike, private_key: PrivateKey): Signature;
    static signBufferSha256(buf_sha256: Buffer | BufferLike, private_key: PrivateKey): Signature;
    static sign(string: string, private_key: PrivateKey): Signature;
    static signHex(hex: string, private_key: PrivateKey): Signature;
    recoverPublicKeyFromBuffer(buffer: Buffer | BufferLike): PublicKey;
    recoverPublicKey(sha256_buffer: Buffer | BufferLike): PublicKey;
    verifyBuffer(buf: Buffer | BufferLike, public_key: PublicKey): boolean;
    verifyHash(hash: Buffer | BufferLike, public_key: PublicKey): boolean;
    verifyHex(hex: string, public_key: PublicKey): boolean;
    toBuffer(): Buffer;
    toHex(): string;
    toByteBuffer(): any;
}

/**
 * Post-quantum capable public key mirroring fc::static_variant
 * public_key_type (S-1/S-2 tags 0-4).
 */
export class PublicKeyVariant {
    constructor(type: number, data: Buffer | BufferLike);
    readonly type: number;
    readonly data: Buffer;
    static fromBuffer(buffer: Buffer | BufferLike): PublicKeyVariant;
    static fromByteBuffer(b: any): PublicKeyVariant;
    static fromHex(hex: string): PublicKeyVariant;
    static fromObject(object: any): PublicKeyVariant;
    static fromPublicKeyString(public_key: string, address_prefix?: string): PublicKeyVariant;
    static fromKemPublicKey(data: Buffer | BufferLike): PublicKeyVariant;
    static fromKemString(str: string): PublicKeyVariant;
    appendByteBuffer(b: any): PublicKeyVariant;
    toByteBuffer(): any;
    toBuffer(): Buffer;
    toHex(): string;
    toPublicKeyString(address_prefix?: string): string;
    toString(address_prefix?: string): string;
    toKemString(): string;
    isPQ(): boolean;
}

/**
 * Post-quantum capable signature mirroring fc::static_variant
 * signature_type (S-1/S-2 tags 0-4).
 */
export class SignatureVariant {
    constructor(type: number, data: Buffer | BufferLike);
    readonly type: number;
    readonly data: Buffer;
    static fromBuffer(buffer: Buffer | BufferLike): SignatureVariant;
    static fromByteBuffer(b: any): SignatureVariant;
    static fromHex(hex: string): SignatureVariant;
    static fromObject(object: any): SignatureVariant;
    appendByteBuffer(b: any): SignatureVariant;
    toByteBuffer(): any;
    toBuffer(): Buffer;
    toHex(): string;
    isPQ(): boolean;
}

export class Address {
    constructor(buf: Buffer);
    static fromString(address: string): Address;
    static fromPublic(public_key: PublicKey, compressed: boolean, version: number): Address;
    toBuffer(): Buffer;
    toString(address_prefix?: string): string;
}

export class Aes {
    static fromSeed(seed: string | Buffer): Aes;
    encrypt(text: string): string;
    decrypt(ciphertext: string): string;
    toHex(): string;
}

export declare function brainKey(seed: string, password?: string): Promise<{ brainkey: string; privkey: PrivateKey; pubkey: PublicKey }>;

export namespace hash {
    function sha1(data: string | Buffer, encoding?: string): string | Buffer;
    function sha256(data: string | Buffer, encoding?: string): string | Buffer;
    function sha512(data: string | Buffer, encoding?: string): string | Buffer;
    function HmacSHA256(buffer: Buffer, secret: Buffer | string): Buffer;
    function ripemd160(data: Buffer): Buffer;
}

export namespace key {
    function aes_checksum(password: string): { aes_private: Aes; checksum: string };
    function aes_private(password: string, key_checksum: string): Aes;
    function random32ByteBuffer(entropy?: string): Buffer;
    function suggest_brain_key(dictionary?: string, entropy?: string): string;
    function get_random_key(entropy?: string): PrivateKey;
    function get_brainPrivateKey(brainKey: string, sequence?: number): PrivateKey;
    function normalize_brainKey(brainKey: string): string;
    function browserEntropy(): string;
    function addresses(pubkey: string, address_prefix?: string): string[];
}

/* ---------------- Serializer ---------------- */

export class Serializer {}
export const fp: any;
export const types: any;
export const ops: any;
export const template: any;
export class SerializerValidation {}

/* ---------------- Chain ---------------- */

export class ChainStore {
    constructor();
    static FetchChainObjects: any;
    static FetchChain: any;
    subscribe(callback: (object: any) => void): () => void;
    getObject(id: string): any;
    getAccount(id_or_name: string): any;
    getAsset(id_or_symbol: string): any;
    setDispatchFrequency(freq: number): void;
}

export class TransactionBuilder {
    constructor();
    add_type_operation(operation: any): void;
    add_signer(signer: any, permissions: any): void;
    set_required_fees(): Promise<void>;
    sign(private_key: PrivateKey): Promise<void>;
    serialize(): any;
    toObject(): any;
}

export namespace ChainTypes {
    const object_type: Record<string, number>;
    const impl_object_type: Record<string, number>;
    const reserved_spaces: { protocol_ids: number; account_ids: number; witness_ids: number };
}

export class ObjectId {
    constructor(id: string);
    static fromString(id: string): ObjectId;
    static fromByteBuffer(b: any): ObjectId;
    toString(): string;
    appendByteBuffer(b: any): void;
    space: number;
    type: number;
    instance: number;
}

export class NumberUtils {
    static toImpliedDecimal(number: string | number, precision: number): string;
    static fromImpliedDecimal(number: string, precision: number): string;
}

export class TransactionHelper {}
export class ChainValidation {}
export class EmitterInstance {}
export class Login {
    login(name: string, password: string): Promise<void>;
}

export const FetchChainObjects: any;
export const FetchChain: any;
export const EmitterInstanceSingleton: EmitterInstance;
export const ChainTypesNamespace: typeof ChainTypes;
