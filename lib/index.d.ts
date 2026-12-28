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
    toJSON(): {type: string; data: number[]};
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
    get_shared_secret(
        public_key: PublicKey | string | BufferLike,
        legacy?: boolean
    ): Buffer;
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
    static fromPublicKeyString(
        public_key: string,
        address_prefix?: string
    ): PublicKey | null;
    static fromStringOrThrow(
        public_key: string,
        address_prefix?: string
    ): PublicKey;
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
    static signBuffer(
        buf: Buffer | BufferLike,
        private_key: PrivateKey
    ): Signature;
    static signBufferSha256(
        buf_sha256: Buffer | BufferLike,
        private_key: PrivateKey
    ): Signature;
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
    static fromPublicKeyString(
        public_key: string,
        address_prefix?: string
    ): PublicKeyVariant;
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
    static fromPublic(
        public_key: PublicKey,
        compressed: boolean,
        version: number
    ): Address;
    toBuffer(): Buffer;
    toString(address_prefix?: string): string;
}

export class Aes {
    static fromSeed(seed: string | Buffer): Aes;
    encrypt(text: string): string;
    decrypt(ciphertext: string): string;
    toHex(): string;
}

export declare function brainKey(
    seed: string,
    password?: string
): Promise<{brainkey: string; privkey: PrivateKey; pubkey: PublicKey}>;

export namespace hash {
    function sha1(data: string | Buffer, encoding?: string): string | Buffer;
    function sha256(data: string | Buffer, encoding?: string): string | Buffer;
    function sha512(data: string | Buffer, encoding?: string): string | Buffer;
    function HmacSHA256(buffer: Buffer, secret: Buffer | string): Buffer;
    function ripemd160(data: Buffer): Buffer;
}

export namespace key {
    function aes_checksum(password: string): {
        aes_private: Aes;
        checksum: string;
    };
    function aes_private(password: string, key_checksum: string): Aes;
    function random32ByteBuffer(entropy?: string): Buffer;
    function suggest_brain_key(dictionary?: string, entropy?: string): string;
    function get_random_key(entropy?: string): PrivateKey;
    function get_brainPrivateKey(
        brainKey: string,
        sequence?: number
    ): PrivateKey;
    function normalize_brainKey(brainKey: string): string;
    function browserEntropy(): string;
    function addresses(pubkey: string, address_prefix?: string): string[];
}

/* ---------------- Post-quantum (WP-J2) ---------------- */

export namespace pq {
    /** Policy tier: 'verification' (default) or 'high-value'. */
    const POLICY_TIER_DEFAULT: "verification";
    function getPolicyTier(): string;
    function setPolicyTier(tier: string): void;
    /** ML-KEM-1024 key pair: ek 1568 B, dk 3168 B. */
    function mlkem1024Keygen(): Promise<{ek: Buffer; dk: Buffer}>;
    /** ML-KEM-1024 encapsulate: sharedSecret 32 B, cipherText 1568 B. */
    function mlkem1024Encapsulate(
        ek: Buffer | BufferLike
    ): Promise<{sharedSecret: Buffer; cipherText: Buffer}>;
    /** ML-KEM-1024 decapsulate: returns sharedSecret 32 B. */
    function mlkem1024Decapsulate(
        cipherText: Buffer | BufferLike,
        dk: Buffer | BufferLike
    ): Promise<Buffer>;
    /** ML-DSA-87 key pair: secretKey 4896 B, publicKey 2592 B. */
    function mldsa87Keygen(): Promise<{secretKey: Buffer; publicKey: Buffer}>;
    /** ML-DSA-87 sign (verification tier). */
    function mldsa87Sign(
        secretKey: Buffer | BufferLike,
        message: Buffer | BufferLike,
        context?: Buffer | BufferLike
    ): Promise<Buffer>;
    /** ML-DSA-87 verify. */
    function mldsa87Verify(
        publicKey: Buffer | BufferLike,
        message: Buffer | BufferLike,
        signature: Buffer | BufferLike,
        context?: Buffer | BufferLike
    ): Promise<boolean>;
    /** BSIP-149 ECDSA canary verification. Returns {ok, reason}. */
    function verifyEcdsaCanary(): Promise<{ok: boolean; reason: string}>;
}

export namespace pqMemo {
    const PQ_MEMO_VERSION: number;
    const MLKEM_1024_EK_LEN: number;
    const MLKEM_1024_CT_LEN: number;
    const AES_GCM_NONCE_LEN: number;
    const AES_GCM_TAG_LEN: number;
    const CHECKSUM_LEN: number;
    const DERIVED_KEY_LEN: number;
    class PQMemoError extends Error {}
    /** Encrypt a memo for recipientEk. Returns dict matching Python encode_memo_dict. */
    function encodePQMemo(
        recipientEk: Buffer | BufferLike,
        message: string | Buffer,
        options?: {nonce?: Buffer | BufferLike; hybrid?: boolean}
    ): Promise<{
        message: string;
        nonce: string;
        version: number;
        from_ek: string;
        to_ek: string;
        ct: string;
    }>;
    /** Decode a PQ memo dict to plaintext. */
    function decodePQMemo(
        memoDict: any,
        recipientDk: Buffer | BufferLike,
        recipientEk: Buffer | BufferLike,
        options?: {hybrid?: boolean}
    ): Promise<Buffer>;
}

export namespace brainKeyPq {
    const DOMAIN_PREFIX: Buffer;
    const ROLES: string[];
    function encodeVaruint(value: number): Buffer;
    function deriveRoleInfo(accountIndex: number, role: string): Buffer;
    function deriveMldsaSeed(
        brainkeyBytes: Buffer | BufferLike,
        chainId: Buffer | BufferLike,
        accountIndex: number,
        role: string
    ): Buffer;
    function deriveMlkemSeed(
        brainkeyBytes: Buffer | BufferLike,
        chainId: Buffer | BufferLike,
        accountIndex: number,
        role: string
    ): Buffer;
    function derivePqSeeds(
        brainkeyBytes: Buffer | BufferLike,
        chainId: Buffer | BufferLike,
        accountIndex: number,
        role: string
    ): {mldsaSeed: Buffer; mlkemSeed: Buffer};
}

/* ---------------- Argon2id (WP-J3) ---------------- */

export namespace argon2id {
    const ARGON2ID_SALT_LEN: number;
    const ARGON2ID_KEY_LEN: number;
    const ARGON2ID_DEFAULT_MEMORY_COST: number;
    const ARGON2ID_DEFAULT_TIME_COST: number;
    const ARGON2ID_DEFAULT_PARALLELISM: number;
    class Argon2idParams {
        constructor(params?: {
            timeCost?: number;
            memoryCost?: number;
            parallelism?: number;
            length?: number;
        });
        readonly timeCost: number;
        readonly memoryCost: number;
        readonly parallelism: number;
        readonly length: number;
        toJSON(): {
            memory_cost: number;
            time_cost: number;
            parallelism: number;
            length: number;
        };
    }
    function newSalt(): Buffer;
    function deriveWalletKey(
        password: string | Buffer,
        salt: Buffer,
        params?: Argon2idParams
    ): Promise<Buffer>;
}

/* ---------------- Wallet v2 (WP-J3) ---------------- */

export class WalletV2Error extends Error {}
export class WalletV2Locked extends WalletV2Error {}
export class WalletV2 {
    readonly locked: boolean;
    static create(
        passphrase: string,
        path?: string,
        params?: argon2id.Argon2idParams
    ): Promise<WalletV2>;
    unlock(passphrase: string): Promise<void>;
    lock(): void;
    addKey(wif: string, publicKey: Buffer | BufferLike): void;
    getPrivateKey(publicKey: Buffer | BufferLike): string;
    getPublicKeys(): string[];
    save(path?: string): void;
    static load(path: string): WalletV2;
    static importV1(
        v1Store: any,
        v1Passphrase: string,
        newPassphrase: string,
        path?: string,
        params?: argon2id.Argon2idParams
    ): Promise<WalletV2>;
}

/* ---------------- Registry client (WP-J3) ---------------- */

export class RegistryClientError extends Error {}
export function computeFingerprint(
    pqMemoKey: Buffer | BufferLike | string
): string;
export function encodeRegistryEntry(entry: {
    account: string;
    pqMemoKey: string;
    fingerprint?: string;
    witnessQuorum?: any[];
}): Buffer;
export function decodeRegistryEntry(data: Buffer | string): {
    account: string;
    pqMemoKey: string;
    fingerprint: string;
    witnessQuorum: any[];
};
export class RegistryClient {
    constructor(api: any, options?: {lookupMethod?: string; opId?: number});
    getMemoKey(account: string): Promise<{
        account: string;
        pqMemoKey: string;
        fingerprint: string;
    } | null>;
    publishEntry(
        payer: string,
        entry: {
            account: string;
            pqMemoKey: string;
            fingerprint?: string;
            witnessQuorum?: any[];
        }
    ): any;
}

/* ---------------- WS-TLS / RFC 10024 (WP-J4) ---------------- */

export namespace wsTls {
    interface GroupInfo {
        name: string;
        description: string;
        isPQ: boolean;
    }
    const RFC10024_GROUPS: {
        X25519MLKEM768: GroupInfo;
        SecP256r1MLKEM768: GroupInfo;
        SecP384r1MLKEM1024: GroupInfo;
    };
    const MIN_TLS_VERSION: string;
    const PQ_NODE_FEATURES: {
        NONE: number;
        PQ_MEMO_KEY: number;
        PQ_ACCOUNT_MIGRATE: number;
        PQ_VARIANT_SIGS: number;
        ALL: number;
    };
    class PqWsConfig {
        constructor(opts?: {
            requirePQ?: boolean;
            minTlsVersion?: string;
            preferredGroups?: string[];
            nodePqFeatures?: number;
        });
        readonly requirePQ: boolean;
        readonly minTlsVersion: string;
        readonly preferredGroups: string[];
        readonly nodePqFeatures: number;
        validate(): PqWsConfig;
    }
    class PqWs {
        constructor(config?: PqWsConfig);
        readonly connected: boolean;
        readonly negotiatedGroup: any;
        readonly nodePqFeatures: number;
        readonly requirePQ: boolean;
        setStatusCallback(cb: (status: string) => void): PqWs;
        connect(
            url: string,
            options?: any
        ): Promise<{
            connected: boolean;
            negotiatedGroup: any;
            nodePqFeatures: number;
        }>;
        close(): Promise<void>;
    }
    function buildPqFeatureAdvertisement(features: number): {
        pq_memo_key: boolean;
        pq_account_migrate: boolean;
        pq_variant_sigs: boolean;
        tls_1_3: boolean;
        rfc10024_groups: string[];
    };
}

/* ---------------- pqc-ui-kit (WP-J4) ---------------- */

export namespace pqcUiKit {
    function keyTypeBadge(keyString: string): {
        type: number;
        prefix: string;
        isPQ: boolean;
        label: string;
        color: string;
        variant: string;
        checksumAlgo: string;
        kem: boolean;
    };
    function migrationWizard(initial?: {account?: string}): any;
    function pqMemoComposer(initial?: {
        recipientEk?: string;
        message?: string;
    }): any;
    function feeEstimator(feeParams?: {
        base_fee?: number;
        price_per_kbyte?: number;
    }): any;
    function sunsetCountdown(
        sunsetMs: number,
        nowMs?: number
    ): {
        expired: boolean;
        days: number;
        hours: number;
        minutes: number;
        seconds: number;
        totalSeconds: number;
        remainingMs: number;
        progress: number;
        sunsetMs: number;
    };
    function formatCountdown(countdown: any): string;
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
    add_signer(signer: any, permissions: any, pqKeyMaterial?: { pqPrivateKey: Buffer; pqKeyRef: Buffer }): void;
    set_required_fees(): Promise<void>;
    sign(private_key: PrivateKey): Promise<void>;
    serialize(): any;
    toObject(): any;

    /** Post-quantum methods (BTS-PQ-1 / WP-J2) */

    /**
     * Collect a PQ key auth for later inclusion in an authority object.
     * Use `buildPqKeyAuths` from `pq-authority` to convert collected
     * keys into `[[tag, data], weight]` entries for `pq_key_auths`.
     *
     * @param key - PQ public key (ML-DSA-87, SLH-DSA, etc.)
     * @param weight - key weight
     */
    addPqKeyAuth(key: any, weight: number): void;

    /** Return collected PQ key auths as [[PublicKeyVariant, weight], ...]. */
    getPqKeyAuths(): any[];

    /**
     * Build and add an account_migrate_pq operation (BSIP-137 / WP-C2).
     * Migrates an account's authority to post-quantum keys.
     *
     * @param account - account id or name (1.2.x)
     * @param options - {owner, active, new_memo_key, fee?, migrate_address_auths?, address_keys?}
     *   owner / active: authority objects ({weight_threshold, account_auths,
     *   key_auths, address_auths, pq_key_auths}) or null to leave unchanged.
     *   new_memo_key: a PublicKeyVariant (or [tag, data]) or null.
     *   migrate_address_auths / address_keys: optional address-key migration.
     */
    add_account_migrate_pq_operation(
        account: string,
        options?: {
            owner?: any;
            active?: any;
            new_memo_key?: any;
            fee?: any;
            migrate_address_auths?: boolean;
            address_keys?: any[];
        }
    ): void;
}

export namespace ChainTypes {
    const object_type: Record<string, number>;
    const impl_object_type: Record<string, number>;
    const reserved_spaces: {
        protocol_ids: number;
        account_ids: number;
        witness_ids: number;
    };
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
