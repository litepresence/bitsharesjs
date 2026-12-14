# Post-quantum migration guide for bitshares-js (3.x-PQ)

This guide explains how to migrate a BitShares integration (exchange, custody,
wallet, UI rebuild) from the legacy secp256k1 6.x SDK to the post-quantum
3.x-PQ line. It covers PQ key derivation, variant key types, PQ memos, wallet
v2, the registry client, and ws-tls transport.

This is the JavaScript counterpart of the python-bitshares
`docs/pq-migration-guide.md`; both SDKs implement identical wire formats
(BSIP-137..140) so a single integration strategy works across clients.

## 1. Why migrate

Every BitShares account stores its owner, active and memo keys in cleartext on
chain as 33-byte compressed secp256k1 points. Unlike P2PKH there is no hash
shield: a quantum computer can recover the private key from the public key and
spend from any account, active or dormant. The migration replaces these keys
with ML-DSA-87 signature keys (2,592 bytes) and ML-KEM-1024 memo/encapsulation
keys (1,568 bytes).

Users keep their existing 16-word brainkey. PQ keys are derived from it, so no
new backup is required.

## 2. PQ key derivation from your brainkey

PQ keys are derived deterministically from the brainkey via HKDF-SHA-384
(BSIP-138, Section 3.3). One ML-DSA-87 seed (32 B) and one ML-KEM-1024 seed
(64 B) are derived per role (owner, active, memo):

```js
import { brainKeyPq } from "bitsharesjs";

const brainkeyBytes = Buffer.from(
  "abandon ... abandon about",
  "utf8"
);
const chainId = Buffer.from(
  "4018d7844c78f6a6c41c6a552b898022310fc5dec06da467ee7905a8dad512c8",
  "hex"
);

const seeds = brainKeyPq.derivePqSeeds(brainkeyBytes, chainId, 0, "owner");
// seeds.mldsaSeed  -> 32-byte ML-DSA-87 seed
// seeds.mlkemSeed  -> 64-byte ML-KEM-1024 seed
```

The same brainkey, chain_id and account_index always produce the same seeds,
so any wallet that implements BSIP-138 derives identical keys.

## 3. Variant key types and base58 encoding

Keys are versioned variants (BSIP-137, S-1/S-2). The wire format is
`[varint type][varint length][raw data]`:

| Tag | Type | Raw size | Base58 prefix | Checksum |
|-----|------|----------|---------------|----------|
| 0   | legacy secp256k1 | 33 B | BTS | RIPEMD-160 |
| 1   | ML-DSA-87 | 2592 B | BTSMLD | SHA-384 |
| 2   | ML-DSA-65 | 1952 B | BTSMLD | SHA-384 |
| 4   | SHA-256 commitment | 32 B | BTSMLD | SHA-384 |

ML-KEM encapsulation (memo) keys use the `BTSKEM` prefix with a SHA-384
checksum. Serialize and deserialize variant keys:

```js
import { PublicKeyVariant, SignatureVariant } from "bitsharesjs";

// from raw bytes
const pk = new PublicKeyVariant(1, mldsaPublicKeyBytes); // ML-DSA-87

// to base58 (BTSMLD prefix, SHA-384 checksum)
console.log(pk.toPublicKeyString()); // BTSMLD...

// from base58
const pk2 = PublicKeyVariant.fromPublicKeyString("BTSMLD...");

// ML-KEM memo key (BTSKEM prefix)
const kem = PublicKeyVariant.fromKemPublicKey(mlkemEkBytes);
console.log(kem.toKemString()); // BTSKEM...
```

Signatures use `SignatureVariant` with the same wire format (ML-DSA-87
signatures are 4,627 bytes).

## 4. PQ memos

Replace the malleable secp256k1 ECIES memo with ML-KEM-1024 encapsulation plus
AES-256-GCM (BSIP-139). The recipient publishes their ML-KEM encapsulation key
as a BTSKEM address:

```js
import { pq, pqMemo } from "bitsharesjs";

// recipient publishes a BTSKEM key; parse it
const recipientKem = PublicKeyVariant.fromKemString("BTSKEM...");

// encrypt a memo for the recipient (ephemeral sender key, AES-256-GCM)
const memoDict = await pqMemo.encodePQMemo(recipientKem.data, "memo text");
// { message, nonce, version, from_ek, to_ek, ct }

// decrypt with the recipient's decapsulation key
const plaintext = await pqMemo.decodePQMemo(
  memoDict,
  recipientDk,     // 3168-byte ML-KEM-1024 decapsulation key
  recipientKem.data
);
```

The hybrid transition flag (`options.hybrid`) selects the HKDF-SHA-384 context
string (`-pq` vs `-hybrid`) exactly as python-bitshares does.

## 5. Wallet v2 (Argon2id + AES-256-GCM)

Wallet v2 hardens the passphrase with Argon2id (>= 64 MiB, t=3, p=1) and
encrypts each WIF with AES-256-GCM under a master key:

```js
import { WalletV2, argon2id } from "bitsharesjs";

const wallet = await WalletV2.create("correct horse battery staple", "wallet.json");
wallet.addKey(wif, publicKey);
wallet.save("wallet.json");
wallet.lock();

const w2 = WalletV2.load("wallet.json");
await w2.unlock("correct horse battery staple");
const wif = w2.getPrivateKey(publicKey);
```

Legacy v1 stores import through `WalletV2.importV1(v1Store, ...)`.

## 6. PQ key registry (BSIP-140)

Publish and resolve PQ memo keys on-chain without a hard fork. Resolve an
account to its published BTSKEM key + fingerprint:

```js
import { RegistryClient, computeFingerprint } from "bitsharesjs";

const client = new RegistryClient(chainApi, { opId: REGISTRY_OP_ID });
const entry = await client.getMemoKey("1.2.101");
// { account, pqMemoKey: "BTSKEM...", fingerprint: "abcd1234" }

// display the fingerprint for out-of-band verification
console.log("verify this fingerprint:", computeFingerprint(entry.pqMemoKey));
```

## 7. ws-tls transport (RFC 10024)

All node RPC / WebSocket endpoints use TLS 1.3 with RFC 10024 PQ/T hybrid
groups. `PqWs` enforces wss:// and, in `requirePQ` mode, refuses endpoints that
do not advertise PQ node features:

```js
import { wsTls } from "bitsharesjs";

const ws = new wsTls.PqWs(new wsTls.PqWsConfig({ requirePQ: true }));
const info = await ws.connect("wss://seed.pq.bitshares.example");
// info.negotiatedGroup, info.nodePqFeatures
```

## 8. Migration operation

`TransactionBuilder` carries the `account_migrate_pq` operation that moves an
account's authority from secp256k1 to ML-DSA-87 / ML-KEM-1024 keys at the hard
fork (consensus-gated). Build, sign and broadcast it as a normal transaction
once the chain activates it (Gate G1).

### Operation serializer key rename (3.x-PQ pre-release)

The JS serializer key for the `unblind_to_pq_account` operation (tag 78) was
renamed to `unblind_to_pq_account_operation` to match the C++ core type name.
The old name is kept as a deprecated alias during the 3.x-PQ pre-release window.

```js
// Before (deprecated):
const op = ChainTypes.operations.unblind_to_pq_account;
// After (canonical, matches C++ core):
const op = ChainTypes.operations.unblind_to_pq_account_operation;
```

The deprecated alias `unblind_to_pq_account` will be removed in the next major
version. Update integrations to use `unblind_to_pq_account_operation` before
then.

## 9. Migration checklist

- [ ] Derive PQ keys from the existing brainkey (BSIP-138).
- [ ] Publish your PQ memo key via the registry (BSIP-140).
- [ ] Switch memos to `encodePQMemo` / `decodePQMemo` (BSIP-139).
- [ ] Migrate wallet storage to wallet v2 (Argon2id + AES-256-GCM).
- [ ] Point connections at wss:// RFC 10024 endpoints with `requirePQ`.
- [ ] Prepare `account_migrate_pq` for the hard fork activation.
- [ ] Run the exchange/custodian conformance suite against a testnet sandbox.
