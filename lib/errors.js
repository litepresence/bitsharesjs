/**
 * Centralized error messages for bitshares-js.
 * CE-cont-04/05: Replace repeated string literals with constants.
 */

export const ErrorMessages = {
  // TransactionBuilder errors
  ALREADY_FINALIZED: "TransactionBuilder: already finalized",
  NOT_FINALIZED: "TransactionBuilder: not finalized",
  NO_OPERATIONS: "TransactionBuilder: add operations first",
  MISSING_SIGNING_KEY: "TransactionBuilder: missing signing key",

  // PublicKey/PrivateKey/Address errors
  CHECKSUM_MISMATCH: "Checksum did not match",
  INVALID_WIF: "Invalid WIF format",
  INVALID_PUBLIC_KEY: "Invalid public key format",
  INVALID_PRIVATE_KEY: "Invalid private key format",

  // PQ errors
  PQ_MEMO_HYBRID_NOT_SUPPORTED: "hybrid memo not supported in JS: classical ECDH leg not implemented",
  PQ_MEMO_KEY_REQUIRED: "recipient_classical_key is required for hybrid memos",
  PQ_MEMO_INVALID_KEY_LEN: "recipient_classical_key must be 33 bytes",

  // Network/chain errors
  MISMATCHED_CHAIN_ID: "Mismatched chain_id",
  RPC_CONNECTION_FAILED: "RPC connection failed",
  API_ERROR: "API error",

  // General validation
  INVALID_OPERATION: "Invalid operation format",
  EXPECTING_ARRAY: "Expecting array [operation_id, operation]",
};

export function formatError(template, ...args) {
  return template.replace(/{(\d+)}/g, (match, index) => args[index] || match);
}