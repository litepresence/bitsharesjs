/**
 * lib/pqc-ui-kit/index.js — Headless @bitshares/pqc-ui-kit component source (WP-J4).
 *
 * Pure-JS, framework-agnostic component source for the future UI rebuild.
 * These are the logical components that the separately published
 * @bitshares/pqc-ui-kit React/Preact package mounts:
 *
 *   keyTypeBadge        — BTSMLD / BTSKEM / legacy badge descriptor
 *   migrationWizard     — account migration state machine (secp256k1 -> PQ)
 *   pqMemoComposer      — PQ memo composition state machine
 *   feeEstimator        — PQ operation fee estimation
 *   sunsetCountdown     — legacy secp256k1 sunset countdown
 *
 * No DOM, no framework, no network. Component tests render these against
 * fixture API responses (test/pqc-ui-kit/).
 */
export {
    keyTypeBadge,
    TYPE_LABELS,
    TYPE_COLORS,
    PREFIX_INFO,
} from "./keyTypeBadge";
export {
    migrationWizard,
    INITIAL_STATE as MIGRATION_INITIAL_STATE,
    STEPS as MIGRATION_STEPS,
} from "./migrationWizard";
export {
    pqMemoComposer,
    STATUS as MEMO_STATUS,
    INITIAL_STATE as MEMO_INITIAL_STATE,
} from "./pqMemoComposer";
export {feeEstimator, DEFAULT_FEE_PARAMS, PQ_BYTE_SIZES} from "./feeEstimator";
export {
    sunsetCountdown,
    formatCountdown,
    MS_PER_DAY,
    MS_PER_HOUR,
    MS_PER_MINUTE,
    MS_PER_SECOND,
} from "./sunsetCountdown";
