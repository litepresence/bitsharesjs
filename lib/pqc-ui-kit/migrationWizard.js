/**
 * lib/pqc-ui-kit/migrationWizard.js — Headless account migration wizard (WP-J4).
 *
 * Pure-JS, framework-agnostic state machine driving an account's migration
 * from a secp256k1 authority to a PQ (ML-DSA-87 / ML-KEM-1024) authority.
 * Steps:
 *
 *   idle -> generate-keys -> review -> confirm -> submit -> complete/error
 *
 * Returns the current step and derived data; the React/Preact port mounts
 * this state. No DOM, no framework.
 */
const STEPS = [
    "idle",
    "generate-keys",
    "review",
    "confirm",
    "submit",
    "complete",
    "error",
];

const INITIAL_STATE = {
    step: "idle",
    account: null,
    mldsaPublicKey: null,
    mlkemPublicKey: null,
    fingerprint: null,
    fee: null,
    submitted: false,
    error: null,
};

/**
 * Create a migration-wizard machine.
 *
 * @param {{ account: string }} initial — account to migrate
 * @returns {{ state: object, transition: (action: string, payload?: any) => object }}
 */
export function migrationWizard(initial = {}) {
    let state = {
        ...INITIAL_STATE,
        account: initial.account || null,
    };

    function transition(action, payload = {}) {
        const {step} = state;

        switch (action) {
            case "START":
                if (step !== "idle") break;
                if (!state.account) {
                    state = {
                        ...state,
                        step: "error",
                        error: "account required",
                    };
                    return state;
                }
                state = {
                    ...state,
                    step: "generate-keys",
                    error: null,
                };
                break;

            case "KEYS_GENERATED":
                if (step !== "generate-keys") break;
                state = {
                    ...state,
                    step: "review",
                    mldsaPublicKey: payload.mldsaPublicKey || null,
                    mlkemPublicKey: payload.mlkemPublicKey || null,
                    fingerprint: payload.fingerprint || null,
                };
                break;

            case "REVIEW_CONFIRMED":
                if (step !== "review") break;
                state = {...state, step: "confirm"};
                break;

            case "SUBMIT":
                if (step !== "confirm") break;
                state = {...state, step: "submit", fee: payload.fee || null};
                break;

            case "SUBMIT_SUCCESS":
                if (step !== "submit") break;
                state = {
                    ...state,
                    step: "complete",
                    submitted: true,
                    error: null,
                };
                break;

            case "SUBMIT_FAILURE":
                if (step !== "submit") break;
                state = {
                    ...state,
                    step: "error",
                    error: payload.error || "submission failed",
                    submitted: false,
                };
                break;

            case "RESET":
                state = {...INITIAL_STATE, account: state.account};
                break;

            default:
            // unknown action: no-op
        }

        return state;
    }

    function getState() {
        return state;
    }

    function isComplete() {
        return state.step === "complete";
    }

    function isError() {
        return state.step === "error";
    }

    return {
        getState,
        transition,
        isComplete,
        isError,
        STEPS,
    };
}

export {INITIAL_STATE, STEPS};
