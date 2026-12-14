/**
 * lib/pqc-ui-kit/pqMemoComposer.js — Headless PQ memo composer (WP-J4).
 *
 * Pure-JS, framework-agnostic composer for a PQ memo to attach to a transfer.
 * Validates the recipient BTSKEM key, builds the memo dict shape produced by
 * encodePQMemo (WP-J2), and tracks encryption state. The React/Preact port
 * mounts this state; encryption itself is delegated to lib/ecc pqMemo.
 *
 * No DOM, no framework, no network.
 */
import assert from "assert";

const STATUS = {
    IDLE: "idle",
    ENCRYPTING: "encrypting",
    ENCRYPTED: "encrypted",
    ERROR: "error",
};

/**
 * Create a PQ memo composer.
 *
 * @param {{ recipientEk?: string }} initial — recipient BTSKEM key
 * @returns {{ state: object, setRecipientEk: (ek: string) => void,
 *   setMessage: (msg: string) => void, encrypt: (encryptFn) => Promise<object>,
 *   clear: () => void }}
 */
export function pqMemoComposer(initial = {}) {
    let state = {
        status: STATUS.IDLE,
        recipientEk: initial.recipientEk || null,
        message: initial.message || "",
        memo: null,
        error: null,
    };

    function setRecipientEk(ek) {
        state = {
            ...state,
            recipientEk: ek || null,
            memo: null,
            error: null,
            status: ek ? STATUS.IDLE : STATUS.IDLE,
        };
        return state;
    }

    function setMessage(msg) {
        state = {...state, message: msg || "", memo: null, error: null};
        return state;
    }

    function _validateRecipientEk(ek) {
        assert(ek, "recipientEk is required");
        assert.equal(
            ek.slice(0, 6),
            "BTSKEM",
            "recipientEk must use the BTSKEM prefix"
        );
    }

    /**
     * Encrypt the memo using ``encryptFn`` (expected to return the encodePQMemo
     * dict from lib/ecc pqMemo). Sets status to encrypted on success, error on
     * failure.
     */
    async function encrypt(encryptFn) {
        state = {...state, status: STATUS.ENCRYPTING, error: null};
        try {
            _validateRecipientEk(state.recipientEk);
            assert(
                typeof encryptFn === "function",
                "encryptFn must be a function"
            );
            const memo = await encryptFn({
                recipientEk: state.recipientEk,
                message: state.message,
            });
            state = {
                ...state,
                status: STATUS.ENCRYPTED,
                memo,
                error: null,
            };
        } catch (err) {
            state = {
                ...state,
                status: STATUS.ERROR,
                error: err.message || String(err),
                memo: null,
            };
        }
        return state;
    }

    function clear() {
        state = {
            ...INITIAL_STATE,
            recipientEk: state.recipientEk,
        };
        return state;
    }

    function getState() {
        return state;
    }

    function isEncrypted() {
        return state.status === STATUS.ENCRYPTED;
    }

    function hasError() {
        return state.status === STATUS.ERROR;
    }

    return {
        getState,
        setRecipientEk,
        setMessage,
        encrypt,
        clear,
        isEncrypted,
        hasError,
        STATUS,
    };
}

const INITIAL_STATE = {
    status: STATUS.IDLE,
    recipientEk: null,
    message: "",
    memo: null,
    error: null,
};

export {STATUS, INITIAL_STATE};
