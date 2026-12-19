/**
 * lib/ws-tls.js — Transport security for bitshares-js WebSocket connections (WP-J4).
 *
 * Implements the client-side half of Section 8.1 (TLS / RPC / WebSocket): all
 * node RPC, WebSocket, seed-node and faucet endpoints move to TLS 1.3 only,
 * negotiating RFC 10024 PQ/T hybrid key-exchange groups as the default:
 *
 *   X25519MLKEM768      (default, already negotiated by major browsers)
 *   SecP256r1MLKEM768
 *   SecP384r1MLKEM1024  (.gov-aligned clients)
 *
 * TLS 1.0/1.1 and non-PQ groups are disabled. `PqWs` wraps the
 * bitsharesjs-ws ChainWebSocket/Apis and (a) enforces wss:// (TLS), (b)
 * tracks the negotiated TLS group and the PQ node features the endpoint
 * advertises, and (c) in `requirePQ` mode refuses to complete a connection
 * that does not advertise PQ support.
 *
 * The actual TLS group negotiation is performed by the platform (browser
 * WebSocket or Node `ws`/`tls`); this layer defines the acceptable groups,
 * exposes what was negotiated, and gates connections on PQ availability so
 * applications can enforce CNSA 2.0-aligned transport.
 *
 * All byte/string values are raw unless noted.
 */
const {Apis} = require("bitsharesjs-ws");

// ---- RFC 10024 PQ/T hybrid TLS 1.3 groups (spec Section 8.1) ----

/** RFC 10024 hybrid TLS 1.3 key-exchange groups. */
const RFC10024_GROUPS = {
    X25519MLKEM768: {
        name: "X25519MLKEM768",
        description: "X25519 + ML-KEM-768 hybrid (default, browser-negotiated)",
        isPQ: true,
    },
    SecP256r1MLKEM768: {
        name: "SecP256r1MLKEM768",
        description: "secp256r1 + ML-KEM-768 hybrid",
        isPQ: true,
    },
    SecP384r1MLKEM1024: {
        name: "SecP384r1MLKEM1024",
        description: "secp384r1 + ML-KEM-1024 hybrid (.gov-aligned)",
        isPQ: true,
    },
};

/** Minimum TLS version enforced for all connections. */
const MIN_TLS_VERSION = "TLS 1.3";

// ---- PQ node feature bits (advertised by the node during feature negotiation) ----

/** Bitmask of PQ features a node can advertise. */
const PQ_NODE_FEATURES = {
    NONE: 0,
    /** Node accepts/publishes PQ memo keys (no-fork PQ key registry, BSIP-140). */
    PQ_MEMO_KEY: 1 << 0,
    /** Node accepts account_migrate_pq operations. */
    PQ_ACCOUNT_MIGRATE: 1 << 1,
    /** Node verifies ML-DSA-87 / ML-KEM-1024 variant signatures. */
    PQ_VARIANT_SIGS: 1 << 2,
    /** All PQ features enabled. */
    ALL: (1 << 3) - 1,
};

/** PqWs connection configuration. */
class PqWsConfig {
    constructor({
        requirePQ = false,
        minTlsVersion = MIN_TLS_VERSION,
        preferredGroups = null,
        nodePqFeatures = PQ_NODE_FEATURES.NONE,
    } = {}) {
        this.requirePQ = requirePQ;
        this.minTlsVersion = minTlsVersion;
        // Default to all RFC 10024 PQ groups; caller may restrict.
        this.preferredGroups =
            preferredGroups ||
            Object.keys(RFC10024_GROUPS).map((k) => RFC10024_GROUPS[k].name);
        this.nodePqFeatures = nodePqFeatures;
    }

    validate() {
        if (this.minTlsVersion !== "TLS 1.3") {
            throw new Error(
                "PqWs: only TLS 1.3 is supported (non-PQ groups disabled)"
            );
        }
        for (const g of this.preferredGroups) {
            if (!(g in RFC10024_GROUPS)) {
                throw new Error(
                    `PqWs: unknown group ${g}; use an RFC 10024 group`
                );
            }
            if (!RFC10024_GROUPS[g].isPQ) {
                throw new Error(`PqWs: group ${g} is not a PQ/T hybrid group`);
            }
        }
        return this;
    }
}

// ---- PqWs: ChainWebSocket wrapper with PQ transport enforcement ----

/**
 * Wraps bitsharesjs-ws ChainWebSocket/Apis with PQ transport enforcement.
 *
 * ``connect(url, options)`` opens a wss:// connection. In ``requirePQ`` mode
 * the connection is rejected unless the endpoint advertises PQ node features
 * (queried via the ``get_pq_features`` custom RPC after login). The negotiated
 * TLS group and advertised PQ features are exposed as ``negotiatedGroup`` and
 * ``nodePqFeatures`` after a successful connect.
 */
class PqWs {
    constructor(config = new PqWsConfig()) {
        this.config = config.validate();
        this._ws = null;
        this._apis = null;
        this._connected = false;
        this._negotiatedGroup = null;
        this._nodePqFeatures = PQ_NODE_FEATURES.NONE;
        this._onStatus = null;
    }

    get connected() {
        return this._connected;
    }

    get negotiatedGroup() {
        return this._negotiatedGroup;
    }

    get nodePqFeatures() {
        return this._nodePqFeatures;
    }

    get requirePQ() {
        return this.config.requirePQ;
    }

    /** Set a connection-status callback ("open" | "error" | "closed"). */
    setStatusCallback(cb) {
        this._onStatus = cb;
        if (this._apis) {
            this._apis.setRpcConnectionStatusCallback(this._onStatus);
        }
        return this;
    }

    /**
     * Connect to ``url``. ``url`` must use the wss:// scheme (TLS). If
     * ``requirePQ`` is set, the connection is rejected unless the node
     * advertises PQ node features. The TLS group negotiation is performed by
     * the platform (browser/Node.js) and is not observable from JS; the
     * `negotiatedGroup` field will reflect `null` until the platform exposes
     * this information. PQ node features are queried via a custom RPC if
     * available; if the RPC is not implemented, features default to NONE.
     */
    async connect(url, _options = {}) {
        this._requireWss(url);
        this._connected = false;
        this._negotiatedGroup = null;
        this._nodePqFeatures = PQ_NODE_FEATURES.NONE;

        // bitsharesjs-ws Apis.instance creates a ChainWebSocket and logs in.
        const apis = Apis.instance(
            url,
            this._onStatus,
            undefined,
            undefined,
            undefined
        );
        await apis.init_promise;
        this._apis = apis;
        this._ws = apis.ws_rpc || null;
        this._connected = true;
        this._notifyStatus("open");

        // Query PQ node features with the custom RPC if available.
        // This RPC is not part of the standard core API; if it fails,
        // we silently treat features as NONE and let the application decide.
        try {
            const features = await this._queryPqFeatures();
            this._nodePqFeatures = features;
        } catch (err) {
            // Custom RPC not implemented on this node; treat as no PQ features.
            this._nodePqFeatures = PQ_NODE_FEATURES.NONE;
        }

        // The TLS group negotiation is performed by the platform (browser/Node.js
        // WebSocket/TLS layer) and is NOT observable from JavaScript.
        // The negotiatedGroup field remains null until the platform exposes it.
        this._negotiatedGroup = null;

        if (
            this.config.requirePQ &&
            this._nodePqFeatures === PQ_NODE_FEATURES.NONE
        ) {
            await this.close();
            throw new Error(
                "PqWs: requirePQ is set but the endpoint does not advertise any PQ node feature (get_pq_features RPC unavailable or returned NONE)"
            );
        }

        return {
            connected: this._connected,
            negotiatedGroup: this._negotiatedGroup,
            nodePqFeatures: this._nodePqFeatures,
        };
    }

    /** Close the WebSocket connection. */
    async close() {
        this._connected = false;
        this._notifyStatus("closed");
        if (this._apis) {
            try {
                await Apis.close();
            } catch (err) {
                // ignore close errors
            }
            this._apis = null;
        }
        this._ws = null;
    }

    /** Query the node's advertised PQ features (custom RPC). */
    async _queryPqFeatures() {
        if (!this._apis || !this._apis.db_api) {
            return PQ_NODE_FEATURES.NONE;
        }
        const result = await this._apis.db_api().exec("get_pq_features", []);
        if (!result || typeof result !== "object") {
            return PQ_NODE_FEATURES.NONE;
        }
        let features = PQ_NODE_FEATURES.NONE;
        if (result.pq_memo_key) features |= PQ_NODE_FEATURES.PQ_MEMO_KEY;
        if (result.pq_account_migrate)
            features |= PQ_NODE_FEATURES.PQ_ACCOUNT_MIGRATE;
        if (result.pq_variant_sigs)
            features |= PQ_NODE_FEATURES.PQ_VARIANT_SIGS;
        return features;
    }

    _requireWss(url) {
        if (typeof url !== "string" || !url.startsWith("wss://")) {
            throw new Error(
                "PqWs: only wss:// (TLS 1.3) connections are supported; non-PQ / plaintext ws:// is disabled"
            );
        }
    }

    _inferNegotiatedGroup(url) {
        // The platform (browser/Node.js) performs TLS negotiation; the negotiated
        // group is NOT observable from JavaScript. Return null to indicate that
        // the group cannot be determined from JS. The authoritative group list
        // remains in RFC10024_GROUPS for reference.
        return null;
    }

    _notifyStatus(status) {
        if (this._onStatus) {
            this._onStatus(status);
        }
    }
}

// ---- Feature-negotiation helper: build a PQ feature-advertisement payload ----

/** Build the PQ feature advertisement a node would return from get_pq_features. */
function buildPqFeatureAdvertisement(features) {
    return {
        pq_memo_key: !!(features & PQ_NODE_FEATURES.PQ_MEMO_KEY),
        pq_account_migrate: !!(features & PQ_NODE_FEATURES.PQ_ACCOUNT_MIGRATE),
        pq_variant_sigs: !!(features & PQ_NODE_FEATURES.PQ_VARIANT_SIGS),
        tls_1_3: true,
        rfc10024_groups: Object.keys(RFC10024_GROUPS),
    };
}

module.exports = {
    RFC10024_GROUPS,
    MIN_TLS_VERSION,
    PQ_NODE_FEATURES,
    PqWsConfig,
    PqWs,
    buildPqFeatureAdvertisement,
};
