import assert from "assert";
import {ops, types} from "../../lib/serializer";

describe("fee schedule / chain_parameters serialization", function () {
    it("serializes chain_parameters with all PQ extensions", function () {
        const extensions = {
            updatable_htlc_options: {
                max_timeout_secs: 86400,
                max_preimage_size: 4096,
            },
            custom_authority_options: {
                max_custom_authority_lifetime_seconds: 2592000,
                max_custom_authorities_per_account: 50,
                max_custom_authorities_per_account_op: 20,
                max_custom_authority_restrictions: 10,
            },
            market_fee_network_percent: 2500,
            maker_fee_discount_percent: 500,
            pq_signature_data_fee: 100000,
            maximum_signature_data_size: 10000,
            pq_serialization_active: true,
            disabled_pq_schemes: 2,
            pq_emergency_sunset: false,
            pq_authority_deadline: 1767225600,
            pq_witness_deadline: 1767225600,
            pq_protected_profile_active: true,
            pq_migration_percent: 55,
            pq_exit_window_seconds: 7776000,
            pq_activation_block_num: 123456,
            pq_confidential_disabled_time: 1700000000,
            pq_canary_public_key: "02deadbeef",
            pq_canary_signature: "30440220cafe",
        };
        const params = {
            current_fees: {
                parameters: [],
                scale: 0,
            },
            block_interval: 5,
            maintenance_interval: 600,
            maintenance_skip_slots: 3,
            committee_proposal_review_period: 3600,
            maximum_transaction_size: 4096,
            maximum_block_size: 1000000,
            maximum_time_until_expiration: 86400,
            maximum_proposal_lifetime: 86400,
            maximum_asset_whitelist_authorities: 10,
            maximum_asset_feed_publishers: 20,
            maximum_witness_count: 21,
            maximum_committee_count: 11,
            maximum_authority_membership: 10,
            reserve_percent_of_fee: 0,
            network_percent_of_fee: 20,
            lifetime_referrer_percent_of_fee: 80,
            cashback_vesting_period_seconds: 3600,
            cashback_vesting_threshold: 100000,
            count_non_member_votes: true,
            allow_non_member_whitelists: false,
            witness_pay_per_block: 100000,
            worker_budget_per_day: 50000000,
            max_predicate_opcode: 10,
            fee_liquidation_threshold: 100000000,
            accounts_per_fee_scale: 1000,
            account_fee_scale_bitshifts: 4,
            max_authority_depth: 4,
            extensions,
        };
        const hex = types.scoped_pq_format(
            "current",
            () => ops.chain_parameters.toHex(params)
        );
        const back = types.scoped_pq_format(
            "current",
            () => ops.chain_parameters.fromHex(hex)
        );
        const backObj = types.scoped_pq_format(
            "current",
            () => ops.chain_parameters.toObject(back)
        );
        // witness_pay_vesting_seconds is not in core's FC_REFLECT or wire format.
        assert.equal(back.witness_pay_vesting_seconds, undefined);
        assert.ok(backObj.extensions);
        for (const key of Object.keys(extensions)) {
            assert.deepEqual(
                backObj.extensions[key],
                extensions[key],
                `extension ${key} must round-trip`
            );
        }
        assert.deepEqual(Object.keys(backObj.extensions).sort(), Object.keys(extensions).sort());
    });
});
