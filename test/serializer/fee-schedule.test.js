import assert from "assert";
import {ops} from "../../lib/serializer";

describe("fee schedule / chain_parameters serialization", function () {
    it("serializes chain_parameters with all PQ extensions", function () {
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
            witness_pay_vesting_seconds: 3600,
            worker_budget_per_day: 50000000,
            max_predicate_opcode: 10,
            fee_liquidation_threshold: 100000000,
            accounts_per_fee_scale: 1000,
            account_fee_scale_bitshifts: 4,
            max_authority_depth: 4,
            extensions: [
                {name: "pq_authority_deadline", value: 1767225600},
                {name: "pq_witness_deadline", value: 1767225600},
                {name: "pq_emergency_sunset", value: false},
                {name: "pq_serialization_active", value: true},
                {name: "pq_protected_profile_active", value: true},
                {name: "disabled_pq_schemes", value: 0},
                {name: "pq_exit_window_seconds", value: 7776000},
                {name: "pq_confidential_disabled_time", value: 0},
            ],
        };
        const hex = types.scoped_pq_format(
            "current",
            () => ops.chain_parameters.toHex(params)
        );
        const back = types.scoped_pq_format(
            "current",
            () => ops.chain_parameters.fromHex(hex)
        );
        assert.equal(back.witness_pay_vesting_seconds, 3600);
        assert.equal(back.extensions[7].name, "pq_confidential_disabled_time");
    });
});
