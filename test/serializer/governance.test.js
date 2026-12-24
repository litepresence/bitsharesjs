import assert from "assert";
import {ops} from "../../lib/serializer";

describe("governance serialization", function () {
    it("serializes committee_member_update_global_parameters with chain_parameters", function () {
        const op = {
            fee: {amount: 0, asset_id: "1.3.0"},
            new_parameters: {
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
                extensions: [],
            },
        };
        const hex = ops.committee_member_update_global_parameters.toHex(op);
        const back = ops.committee_member_update_global_parameters.fromHex(hex);
        // witness_pay_vesting_seconds is not reflected by core's chain_parameters.
        assert.equal(
            back.new_parameters.witness_pay_vesting_seconds,
            undefined
        );
        assert.equal(back.new_parameters.block_interval, 5);
        assert.equal(back.new_parameters.maximum_witness_count, 21);
    });
});
