module UiManage
  module Audit
    # Picks the firewall a check should judge. Network 9 replaced the legacy
    # rules with policies between zones; from then on the legacy list is
    # empty, and a check reading only that would pass whatever the firewall
    # does.
    module ZonePolicies
      # The zone policies the operator made, or nil when this controller still
      # uses the legacy rules and those are what to judge. Skips the check
      # when neither can be told.
      #
      # UniFi's own policies are left out: they are not the operator's to fix.
      def custom_zone_policies
        policies = context.client.readable(:firewall_policies)
        return policies.reject { |p| FirewallPolicy.predefined?(p) } if policies&.any?

        # Legacy rules only stand in for policies on a controller that does
        # not use zones yet. Anywhere else, what is left of them would be
        # judged in place of policies nobody read.
        unread = context.client.policies_unread
        skip!(unread) if unread
        nil
      end

      # The older rules. Not among a check's `requires`, because it can do
      # without them when there are policies.
      def older_rules
        data(:firewall_rules) || skip!(context.unavailable_reason(:firewall_rules))
      end
    end
  end
end
