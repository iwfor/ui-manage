module UiManage
  module Audit
    module Checks
      # An enabled accept rule with no source and no destination restriction
      # matches everything, and every rule below it in the same ruleset never
      # runs.
      #
      # On a zone-based controller the same goes for a policy, between the two
      # zones it names.
      class FirewallPermissive < Check
        include ZonePolicies

        id          :firewall_permissive_rule
        title       'Firewall rule accepting any source to any destination'
        category    :security
        severity    :critical
        remediation 'Settings > Firewall & Security > Firewall Rules: narrow the ' \
                    'source or destination, or delete the rule if it was a temporary ' \
                    'diagnostic that stayed.'

        # A wide-open accept from the internet is categorically worse than one
        # between internal networks.
        WAN_RULESETS = %w[WAN_IN WAN_LOCAL WANv6_IN WANv6_LOCAL].freeze

        def run
          policies = custom_zone_policies
          policies ? judge_policies(policies) : judge_rules
        end

        private

        def judge_policies(policies)
          zones = Array(context.client.readable(:firewall_zones)).to_h { |z| [z['_id'], z] }

          policies.each do |policy|
            next unless policy['enabled'] && FirewallPolicy.allow?(policy) && wide_open?(policy)

            from, to = FirewallPolicy.zone_pair(policy).map { |id| zones[id] || { 'name' => 'an unknown zone' } }
            # A source zone that could not be looked up may be the internet.
            from_wan = FirewallZone.external?(from) || !from.key?('_id')
            finding(
              subject:  policy['name'],
              names:    [from, to].select { |z| FirewallZone.custom?(z) }.map { |z| z['name'] },
              severity: from_wan ? :critical : :high,
              message:  "#{policy['name']} allows #{traffic(policy)} from #{from['name']} to #{to['name']}" \
                        "#{', from the internet' if FirewallZone.external?(from)}" \
                        "#{', with exceptions' if FirewallPolicy.exceptions?(policy)}.",
              evidence: { 'from' => from['name'], 'to' => to['name'], 'index' => policy['index'],
                          'protocol' => policy['protocol'] || 'all' }
            )
          end
        end

        # Opens new connections (one that only lets replies back does not) and
        # limits neither the traffic itself nor either end.
        def wide_open?(policy)
          FirewallPolicy.states(policy).include?('NEW') && !FirewallPolicy.special_traffic?(policy) &&
            FirewallPolicy.ends(policy).all? { |part| FirewallPolicy.unrestricted?(part) }
        end

        def traffic(policy)
          protocol = policy['protocol'] || 'all'
          return 'anything' if protocol == 'all'

          "#{policy['match_opposite_protocol'] ? 'everything but' : 'all'} #{protocol} traffic"
        end

        def judge_rules
          older_rules.each do |rule|
            next unless rule['enabled']
            next unless rule['action'].to_s.casecmp?('accept')
            next unless unrestricted?(rule, 'src') && unrestricted?(rule, 'dst')

            from_wan = WAN_RULESETS.include?(rule['ruleset'].to_s)
            finding(
              subject:  rule['name'],
              severity: from_wan ? :critical : :high,
              message:  "#{rule['name']} (#{rule['ruleset']}) accepts any source to any " \
                        "destination#{from_wan ? ', from the internet' : ''}.",
              evidence: { 'ruleset' => rule['ruleset'], 'index' => rule['rule_index'] || rule['index'],
                          'protocol' => rule['protocol'] || 'all' }
            )
          end
        end

        # A direction is unrestricted when it names no address, no firewall
        # group, and no network.
        def unrestricted?(rule, direction)
          rule["#{direction}_address"].to_s.strip.empty? &&
            Array(rule["#{direction}_firewallgroup_ids"]).empty? &&
            rule["#{direction}_networkconf_id"].to_s.strip.empty?
        end
      end
    end
  end
end
