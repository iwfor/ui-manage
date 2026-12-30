module UiManage
  module Audit
    module Checks
      # A drop or reject rule with logging off still protects the network, but
      # leaves nothing to look at afterwards — which is when you most want it.
      class FirewallLogging < Check
        include ZonePolicies

        id          :firewall_rule_logging
        title       'Blocking firewall rule without logging'
        category    :security
        severity    :low
        remediation 'Settings > Firewall & Security > Firewall Rules > (rule) > Logging. ' \
                    'Worth enabling at least on rules facing the internet. For a zone policy: ' \
                    '`ui-manage policy-set NAME --log`.'

        BLOCKING = %w[drop reject block].freeze

        def run
          policies = custom_zone_policies
          rules    = (policies || older_rules).select do |rule|
            rule['enabled'] && BLOCKING.include?(rule['action'].to_s.downcase) && !rule['logging']
          end
          return if rules.empty?

          # One finding rather than one per rule: on most sites this is a
          # setting applied consistently, and a finding per rule would bury
          # everything else.
          names = rules.first(10).map { |r| r['name'] }
          finding(
            names:    names,
            message:  "#{rules.size} blocking firewall #{noun(policies, rules.size)} " \
                      "#{rules.size == 1 ? 'has' : 'have'} logging disabled, so blocked " \
                      'traffic leaves no record.',
            evidence: { 'count' => rules.size, 'rules' => names }
          )
        end

        private

        def noun(policies, count)
          return count == 1 ? 'policy' : 'policies' if policies

          count == 1 ? 'rule' : 'rules'
        end
      end
    end
  end
end
