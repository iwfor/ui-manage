module UiManage
  # How a zone firewall policy reads to a person: zone, network, and client
  # names in place of ids. Shared by the `firewall` view and the commands
  # that change policies, so both describe one the same way.
  #
  # +networks+ and +clients+ are callables, read only when a policy refers to
  # one: most do not. A name that cannot be read is no reason to fail: the id
  # or MAC address is shown instead.
  class PolicyPresenter
    HEADINGS = %w[Name Enabled Action Source Destination Protocol States Logging Index].freeze

    # Few policies have any, so the table gets this column only when one does.
    LIMITS = 'Other Limits'.freeze

    def initialize(zones:, networks: -> { [] }, clients: -> { [] }, anon: Anonymizer.new(false), macs: false)
      @macs     = macs
      @zones    = Array(zones).to_h { |z| [z['_id'], z] }
      @networks = networks
      @clients  = clients
      @anon     = anon
      # Registered up front, so a zone name inside a policy name is replaced too.
      @zones.each_key { |id| zone_name(id) }
    end

    # Registers every network and client name with the anonymizer, for a
    # policy named after one it does not refer to. Without --anon nothing is
    # read. Raises when they cannot be read: they could not be replaced.
    def register_names
      return unless @anon.enabled?

      @networks.call.each { |n| @anon.label(n['name']) }
      @clients.call.each { |c| [c['name'], c['hostname']].each { |name| @anon.device_name(name) } }
    end

    # UniFi's own zones have the same names everywhere; only a custom one says
    # anything about this network.
    def zone_name(id)
      zone = @zones[id]
      return id.to_s if zone.nil?

      FirewallZone.custom?(zone) ? @anon.label(zone['name']) : zone['name']
    end

    # By zone pair, then index: the order the gateway evaluates them in.
    def ordered(policies)
      policies.sort_by { |p| [*FirewallPolicy.zone_pair(p).map { |id| zone_name(id).downcase }, p['index'].to_i] }
    end

    # Headings and rows for the +policies+.
    def table(policies)
      limited = policies.any? { |p| limits(p).any? }
      rows = policies.map do |policy|
        facts = facts(policy)
        [name(policy), Formatter.enabled_badge(policy['enabled']),
         *facts.values_at('action', 'from', 'to', 'protocol', 'states', 'logging'), policy['index'],
         *(facts['other limits'].sub(/\Anone\z/, '-') if limited)]
      end
      [limited ? [*HEADINGS, LIMITS] : HEADINGS, rows]
    end

    def name(policy) = @anon.scrub(policy['name'])

    def summary(policy)
      from, to = FirewallPolicy.ends(policy).map { |e| endpoint(e) }
      "#{policy['action'].to_s.downcase}, #{from} -> #{to}"
    end

    def ip_version(policy)
      version = policy['ip_version'] || 'BOTH'
      version == 'BOTH' ? 'IPv4 and IPv6' : version.sub(/\AIPV/, 'IPv')
    end

    # What a policy does, as label => value.
    def facts(policy)
      from, to = FirewallPolicy.ends(policy).map { |e| endpoint(e) }
      {
        'enabled'        => yes_no(policy['enabled']),
        'action'         => policy['action'].to_s.downcase,
        'from'           => from,
        'to'             => to,
        'protocol'       => "#{'not ' if policy['match_opposite_protocol']}#{policy['protocol'] || 'all'}",
        'states'         => states(policy),
        'return traffic' => yes_no(policy['create_allow_respond']),
        'logging'        => yes_no(policy['logging']),
        'other limits'   => limits(policy).then { |list| list.empty? ? 'none' : list.join(', ') }
      }
    end

    private

    def yes_no(value) = value ? 'yes' : 'no'

    # What else narrows a policy: settings most policies leave alone, and this
    # tool does not change.
    def limits(policy)
      type = FirewallPolicy.icmp_type(policy)
      [
        ip_family(policy),
        ('IPsec only' if policy['match_ip_sec']),
        ("ICMP type #{words(type)}" if type),
        ("schedule: #{schedule(policy['schedule'])}" unless FirewallPolicy.always?(policy))
      ].compact
    end

    # Left out when an address in the policy already says it.
    def ip_family(policy)
      version = policy['ip_version'] || 'BOTH'
      return if version == 'BOTH'

      ips = FirewallPolicy.ends(policy).reject { |e| e['match_opposite_ips'] }.flat_map { |e| Array(e['ips']) }
      return if ips.any? && ips.all? { |ip| ip.to_s.include?(':') == (version == 'IPV6') }

      "#{ip_version(policy)} only"
    end

    def schedule(value)
      mode = value.is_a?(Hash) ? value['mode'].to_s : ''
      mode.empty? ? 'of an unknown kind (see the UniFi UI)' : "#{words(mode)} (times: see the UniFi UI)"
    end

    def words(constant) = constant.to_s.downcase.tr('_', ' ')

    def states(policy)
      case policy['connection_state_type']
      when 'CUSTOM'       then Array(policy['connection_states']).map(&:downcase).join(', ')
      when 'RESPOND_ONLY' then 'return only'
      else 'all'
      end
    end

    def endpoint(part)
      [zone_name(part['zone_id']), target(part), port(part)].compact.join(' ')
    end

    def target(part)
      kind  = part['matching_target'] || 'ANY'
      items = case kind
              when 'ANY'     then return nil
              when 'IP'      then Array(part['ips']).map { |ip| @anon.address(ip) }
              when 'CLIENT'  then Array(part['client_macs']).map { |mac| client_name(mac) }
              when 'NETWORK' then Array(part['network_ids']).map { |id| network_name(id) }
              else []
              end
      # A kind this tool does not read still limits the policy, and must not
      # look like "any".
      text = items.empty? ? "(#{kind.downcase.tr('_', ' ')} list)" : items.join(', ')
      part['match_opposite_ips'] || part['match_opposite_networks'] ? "not #{text}" : text
    end

    def port(part)
      kind = part['port_matching_type'] || 'ANY'
      return nil if kind == 'ANY'

      "#{'not ' if part['match_opposite_ports']}#{kind == 'SPECIFIC' ? "port #{part['port']}" : '(port list)'}"
    end

    def client_name(mac)
      @client_names ||= read(@clients).to_h { |c| [c['mac'].to_s.downcase, c['name'] || c['hostname']] }
      name = @client_names[mac.to_s.downcase].to_s
      return @anon.mac(mac) if name.empty?

      @macs ? "#{@anon.device_name(name)} (#{@anon.mac(mac)})" : @anon.device_name(name)
    end

    def network_name(id)
      @network_names ||= read(@networks).to_h { |n| [n['_id'], n['name']] }
      @anon.label(@network_names[id] || id)
    end

    def read(source)
      source.call
    rescue Client::ApiError
      []
    end
  end
end
