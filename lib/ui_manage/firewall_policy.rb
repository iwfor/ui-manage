require 'ipaddr'

module UiManage
  # Turns the options a user gives for a zone-based firewall policy into the
  # record the controller stores (Network 9 and later). Pure functions, like
  # NetworkConfig: nothing here talks to a controller.
  #
  # #build and #change are the same code. A new policy is a change to BLANK,
  # so the defaults and the checks cannot differ between the two. Checks look
  # at the record a change leaves, not only at the options given: adding a
  # port to a policy for all protocols is as wrong as asking for both at once.
  module FirewallPolicy
    class Invalid < ArgumentError; end

    ACTIONS = %w[allow block].freeze

    PROTOCOLS      = %w[all tcp udp tcp_udp icmp icmpv6].freeze
    PORT_PROTOCOLS = %w[tcp udp tcp_udp].freeze

    # Where a policy for each protocol keeps the message type it is for.
    ICMP_TYPE_KEYS = { 'icmp' => 'icmp_typename', 'icmpv6' => 'icmp_v6_typename' }.freeze

    STATES       = %w[NEW ESTABLISHED RELATED INVALID].freeze
    REPLY_STATES = %w[ESTABLISHED RELATED].freeze

    # The word that lifts a limit: `--from-ip any`.
    ANY = 'any'.freeze

    # Custom policies come before UniFi's own "allow return traffic" ones, so
    # a block on every state would also drop the replies to connections that
    # another policy allows. A block therefore leaves replies alone unless
    # told otherwise.
    #
    # An allow lets replies back: the controller adds a matching "(Return)"
    # policy for the reverse direction.
    ACTION_DEFAULTS = {
      'allow' => { 'connection_state_type' => 'ALL', 'connection_states' => [], 'create_allow_respond' => true },
      'block' => { 'connection_state_type' => 'CUSTOM', 'connection_states' => %w[NEW INVALID],
                   'create_allow_respond' => false }
    }.freeze

    ENDPOINT = { 'match_opposite_ports' => false, 'matching_target' => 'ANY', 'port_matching_type' => 'ANY' }.freeze

    # `_id` and `index` are left for the controller to assign.
    BLANK = {
      'description' => '', 'enabled' => true, 'logging' => false, 'protocol' => 'all',
      'ip_version' => 'BOTH', 'icmp_typename' => 'ANY', 'icmp_v6_typename' => 'ANY',
      'match_ip_sec' => false, 'match_opposite_protocol' => false, 'predefined' => false,
      'schedule' => { 'mode' => 'ALWAYS' }, 'source' => ENDPOINT, 'destination' => ENDPOINT
    }.freeze

    # Keys that say which addresses, clients, or networks one end matches.
    # They go when another kind of target takes their place.
    TARGET_KEYS = %w[ips match_opposite_ips matching_target_type client_macs network_ids
                     match_opposite_networks ip_group_id].freeze

    ADDRESS = /\A\d{1,3}(\.\d{1,3}){3}(\/\d{1,2})?\z/

    module_function

    # --- reading ----------------------------------------------------------------

    # Only what says it is custom may be written to; only what says it is
    # predefined may be hidden or left unjudged. A record that says neither
    # is shown, and not touched.
    def custom?(policy)     = policy['predefined'] == false
    def predefined?(policy) = policy['predefined'] == true

    def allow?(policy) = policy['action'].to_s.casecmp?('ALLOW')

    # BLOCK, or REJECT, which this tool reads but does not write.
    def block?(policy) = %w[BLOCK REJECT].include?(policy['action'].to_s.upcase)

    def ends(policy) = [policy['source'] || {}, policy['destination'] || {}]

    def addresses(policy) = ends(policy).flat_map { |e| Array(e['ips']) }

    def zone_pair(policy) = ends(policy).map { |e| e['zone_id'] }

    def uses_zone?(policy, zone_id) = zone_pair(policy).include?(zone_id)

    # The connection states a policy matches.
    def states(policy)
      case policy['connection_state_type']
      when 'CUSTOM'       then Array(policy['connection_states'])
      when 'RESPOND_ONLY' then REPLY_STATES
      else STATES
      end
    end

    # Whether a policy applies at all times. A schedule that does not say so
    # in a form known here is taken as a limit.
    def always?(policy)
      schedule = policy['schedule']
      schedule.nil? || schedule == {} || (schedule.is_a?(Hash) && schedule['mode'] == 'ALWAYS')
    end

    # The one ICMP message type a policy is for, or nil. A type means nothing
    # with another protocol.
    def icmp_type(policy)
      key  = ICMP_TYPE_KEYS[policy['protocol']]
      type = key && policy[key].to_s
      type unless type.nil? || ['', 'ANY'].include?(type.upcase)
    end

    def drops_replies?(policy) = block?(policy) && (states(policy) & REPLY_STATES).any?

    # --- writing ----------------------------------------------------------------

    def build(name:, action:, from_zone:, to_zone:, **settings)
      raise Invalid, 'Action must be given' if action.nil?
      raise Invalid, 'Both zones must be given' if from_zone.nil? || to_zone.nil?

      change(BLANK, name: name.to_s, action: action, from_zone: from_zone, to_zone: to_zone, **settings)
    end

    # +record+ with the given settings changed (nil means "not given"). Zones
    # are ids, clients MAC addresses. Never modifies +record+.
    def change(record, name: nil, action: nil, from_zone: nil, to_zone: nil, from_ip: nil, to_ip: nil,
               from_client: nil, from_port: nil, to_port: nil, protocol: nil, log: nil, states: nil,
               return_traffic: nil, enabled: nil)
      policy = record.dup
      policy['name']    = validated_name(name) unless name.nil?
      policy['enabled'] = !!enabled            unless enabled.nil?
      policy['logging'] = !!log                unless log.nil?

      apply_action(policy, action)                    unless action.nil?
      policy.merge!(state_attributes(states))         unless states.nil?
      if return_traffic && !allow?(policy)
        raise Invalid, 'A block has no return traffic to allow: use return traffic with allow only'
      end
      policy['create_allow_respond'] = return_traffic unless return_traffic.nil?
      policy['create_allow_respond'] = false if action && !allow?(policy)

      unless protocol.nil?
        policy['protocol']                = validated_protocol(protocol)
        policy['match_opposite_protocol'] = false
        # A type left from an earlier use of the protocol would limit it unasked.
        if policy['protocol'] != record['protocol'] && icmp_type(policy)
          policy[ICMP_TYPE_KEYS[policy['protocol']]] = 'ANY'
        end
      end

      policy['source']      = endpoint(record['source'], from_zone, ip: from_ip, client: from_client, port: from_port)
      policy['destination'] = endpoint(record['destination'], to_zone, ip: to_ip, port: to_port)

      policy['ip_version'] = ip_version(policy) if addresses(policy) != addresses(record)
      check_protocol(policy) if protocol || from_port || to_port || from_ip || to_ip
      policy
    end

    # Settings that depend on the action follow it, but only when it really
    # changes: naming the action a policy already has must not reset them.
    def apply_action(policy, action)
      key = action.to_s.downcase
      raise Invalid, "Action #{action.inspect} must be one of #{ACTIONS.join(', ')}" unless ACTIONS.include?(key)
      return if policy['action'].to_s.casecmp?(key)

      policy['action'] = key.upcase
      policy.merge!(ACTION_DEFAULTS.fetch(key))
    end

    def state_attributes(value)
      names = value.to_s.upcase.split(',').map(&:strip)
      return { 'connection_state_type' => 'ALL', 'connection_states' => [] } if names == ['ALL']

      if names.empty? || (names - STATES).any?
        raise Invalid, "Connection states #{value.inspect} must be all, or any of " \
                       "#{STATES.map(&:downcase).join(', ')} (comma-separated)"
      end
      { 'connection_state_type' => 'CUSTOM', 'connection_states' => STATES & names }
    end

    # One end of a policy with the given parts changed.
    def endpoint(current, zone_id, ip: nil, client: nil, port: nil)
      raise Invalid, 'Limit the source by address or by client, not both' if limit?(ip) && limit?(client)

      result = (current || ENDPOINT).dup
      result['zone_id'] = zone_id unless zone_id.nil?
      # Lifting one limit comes before setting another.
      changes = [['IP', 'address', ip], ['CLIENT', 'client', client]].reject { |_, _, value| value.nil? }
      changes.sort_by { |_, _, value| limit?(value) ? 1 : 0 }.each do |target, what, value|
        limit?(value) ? set_target(result, target, value) : lift_target(result, target, what)
      end
      set_port(result, port) unless port.nil?
      result
    end

    def limit?(value) = !value.nil? && !value.to_s.strip.casecmp?(ANY)

    def set_target(result, target, value)
      TARGET_KEYS.each { |key| result.delete(key) }
      result['matching_target'] = target
      if target == 'IP'
        result.merge!('matching_target_type' => 'SPECIFIC', 'ips' => validated_ips(value), 'match_opposite_ips' => false)
      else
        result['client_macs'] = [value.to_s.downcase]
      end
    end

    # Lifting a limit widens the policy, so "any address" on an end limited
    # by something else is refused rather than read as "anything at all".
    def lift_target(result, target, what)
      current = result['matching_target'] || 'ANY'
      unless [target, 'ANY'].include?(current)
        raise Invalid, "Nothing to lift: that end is limited by #{current.downcase.tr('_', ' ')}, not by #{what}"
      end

      TARGET_KEYS.each { |key| result.delete(key) }
      result['matching_target'] = 'ANY'
    end

    def set_port(result, value)
      %w[port port_group_id].each { |key| result.delete(key) }
      result['match_opposite_ports'] = false
      result['port_matching_type']   = limit?(value) ? 'SPECIFIC' : 'ANY'
      return unless limit?(value)

      result['port'] = PortSpec.normalize(value) or
        raise Invalid, "Port #{value.inspect} must be ports 1-65535, such as 443, 8000-8010, or 80,443"
    end

    # IPv4 addresses and CIDR ranges, comma-separated. START-STOP ranges and
    # IPv6 are refused: no policy holding either has been seen, so how the
    # controller stores them is not known.
    def validated_ips(value)
      parts = value.to_s.split(',', -1).map(&:strip)
      raise Invalid, 'Address must not be empty' if parts.empty?

      parts.map { |part| validated_ip(part) }
    end

    def validated_ip(text)
      unless text.match?(ADDRESS)
        raise Invalid, "Address #{text.inspect} must be an IPv4 address or CIDR range, such as 192.168.1.5 or 192.168.1.0/24"
      end

      address, prefix = text.split('/')
      ip = NetworkConfig.ipv4(address, what: 'Address')
      return ip.to_s if prefix.nil?
      raise Invalid, "Address prefix /#{prefix} must be between 1 and 32" unless (1..32).cover?(prefix.to_i)

      network = ip.mask(prefix.to_i)
      if network != ip
        raise Invalid, "#{text} is an address inside #{network}/#{prefix.to_i}: give #{ip} for the one address, " \
                       "or #{network}/#{prefix.to_i} for the range"
      end
      "#{ip}/#{prefix.to_i}"
    rescue NetworkConfig::Invalid => e
      raise Invalid, e.message
    end

    def ip_version(policy)
      families = addresses(policy).map { |ip| ip.include?(':') ? 'IPV6' : 'IPV4' }.uniq
      raise Invalid, 'A policy cannot match an IPv4 address at one end and an IPv6 one at the other' if families.size > 1

      families.first || 'BOTH'
    end

    def check_protocol(policy)
      ported = ends(policy).any? { |e| (e['port_matching_type'] || 'ANY') != 'ANY' }
      if ported && !PORT_PROTOCOLS.include?(policy['protocol'].to_s)
        raise Invalid, "Ports need a protocol that has them: tcp, udp, or tcp_udp (not #{policy['protocol']})"
      end
      return unless policy['protocol'] == 'icmpv6' && policy['ip_version'] == 'IPV4'

      raise Invalid, 'icmpv6 never matches an IPv4 address'
    end

    def validated_protocol(value)
      protocol = value.to_s.downcase
      raise Invalid, "Protocol #{value.inspect} must be one of #{PROTOCOLS.join(', ')}" unless PROTOCOLS.include?(protocol)

      protocol
    end

    def validated_name(value)
      name = value.to_s.strip
      raise Invalid, 'Policy name must not be empty' if name.empty?

      name
    end

    # --- order ------------------------------------------------------------------

    # The first policy that stops +policy+ from ever matching: an enabled
    # custom one for the same zones, evaluated before it, with the opposite
    # action, covering everything it covers. nil when there is none. A policy
    # with no index yet goes last.
    #
    # Errs towards nil: what cannot be compared with certainty (a client
    # against an address, an "everything except" match) is not reported.
    def shadowing(policy, policies)
      rivals(policy, policies).select { |p| policy['index'].nil? || (p['index'] && p['index'].to_i < policy['index'].to_i) }
                              .min_by { |p| p['index'].to_i }
    end

    # A policy that would stop +policy+ if it came first, when the indexes do
    # not say which does: they are equal, or one is not known.
    def unordered_rival(policy, policies)
      rivals(policy, policies).find { |p| [p, policy].any? { |x| x['index'].nil? } || p['index'].to_i == policy['index'].to_i }
    end

    # The policies that decide the opposite for everything +policy+ covers.
    def rivals(policy, policies)
      policies.reject { |p| predefined?(p) || !p['enabled'] || (p['_id'] && p['_id'] == policy['_id']) }
              .select { |p| zone_pair(p) == zone_pair(policy) && allow?(p) != allow?(policy) }
              .select { |p| covers?(p, policy) }
    end

    def covers?(earlier, later)
      covers_protocol?(earlier, later) && covers_states?(earlier, later) &&
        ['BOTH', nil, later['ip_version']].include?(earlier['ip_version']) &&
        [nil, false, later['match_ip_sec']].include?(earlier['match_ip_sec']) &&
        always?(earlier) &&
        ends(earlier).zip(ends(later)).all? { |a, b| covers_target?(a, b) && covers_port?(a, b) }
    end

    def covers_protocol?(earlier, later)
      return false if earlier['match_opposite_protocol'] || later['match_opposite_protocol']
      return true if earlier['protocol'] == 'all'
      return true if earlier['protocol'] == 'tcp_udp' && PORT_PROTOCOLS.include?(later['protocol'])

      earlier['protocol'] == later['protocol'] &&
        %w[icmp_typename icmp_v6_typename].all? { |key| ['ANY', nil, later[key]].include?(earlier[key]) }
    end

    # Dropping new connections decides the rest: no connection is left for a
    # later allow to match replies of. Allowing them decides nothing else, so
    # a later block still has the other states to act on.
    def covers_states?(earlier, later)
      wanted = states(later)
      wanted = ['NEW'] if block?(earlier) && wanted.include?('NEW')
      (wanted - states(earlier)).empty?
    end

    def covers_target?(earlier, later)
      target = earlier['matching_target'] || 'ANY'
      return true if target == 'ANY'
      return false if target != later['matching_target']
      return false if [earlier, later].any? { |e| e['match_opposite_ips'] || e['match_opposite_networks'] }

      case target
      when 'IP'      then covers_ips?(earlier['ips'], later['ips'])
      when 'CLIENT'  then subset?(later['client_macs'], earlier['client_macs'])
      when 'NETWORK' then subset?(later['network_ids'], earlier['network_ids'])
      else false
      end
    end

    def subset?(inner, outer) = Array(inner).any? && (Array(inner) - Array(outer)).empty?

    def covers_ips?(outer, inner)
      return false if Array(inner).empty?

      outer, inner = [outer, inner].map { |list| Array(list).group_by { |ip| ip.include?(':') } }
      inner.all? do |family, ips|
        PortSpec.ranges_cover?(Array(outer[family]).map { |ip| ip_range(ip) }, ips.map { |ip| ip_range(ip) })
      end
    rescue IPAddr::Error # a form this tool does not know
      false
    end

    # An address, CIDR range, or START-STOP range as a range of integers.
    def ip_range(text)
      first, last = text.split('-', 2).map { |part| IPAddr.new(part.strip).to_range }
      (first.begin.to_i..(last || first).end.to_i)
    end

    # --- limits -------------------------------------------------------------------

    EVERY_ADDRESS = [['0.0.0.0/0'], ['::/0']].freeze
    EVERY_PORT    = "#{PortSpec::PORTS.min}-#{PortSpec::PORTS.max}".freeze

    # Whether one end of a policy limits nothing worth the name: everything,
    # spelled out or not, or everything with exceptions.
    def unrestricted?(part)
      open_target?(part) && open_port?(part)
    end

    def open_target?(part)
      case part['matching_target'] || 'ANY'
      when 'ANY'     then true
      when 'IP'      then EVERY_ADDRESS.any? { |all| covers_ips?(part['ips'], all) } != !!part['match_opposite_ips']
      when 'NETWORK' then !!part['match_opposite_networks']
      else false
      end
    end

    def open_port?(part)
      case part['port_matching_type'] || 'ANY'
      when 'ANY'      then true
      when 'SPECIFIC' then PortSpec.cover?(part['port'], EVERY_PORT) != !!part['match_opposite_ports']
      else false
      end
    end

    # Whether a policy is only for traffic of one special kind: one ICMP
    # message type, or IPsec.
    def special_traffic?(policy)
      policy['match_ip_sec'] == true || (!policy['match_opposite_protocol'] && !icmp_type(policy).nil?)
    end

    def exceptions?(policy)
      ends(policy).any? { |e| %w[match_opposite_ips match_opposite_networks match_opposite_ports].any? { |key| e[key] } }
    end

    def covers_port?(earlier, later)
      return true if (earlier['port_matching_type'] || 'ANY') == 'ANY'
      return false unless [earlier, later].all? { |e| e['port_matching_type'] == 'SPECIFIC' && !e['match_opposite_ports'] }

      PortSpec.cover?(earlier['port'], later['port'])
    end
  end
end
