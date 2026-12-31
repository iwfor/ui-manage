module UiManage
  # The firewall commands: the `firewall` and `zones` views, and the commands
  # that change zones and policies. Kept out of CLI like ManageActions, whose
  # lookups it uses. What a policy record must look like is FirewallPolicy's
  # concern.
  #
  # On a controller with zones (Network 9 and later) the legacy rule list is
  # empty, so an empty one never proves that there are no rules.
  module FirewallActions
    # --- views ------------------------------------------------------------------

    # Given a +client+, this is one section of a report, which goes on when
    # the section cannot be shown.
    def show_firewall(client: nil, anon: Anonymizer.new(false))
      section = !client.nil?
      client ||= resolve_client
      anon     = anon.section
      policies = with_client(client) { |c| c.readable(:firewall_policies) }
      return show_policies(client, policies, anon, section: section) if policies&.any?

      show_legacy_rules(client, anon, section: section, unread: anon.reason(with_client(client, &:policies_unread)))
    end

    def show_zones(client: nil, anon: Anonymizer.new(false))
      client ||= resolve_client
      zones = optional_data(:firewall_zones, client: client, label: 'Firewall zones') or return

      if options[:json]
        PolicyPresenter.new(zones: zones, anon: anon) # registers the names to replace
        return Formatter.json(anon.scrub_record(zones))
      end
      return say('No firewall zones found.') if zones.empty?

      nets, policies = with_client(client) { |c| [c.networks, c.policies_unread ? nil : c.readable(:firewall_policies)] }
      names     = nets.to_h { |n| [n['_id'], anon.label(n['name'])] }
      presenter = PolicyPresenter.new(zones: zones, anon: anon)
      rows = zones.map do |zone|
        members = Array(zone['network_ids']).map { |id| names[id] || id }
        [
          presenter.zone_name(zone['_id']),
          FirewallZone.custom?(zone) ? 'custom' : 'built-in',
          members.empty? ? '-' : members.join(', '),
          policies ? custom_policies_using(policies, zone).size : '?'
        ]
      end

      Formatter.table(['Name', 'Type', 'Networks', 'Custom Policies'], rows,
                      title: "Firewall Zones (#{rows.size})", sort: options[:sort])
      Formatter.unavailable('Custom policies', anon.reason(client.policies_unread)) if policies.nil?
    end

    # --- zones ------------------------------------------------------------------

    def create_zone(given)
      with_client(resolve_client) do |c|
        name = validated_zone_name(firewall_zones!(c), given)
        c.create_firewall_zone('name' => name, 'network_ids' => [])
        say "Created zone '#{name}'. Put a network in it with `ui-manage vlan-set NETWORK --zone #{name.inspect}`."
        say "By default Internal -> #{name} is blocked, " \
            "while #{name} -> Gateway and #{name} -> External are allowed."
      end
    end

    def rename_zone(pattern)
      abort 'Nothing to change — give a new name with --rename.' if options[:rename].nil?

      with_client(resolve_client) do |c|
        zones = firewall_zones!(c)
        zone  = find_custom_zone(zones, pattern)
        name  = validated_zone_name(zones - [zone], options[:rename])
        abort "Nothing to change — the zone is already named '#{name}'." if zone['name'] == name

        c.update_firewall_zone(zone['_id']) { |fresh| fresh.merge('name' => name) }
        say "Renamed zone '#{zone['name']}' to '#{name}'."
      end
    end

    def delete_zone(pattern)
      with_client(resolve_client) do |c|
        zone   = find_custom_zone(firewall_zones!(c), pattern)
        in_use = zone_references(c, zone)
        unless in_use.empty?
          abort "'#{zone['name']}' is still in use — move or delete these first:\n  #{in_use.join("\n  ")}"
        end
        next unless confirmed?("delete '#{zone['name']}'", "Delete zone '#{zone['name']}'?")

        c.delete_firewall_zone(zone['_id'])
        say "Deleted zone '#{zone['name']}'."
      end
    end

    # --- policies ---------------------------------------------------------------

    def create_policy(name)
      with_client(resolve_client) do |c|
        zones    = firewall_zones!(c)
        policies = firewall_policies!(c)
        refuse_taken_policy_name(policies, name)

        record = FirewallPolicy.build(name: name, action: options[:action], **policy_settings(c, zones),
                                      enabled: !options[:disabled])
        # Read what the names need first: once the policy exists, a failed
        # read must not look like a failed command.
        facts = policy_presenter(c, zones).facts(record)
        c.create_firewall_policy(record)

        say "Created policy '#{record['name']}':"
        facts.each { |label, value| say "  #{label}: #{value}" }
        if record['create_allow_respond']
          say "The controller adds a '#{record['name']} (Return)' policy to let the replies back."
        end
        warn_about_policy(record, policies)
      end
    rescue FirewallPolicy::Invalid => e
      abort "Error: #{e.message}"
    end

    def update_policy(pattern)
      with_client(resolve_client) do |c|
        zones     = firewall_zones!(c)
        policies  = firewall_policies!(c)
        presenter = policy_presenter(c, zones)
        target    = find_custom_policy(policies, pattern, presenter)
        settings  = { name: options[:rename], action: options[:action], enabled: options[:enabled],
                      **policy_settings(c, zones) }.compact
        abort 'Nothing to change — give at least one setting to set.' if settings.empty?
        refuse_taken_policy_name(policies - [target], options[:rename]) if options[:rename]

        before = after = changes = nil
        c.update_firewall_policy(target['_id']) do |fresh|
          before = fresh
          after  = FirewallPolicy.change(fresh, **settings)
          next if after == before

          changes = describe_policy_change(presenter, before, after) # names are read before the write
          after
        end
        next say("Policy '#{target['name']}' is already set that way.") if after == before

        say "Updated policy '#{target['name']}':"
        changes.each { |line| say "  #{line}" }
        if FirewallPolicy.zone_pair(before) == FirewallPolicy.zone_pair(after)
          warn_about_policy(after, policies)
        else
          index, policies = index_after_move(c, after, policies)
          warn_about_policy(after.merge('index' => index), policies, placed: !index.nil?)
        end
      end
    rescue FirewallPolicy::Invalid => e
      abort "Error: #{e.message}"
    end

    def delete_policy(pattern)
      with_client(resolve_client) do |c|
        presenter = policy_presenter(c, c.readable(:firewall_zones))
        policy    = find_custom_policy(firewall_policies!(c), pattern, presenter)
        what      = presenter.summary(policy)
        next unless confirmed?("delete '#{policy['name']}'", "Delete policy '#{policy['name']}' (#{what})?")

        c.delete_firewall_policy(policy['_id'])
        say "Deleted policy '#{policy['name']}' (#{what})."
      end
    end

    private

    # --- views ------------------------------------------------------------------

    def show_policies(client, policies, anon, section:)
      if options[:ruleset]
        abort '--ruleset is for the older rule lists (WAN_IN, LAN_IN, ...). This controller uses zone policies, ' \
              'which have no ruleset: run `ui-manage firewall` without it.'
      end

      presenter = viewer(client, anon, section: section) or return
      policies  = policies.select { |p| p['enabled'] } if options[:enabled]
      hidden    = options[:all] ? [] : policies.select { |p| FirewallPolicy.predefined?(p) }
      shown     = presenter.ordered(policies - hidden)
      return Formatter.json(anon.scrub_record(shown)) if options[:json]

      if shown.empty?
        say "No #{'custom ' unless options[:all]}firewall policies#{' are enabled' if options[:enabled]}."
      else
        headings, rows = with_client(client) { presenter.table(shown) }
        Formatter.table(headings, rows, title: 'Firewall Policies', sort: options[:sort])
      end
      return if hidden.empty?

      say "#{hidden.size} predefined #{hidden.size == 1 ? 'policy is' : 'policies are'} not shown. Use --all to see them."
    end

    # A presenter that knows every name to hide. Without the lists of names
    # one inside a policy name would show, so when they cannot be read this
    # says so and returns nil, or ends the command when it is not a +section+
    # of a report.
    def viewer(client, anon, section:)
      with_client(client) do |c|
        zones = c.readable(:firewall_zones)
        if anon.enabled? && zones.nil? && !c.not_provided?(:firewall_zones)
          raise Client::ApiError, c.unread_reason(:firewall_zones)
        end
        policy_presenter(c, zones, anon, macs: false).tap(&:register_names)
      rescue Client::ApiError => e
        reason = "Cannot hide names: the client, network, and zone names could not all be read (#{anon.reason(e.message)})."
        abort "#{reason} Nothing is shown. Try again, or run it without --anon and do not share the output." unless section

        Formatter.unavailable('Firewall', reason)
      end
    end

    # +unread+ is why the zone policies could not be read, or nil when there
    # are none to read.
    def show_legacy_rules(client, anon, section:, unread:)
      all = with_client(client) { |c| c.firewall_rules }
      warn "Firewall policies could not be read: #{unread}" if unread && options[:json]
      return Formatter.unavailable('Firewall policies', unread) if all.empty? && unread && !options[:json]
      return if all.any? && viewer(client, anon, section: section).nil?

      rules = all
      rules = rules.select { |r| r['ruleset'] == options[:ruleset].upcase } if options[:ruleset]
      rules = rules.select { |r| r['enabled'] } if options[:enabled]

      if options[:json]
        shown = anon.scrub_record(rules)
        # A plain list would read as the whole firewall to whatever parses this.
        return Formatter.json(unread ? { 'unavailable' => unread, 'older_rules' => shown } : shown)
      end
      return say(all.empty? ? 'No firewall rules found.' : 'No firewall rules match those filters.') if rules.empty?

      rows = rules.map do |r|
        src  = format_address(r['src_address'], r['src_firewallgroup_ids'], anon)
        dst  = format_address(r['dst_address'], r['dst_firewallgroup_ids'], anon)
        [
          anon.scrub(r['name']),
          Formatter.enabled_badge(r['enabled']),
          r['ruleset'],
          r['rule_index'] || r['index'],
          r['action'],
          r['protocol'] || 'all',
          src,
          dst
        ]
      end

      Formatter.table(
        %w[Name Enabled Ruleset Index Action Protocol Source Destination],
        rows,
        title: 'Firewall Rules',
        sort:  options[:sort]
      )
      say "These are the older firewall rules. Zone policies were not read: #{unread}" if unread
    end

    def format_address(addr, group_ids, anon = Anonymizer.new(false))
      parts = []
      parts << anon.address(addr) unless addr.nil? || addr.empty?
      parts << "group(#{Array(group_ids).join(',')})" if group_ids&.any?
      parts.empty? ? 'any' : parts.join(', ')
    end

    # What a command changes is described with each client's MAC address, so
    # it shows which client a name was taken to mean.
    def policy_presenter(client, zones, anon = Anonymizer.new(false), macs: true)
      PolicyPresenter.new(zones: zones, networks: -> { client.networks }, clients: -> { client.known_clients },
                          anon: anon, macs: macs)
    end

    # --- reading before a write -------------------------------------------------

    def firewall_zones!(client)    = firewall_list!(client, :firewall_zones, 'Firewall zones')
    def firewall_policies!(client) = firewall_list!(client, :firewall_policies, 'Firewall policies')

    def firewall_list!(client, endpoint, label)
      list = client.optional(endpoint)
      abort "#{label}: unavailable — #{client.degradations[endpoint]}" if list.nil?
      # A controller with a zone-based firewall always has its own.
      abort "#{label}: this controller reports none, so it does not use a zone-based firewall." if list.empty?

      list
    end

    def find_custom_zone(zones, pattern)
      find_custom(zones, pattern, what: 'zone', fixed: 'a built-in', detail: ->(_) {}) { |z| FirewallZone.custom?(z) }
    end

    def find_custom_policy(policies, pattern, presenter)
      detail = ->(p) { "#{presenter.summary(p)}, index #{p['index']}" }
      find_custom(policies, pattern, what: 'policy', fixed: 'a predefined', detail: detail) { |p| FirewallPolicy.custom?(p) }
    end

    # One of the operator's own records by name; the block says which are. One
    # of UniFi's gets a refusal that says so whenever it fits the name better: its
    # full name must not be taken for part of a custom one.
    def find_custom(items, pattern, what:, fixed:, detail:, &custom)
      own, theirs = items.partition(&custom)
      typed       = pattern.to_s.strip
      rules       = match_rules(typed) { |i| i['name'] }
      own_fit, their_fit = [own, theirs].map { |list| rules.index { |rule| list.any?(&rule) } || rules.size }
      if !typed.empty? && their_fit < own_fit
        abort "#{pattern.inspect} is #{fixed} #{what}. Only custom ones can be changed or deleted."
      end

      unique_match(own, pattern, what: what, detail: detail) { |i| i['name'] }
    end

    def validated_zone_name(others, given)
      name = given.to_s.strip
      abort 'Zone name must not be empty.' if name.empty?
      abort "A zone named '#{name}' already exists." if FirewallZone.matching(others, name).any?

      name
    end

    # A second policy of one name could only be named by its id: policy-set
    # and policy-delete refuse to guess.
    def refuse_taken_policy_name(others, name)
      taken = others.find { |p| FirewallPolicy.custom?(p) && p['name'].to_s.casecmp?(name.to_s.strip) }
      abort "A policy named '#{taken['name']}' already exists." if taken
    end

    # What still depends on a zone. Policies or networks not read stop the
    # delete: "none found" would be a guess.
    def zone_references(client, zone)
      policies = client.optional(:firewall_policies)
      networks = client.networks
      unread   = client.policies_unread
      # Every controller has networks of its own, so none at all is a gap too.
      unread ||= 'the controller returned no networks' if networks.empty?
      if unread
        abort "Cannot tell whether '#{zone['name']}' is in use: the policies or networks could not be read (#{unread})."
      end

      listed  = Array(zone['network_ids'])
      members = networks.select { |n| listed.include?(n['_id']) || n['firewall_zone_id'] == zone['_id'] }
      unknown = listed - members.map { |n| n['_id'] }
      members.map { |n| "network '#{n['name']}' is in it" } +
        unknown.map { |id| "network #{id} is in it" } +
        custom_policies_using(policies, zone).map { |p| "policy '#{p['name']}' uses it" }
    end

    def custom_policies_using(policies, zone)
      policies.reject { |p| FirewallPolicy.predefined?(p) }.select { |p| FirewallPolicy.uses_zone?(p, zone['_id']) }
    end

    # --- policy settings ----------------------------------------------------------

    # The options shared by policy-create and policy-set, with zone names and
    # the client turned into what the record holds.
    def policy_settings(client, zones)
      ends = { from_zone: options[:from], to_zone: options[:to] }.transform_values do |wanted|
        wanted && choose_zone(zones, wanted, guest: false)['_id']
      end
      flags = %i[from_ip to_ip from_port to_port protocol log states return_traffic].to_h { |key| [key, options[key]] }
      { **ends, **flags, from_client: policy_client(client, options[:from_client]) }
    end

    def policy_client(client, pattern)
      return pattern if pattern.nil? || !FirewallPolicy.limit?(pattern)

      find_known_client(client.known_clients, pattern)['mac']
    end

    def describe_policy_change(presenter, before, after)
      was, now = [before, after].map { |p| presenter.facts(p) }
      lines    = now.reject { |label, value| was[label] == value }.map { |label, value| "#{label}: #{value}" }
      if before['ip_version'] != after['ip_version']
        lines << "IP version: #{presenter.ip_version(after)}" # follows the addresses, unasked
      end
      before['name'] == after['name'] ? lines : ["name: #{after['name']}", *lines]
    end

    # An index counts within a pair of zones, so a policy moved to another pair
    # may get a new one. Returns it with the list it was read from; nil and
    # +policies+ when it cannot be read.
    def index_after_move(client, policy, policies)
      fresh = client.firewall_policies
      moved = fresh.find { |p| p['_id'] == policy['_id'] }
      moved ? [moved['index'], fresh] : [nil, policies]
    rescue Client::ApiError, Client::AuthError
      [nil, policies]
    end

    # +placed+ is false when where the policy ended up is not known. A new
    # policy has no index either, but goes last.
    def warn_about_policy(policy, others, placed: true)
      if FirewallPolicy.drops_replies?(policy)
        say 'Warning: this block also matches established connections, so it drops the replies ' \
            'to connections that other policies allow.'
      end
      return unless policy['enabled']

      if placed && (first = FirewallPolicy.shadowing(policy, others))
        say "Warning: '#{first['name']}' (#{first['action'].downcase}, index #{first['index']}) comes first and covers " \
            'the same traffic, so this policy never decides anything. Change that one, or reorder them in the UniFi UI.'
      elsif (rival = FirewallPolicy.unordered_rival(policy, others))
        say "Warning: '#{rival['name']}' (#{rival['action'].downcase}) covers the same traffic, and their order is not " \
            'certain. If it comes first, this policy never decides anything. Check the order in the UniFi UI.'
      end
    end
  end
end
