module UiManage
  # The commands that change one switch port: PoE, the network it is on, and
  # clearing its settings. A port is named "DEVICE:PORT", where DEVICE is a
  # device's full name or a unique part of one.
  #
  # A device keeps the settings of all its ports in one list, written whole.
  # Client#update_port_override and #clear_port_override are the only ways to
  # it, and PortConfig holds the rules.
  module PortActions
    # Turns PoE on/off for a single port.
    def toggle_port_power(spec, enabled:)
      with_port(spec) do |c, dev, port|
        abort "Port #{port['port_idx']} on #{device_label(dev)} does not support PoE." unless port['poe_caps'].to_i > 0

        c.set_port_poe(device: dev, port_idx: port['port_idx'], enabled: enabled)
        say "Turned PoE #{enabled ? 'on' : 'off'} for #{port_label(dev, port)}."
      end
    end

    def assign_port(spec)
      abort 'Give the network as --network NAME.' if options[:network].nil?

      with_port(spec) do |c, dev, port|
        nets  = c.networks
        net   = find_network(nets.reject { |n| vpn_network?(n) }, options[:network])
        entry = PortConfig.entry(dev['port_overrides'], port['port_idx']) || {}
        refuse_uplink(c, dev, port)
        refuse_turned_off(dev, port, entry)

        sent = c.update_port_override(device: dev, port_idx: port['port_idx']) do |own, row|
          attrs = PortConfig.attributes(network: net, default: NetworkConfig.default_network(nets), entry: own,
                                        port: row, tagged: options[:tagged], name: options[:name])
          attrs unless own.merge(attrs) == own
        end
        next say("#{port_label(dev, port)} is already set that way.") if sent.nil?

        say "Set #{port_label(dev, port)}:"
        say "  network: #{network_names_by_id([net])[net['_id']]}"
        say "  tagged VLANs: #{PortConfig.tagged_label(sent['tagged_vlan_mgmt'])}#{' (kept)' if options[:tagged].nil?}"
        say "  name: #{sent['name']}" if options[:name]
        unless sent['portconf_id'].to_s.empty?
          say 'Note: this port has a port profile, which may decide its network instead. ' \
              'Check it with `ui-manage ports`.'
        end
      end
    rescue PortConfig::Invalid => e
      abort "Error: #{e.message}"
    end

    def clear_port(spec)
      with_port(spec) do |c, dev, port|
        label   = port_label(dev, port)
        entry   = PortConfig.entry(dev['port_overrides'], port['port_idx'])
        nets    = c.networks
        default = NetworkConfig.default_network(nets)
        next say("#{label} has no settings of its own.") if PortConfig.own_settings(entry, default).empty?

        refuse_uplink(c, dev, port)
        refuse_turned_off(dev, port, entry)
        names = network_names_by_id(nets)
        next unless confirmed?("clear #{label}", "Clear these settings from #{label}?\n" \
                                                 "#{override_lines(entry, names).join("\n")}\n")

        removed = c.clear_port_override(device: dev, port_idx: port['port_idx'])
        next say("#{label} has no settings of its own.") if removed.nil?

        check_cleared(c, dev, port, removed, default, names)
        say "Cleared #{label}, which goes back to the defaults. Removed:"
        override_lines(removed, names).each { |line| say line }
      end
    end

    private

    # Stops unless the controller, read again, no longer has what was removed.
    def check_cleared(client, dev, port, removed, default, names)
      label = port_label(dev, port)
      fresh = reread_device(client, dev)
      abort "#{label}: the change was sent, but could not be checked. Look at `ui-manage ports`." if fresh.nil?

      entry = PortConfig.entry(fresh['port_overrides'], port['port_idx'])
      kept  = PortConfig.own_settings(entry, default).select { |key, value| removed[key] == value }
      return if kept.empty?

      abort "#{label} was not cleared. The controller accepted the change, but the port still has:\n" \
            "#{override_lines(kept, names).join("\n")}"
    end

    # The write dropped the cache, so this is what the controller has now.
    def reread_device(client, dev)
      client.devices.find { |d| d['_id'] == dev['_id'] }
    rescue Client::ApiError, Client::AuthError
      nil
    end

    # Yields the client, the device, and the port's `port_table` row.
    def with_port(spec)
      pattern, _, port_str = spec.rpartition(':')
      abort 'Expected "DEVICE:PORT" (e.g. "Living Room:3").' if pattern.empty? || port_str.empty?

      port_idx = Integer(port_str, 10, exception: false)
      abort "Invalid port number: #{port_str.inspect}" unless port_idx

      with_client(resolve_client) do |c|
        dev  = find_device_by_pattern(c.devices, pattern)
        port = PortConfig.row(dev, port_idx)
        abort "Port #{port_idx} not found on #{device_label(dev)}." unless port

        yield c, dev, port
      end
    end

    # Matches a device by its full name, or by a substring of its name if
    # exactly one device contains it.
    def find_device_by_pattern(devs, pattern)
      detail = ->(d) { [d['model'], d['mac']].compact.join(', ') }
      unique_match(devs, pattern, what: 'device', detail: detail) { |d| d['name'] }
    end

    def device_label(dev) = dev['name'] || dev['model']

    def port_label(dev, port)
      "#{device_label(dev)} port #{port['port_idx']}#{" (#{port['name']})" if port['name']}"
    end

    # A wrong network on the port that leads to another UniFi device takes
    # that device, and everything behind it, off the network.
    def refuse_uplink(client, dev, port)
      return if options[:force]

      reason = PortConfig.uplink_reason(client.devices, dev, port)
      return if reason.nil?

      abort "#{port_label(dev, port)}: #{reason}. Changing it could cut that off from the network. " \
            'Use --force if you are sure.'
    end

    # "Turned off" is one of the settings that setting a network replaces and
    # clearing removes.
    def refuse_turned_off(dev, port, entry)
      return if options[:force] || !PortConfig.disabled?(entry, port)

      abort "#{port_label(dev, port)} is turned off, and this would turn it on. Use --force to do that."
    end

    OVERRIDE_LABELS = { 'native_networkconf_id' => 'network', 'poe_mode' => 'PoE mode',
                        'tagged_vlan_mgmt' => 'tagged VLANs' }.freeze

    # What a port_overrides entry holds, one line per setting. Settings this
    # tool does not know are listed under the controller's own names.
    def override_lines(entry, networks)
      Redactor.scrub(entry).filter_map do |key, value|
        next if key == 'port_idx' || value.nil? || value == ''

        text = case key
               when 'native_networkconf_id' then networks[value] || "unknown (#{value})"
               when 'tagged_vlan_mgmt'      then PortConfig.tagged_label(value)
               else value.is_a?(String) ? value : JSON.generate(value)
               end
        "  #{OVERRIDE_LABELS.fetch(key, key)}: #{text}"
      end
    end
  end
end
