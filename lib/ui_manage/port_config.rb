module UiManage
  # The rules for a switch port's own settings: how an entry in a device's
  # `port_overrides` is changed without losing the others, what a choice of
  # network means in the controller's fields, and which ports carry another
  # UniFi device. Pure functions, like NetworkConfig.
  module PortConfig
    class Invalid < ArgumentError; end

    # What --tagged means in the controller's field.
    TAGGED = { 'all' => 'auto', 'none' => 'block_all' }.freeze

    CHOOSE_TAGGED = 'Say what to do with them: --tagged all or --tagged none.'.freeze

    GATEWAY_TYPES = %w[udm ugw uxg].freeze

    module_function

    # --- port_overrides -----------------------------------------------------------

    def entry(overrides, port_idx) = Array(overrides).find { |o| o['port_idx'] == port_idx }

    def row(device, port_idx) = Array(device['port_table']).find { |p| p['port_idx'] == port_idx }

    # The list with +attrs+ merged into the port's entry, which is added when
    # there is none. Every other entry, and every other key, stays as it was.
    def merge(overrides, port_idx, attrs)
      return overrides + [{ 'port_idx' => port_idx }.merge(attrs)] unless entry(overrides, port_idx)

      overrides.map { |o| o['port_idx'] == port_idx ? o.merge(attrs) : o }
    end

    # The list with the port's entry emptied, which puts the port back to the
    # defaults. The entry stays because the controller ignores an empty list,
    # so the last one could never be cleared by leaving it out.
    def reset(overrides, port_idx)
      overrides.map { |o| o['port_idx'] == port_idx ? { 'port_idx' => port_idx } : o }
    end

    # What an entry sets that a cleared port does not have. The controller
    # gives an emptied entry the default network and forwarding.
    def own_settings(entry, default)
      (entry || {}).reject do |key, value|
        key == 'port_idx' || value.nil? || value == '' || (key == 'forward' && value == 'all') ||
          (key == 'native_networkconf_id' && !default.nil? && value == default['_id'])
      end
    end

    # --- settings -----------------------------------------------------------------

    # The fields that put a port on +network+. Without +tagged+ the port keeps
    # what it does with tagged VLANs now.
    def attributes(network:, default:, entry:, port:, tagged: nil, name: nil)
      mode  = tagged.nil? ? kept_mode(network, entry, port) : validated_tagged(tagged)
      attrs = { 'native_networkconf_id' => network['_id'], 'tagged_vlan_mgmt' => mode,
                'forward' => forward(mode, default: !default.nil? && default['_id'] == network['_id']) }
      attrs['name'] = validated_name(name) unless name.nil?
      attrs
    end

    # The mode a port keeps. One that goes with a list of VLANs can be kept
    # only with the list, which is in the port's own entry, and only when the
    # list does not exclude the network the port is put on.
    def kept_mode(network, entry, port)
      mode = tagged_mode(entry, port)
      if !TAGGED.value?(mode) && entry['tagged_vlan_mgmt'] != mode
        raise Invalid, "This port has a #{tagged_label(mode)} of tagged VLANs that cannot be read. #{CHOOSE_TAGGED}"
      end
      if Array(entry['excluded_networkconf_ids']).include?(network['_id'])
        raise Invalid, "The port's own list of tagged VLANs excludes #{network['name']}. #{CHOOSE_TAGGED}"
      end

      mode
    end

    def forward(mode, default:)
      return 'native' if mode == 'block_all'

      default && mode == 'auto' ? 'all' : 'customize'
    end

    # What a port does with tagged VLANs: its own entry says, then the state
    # the device reports. An untouched port carries them all.
    def tagged_mode(entry, port)
      [entry, port].each do |source|
        mode = source['tagged_vlan_mgmt'].to_s
        return mode unless mode.empty?
        return 'block_all' if source['forward'] == 'native'
      end
      'auto'
    end

    def disabled?(entry, port) = (entry['forward'] || port['forward']) == 'disabled'

    def tagged_label(mode)
      case mode
      when 'auto'      then 'all allowed'
      when 'block_all' then 'blocked'
      else "#{mode} list"
      end
    end

    def validated_tagged(value)
      TAGGED.fetch(value.to_s.downcase) do
        raise Invalid, "Tagged #{value.inspect} must be one of #{TAGGED.keys.join(', ')}"
      end
    end

    def validated_name(value)
      name = value.to_s.strip
      raise Invalid, 'Port name must not be empty' if name.empty?

      name
    end

    # --- what a port leads to -------------------------------------------------------

    # Why changing this port could cut something off, or nil when it looks
    # like an ordinary client port. Reads both sides of the link: what
    # this device says about its port, and what the others say they hang off.
    def uplink_reason(devices, device, port)
      idx  = port['port_idx']
      side = gateway_side(device, port)
      return 'it is an internet port' if side == :wan
      return 'it is an uplink port' if port['is_uplink'] || links(device).any? { |l| l['port_idx'] == idx }
      return 'the gateway does not say that it is a LAN port' if side == :unknown

      peer = devices.find { |d| !d.equal?(device) && d['mac'] != device['mac'] && linked?(device, d, idx) }
      peer && "#{peer['name'] || peer['model'] || peer['mac']}, another UniFi device, is connected to it"
    end

    def linked?(device, peer, idx)
      own = macs(device)
      return true if links(peer).any? { |l| own.include?(l['uplink_mac'].to_s.downcase) && l['uplink_remote_port'] == idx }

      Array(device['lldp_table']).any? do |neighbour|
        neighbour['local_port_idx'] == idx && macs(peer).include?(neighbour['chassis_id'].to_s.downcase)
      end
    end

    # The links upwards a device reports, now and last. Either can lack the
    # address of what it leads to, so both count.
    def links(device) = [device['uplink'], device['last_uplink']].grep(Hash)

    # A device can announce itself by the address of any of its interfaces.
    def macs(device)
      [device['mac'], *Array(device['ethernet_table']).map { |e| e['mac'] }].compact.map(&:downcase)
    end

    # Which side of a gateway a port is on: :wan, :lan, or :unknown. A second
    # internet port is no uplink until the first fails, so only its
    # network_name ("wan2") tells. nil on any other device.
    def gateway_side(device, port)
      return unless gateway?(device)

      case port['network_name'].to_s.downcase
      when 'lan'  then :lan
      when /\Awan/ then :wan
      else :unknown
      end
    end

    def gateway?(device) = GATEWAY_TYPES.include?(device['type'])
  end
end
