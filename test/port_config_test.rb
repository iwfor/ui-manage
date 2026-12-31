require_relative 'test_helper'

module UiManage
  class PortConfigTest < TestCase
    DEFAULT = { '_id' => 'lan', 'name' => 'Default', 'purpose' => 'corporate' }.freeze
    IOT     = { '_id' => 'iot', 'name' => 'IoT', 'purpose' => 'corporate', 'vlan' => 30 }.freeze

    def attributes(network, tagged: nil, port: {}, entry: {}, name: nil)
      PortConfig.attributes(network: network, default: DEFAULT, tagged: tagged, name: name, entry: entry, port: port)
    end

    # --- forward ----------------------------------------------------------------

    def test_forward_follows_the_network_and_the_tagged_choice
      assert_equal 'native',    attributes(IOT, tagged: 'none')['forward']
      assert_equal 'native',    attributes(DEFAULT, tagged: 'none')['forward']
      assert_equal 'customize', attributes(IOT, tagged: 'all')['forward']
      assert_equal 'all',       attributes(DEFAULT, tagged: 'all')['forward']
    end

    def test_attributes_name_only_what_changes
      assert_equal({ 'native_networkconf_id' => 'iot', 'tagged_vlan_mgmt' => 'block_all', 'forward' => 'native' },
                   attributes(IOT, tagged: 'none'))
      assert_equal 'Cam', attributes(IOT, name: ' Cam ')['name']
    end

    # The list that goes with such a mode is in the port's own entry or
    # nowhere this tool can read it.
    def test_a_mode_without_its_list_is_not_written
      port  = { 'tagged_vlan_mgmt' => 'custom' }
      error = assert_raises(PortConfig::Invalid) { attributes(IOT, port: port) }

      assert_includes error.message, '--tagged all or --tagged none'
      assert_equal 'auto', attributes(IOT, port: port, tagged: 'all')['tagged_vlan_mgmt']
      assert_equal 'custom', attributes(IOT, port: port, entry: port)['tagged_vlan_mgmt']
    end

    def test_a_list_that_excludes_the_new_network_is_not_kept
      entry = { 'tagged_vlan_mgmt' => 'custom', 'excluded_networkconf_ids' => ['iot'] }
      error = assert_raises(PortConfig::Invalid) { attributes(IOT, entry: entry) }

      assert_includes error.message, '--tagged all or --tagged none'
      assert_equal 'custom', attributes(DEFAULT, entry: entry)['tagged_vlan_mgmt']
      assert_equal 'block_all', attributes(IOT, entry: entry, tagged: 'none')['tagged_vlan_mgmt']
    end

    def test_tagged_is_kept_when_not_given
      assert_equal 'auto', attributes(IOT)['tagged_vlan_mgmt'], 'an untouched port carries every VLAN'
      assert_equal 'block_all', attributes(IOT, port: { 'tagged_vlan_mgmt' => 'block_all' })['tagged_vlan_mgmt']
      assert_equal 'block_all', attributes(IOT, port: { 'forward' => 'native' })['tagged_vlan_mgmt']

      kept = attributes(DEFAULT, entry: { 'tagged_vlan_mgmt' => 'custom' }, port: { 'tagged_vlan_mgmt' => 'auto' })
      assert_equal %w[custom customize], kept.values_at('tagged_vlan_mgmt', 'forward')
    end

    def test_bad_values_are_refused
      assert_raises(PortConfig::Invalid) { attributes(IOT, tagged: 'some') }
      assert_raises(PortConfig::Invalid) { attributes(IOT, name: ' ') }
    end

    # --- peers ------------------------------------------------------------------

    def switch(**extra) = { '_id' => 's', 'mac' => 'aa:00:00:00:00:01', 'name' => 'Switch' }.merge(extra)

    def ap(**extra) = { '_id' => 'a', 'mac' => 'aa:00:00:00:00:02', 'name' => 'Attic AP' }.merge(extra)

    def link(devices, idx, row = {})
      PortConfig.uplink_reason(devices, devices.first, { 'port_idx' => idx }.merge(row))
    end

    # The shape of a device's link upwards, as Network 10.6 reports it.
    def wire(to_mac, remote_port, own_port)
      { 'type' => 'wire', 'uplink_mac' => to_mac, 'uplink_remote_port' => remote_port,
        'uplink_device_name' => 'Switch', 'port_idx' => own_port, 'name' => 'eth0', 'num_port' => 1,
        'uplink_source' => 'lldp_uplink' }
    end

    def neighbour(mac, port_idx, **extra)
      { 'chassis_id' => mac, 'chassis_id_subtype' => 'mac', 'is_wired' => true, 'local_port_idx' => port_idx,
        'local_port_name' => "Port #{port_idx}", 'port_id' => mac.upcase }.merge(extra)
    end

    def test_an_uplink_port_is_recognised
      assert_includes link([switch], 1, 'is_uplink' => true), 'uplink'

      up = switch('uplink' => wire('aa:00:00:00:00:09', 11, 9))
      assert_includes link([up], 9), 'uplink'
      assert_nil link([up], 2)
    end

    # A gateway's own uplink is the internet: it names a port, but no device.
    def test_a_gateway_uplink_is_recognised
      gateway = switch('type' => 'udm', 'last_uplink' => nil,
                       'uplink' => { 'type' => 'wire', 'port_idx' => 9, 'name' => 'eth8', 'num_port' => 1,
                                     'uplink_source' => 'legacy' })

      assert_includes link([gateway], 9), 'uplink'
      assert_nil link([gateway], 11, 'network_name' => 'lan')
    end

    # The second internet port of a gateway is no uplink until the first
    # fails: only its network_name says what it is.
    def test_only_a_port_a_gateway_says_is_lan_is_ordinary
      gateway = switch('type' => 'udm')

      assert_includes link([gateway], 8, 'is_uplink' => false, 'network_name' => 'wan2'), 'internet port'
      assert_includes link([gateway], 9, 'is_uplink' => true, 'network_name' => 'wan'), 'internet port'
      [nil, '', 'other'].each do |name|
        assert_includes link([gateway], 8, 'network_name' => name), 'does not say'
      end
      assert_nil link([gateway], 8, 'network_name' => 'lan')
      assert_nil link([switch], 8), 'a switch reports no network_name'
    end

    def test_a_port_another_device_hangs_off_is_recognised_from_either_side
      below = ap('uplink' => wire('AA:00:00:00:00:01', 3, 1))
      assert_includes link([switch, below], 3), 'Attic AP'
      assert_nil link([switch, below], 4)

      lldp = switch('lldp_table' => [neighbour('AA:00:00:00:00:02', 5, 'peer' => 'Attic AP'),
                                     neighbour('cc:00:00:00:00:09', 6, 'peer' => nil)])
      assert_includes link([lldp, ap], 5), 'Attic AP'
      assert_nil link([lldp, ap], 6), 'an LLDP neighbour that is not one of ours is an ordinary client'
    end

    def test_the_last_uplink_counts_as_well_as_the_current_one
      last = { 'type' => 'wire', 'port_idx' => 1, 'uplink_mac' => 'aa:00:00:00:00:01',
               'uplink_device_name' => 'Switch', 'uplink_remote_port' => 3 }

      [nil, {}, { 'type' => 'wire', 'port_idx' => 1 }].each do |current|
        assert_includes link([switch, ap('uplink' => current, 'last_uplink' => last)], 3).to_s, 'Attic AP', current.inspect
      end
    end

    # --- default network ----------------------------------------------------------

    def test_the_default_network_is_the_built_in_untagged_lan
      wan = { '_id' => 'wan', 'purpose' => 'wan', 'attr_no_delete' => true }
      vpn = { '_id' => 'vpn', 'purpose' => 'remote-user-vpn' }
      own = { '_id' => 'other', 'purpose' => 'corporate' }

      assert_equal 'lan', NetworkConfig.default_network([wan, vpn, own, DEFAULT.merge('attr_no_delete' => true)])['_id']
      assert_equal 'lan', NetworkConfig.default_network([wan, vpn, IOT, DEFAULT])['_id']
      assert_nil NetworkConfig.default_network([wan, vpn, IOT])
      assert_nil NetworkConfig.default_network([own, DEFAULT]), 'two candidates are not guessed between'
    end
  end
end
