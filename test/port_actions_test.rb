require_relative 'test_helper'

module UiManage
  class PortActionsTest < TestCase
    NETWORKS = 'rest/networkconf'.freeze
    DEVICES  = 'stat/device'.freeze

    OTHER = { 'port_idx' => 7, 'stp_port_mode' => false, 'dot1x_ctrl' => 'force_authorized',
              'stormctrl_bcast_enabled' => true, 'poe_mode' => 'off' }.freeze
    CAMERA = { 'port_idx' => 2, 'voice_networkconf_id' => '', 'poe_mode' => 'auto', 'forward' => 'native',
               'native_networkconf_id' => 'iot', 'name' => 'Side camera', 'tagged_vlan_mgmt' => 'block_all' }.freeze

    def networks
      [{ '_id' => 'wan', 'name' => 'Internet 1', 'purpose' => 'wan' },
       { '_id' => 'lan', 'name' => 'Default', 'purpose' => 'corporate', 'attr_no_delete' => true },
       { '_id' => 'vpn', 'name' => 'Road VPN', 'purpose' => 'remote-user-vpn' },
       { '_id' => 'iot', 'name' => 'IoT', 'purpose' => 'corporate', 'vlan' => 30 }]
    end

    def switch
      { '_id' => 'sw1', 'mac' => 'aa:00:00:00:00:01', 'name' => 'Garage Flex', 'type' => 'usw',
        'port_overrides' => [OTHER, CAMERA],
        'port_table' => [
          { 'port_idx' => 1, 'name' => 'Port 1', 'up' => true, 'is_uplink' => true, 'forward' => 'all' },
          { 'port_idx' => 2, 'name' => 'Side camera', 'up' => true, 'forward' => 'native',
            'native_networkconf_id' => 'iot', 'tagged_vlan_mgmt' => 'block_all', 'poe_caps' => 7 },
          { 'port_idx' => 3, 'name' => 'Port 3', 'up' => true, 'forward' => 'all' },
          { 'port_idx' => 4, 'name' => 'Port 4', 'up' => true, 'forward' => 'all' },
          { 'port_idx' => 5, 'name' => 'Port 5', 'up' => false, 'forward' => 'disabled' }
        ] }
    end

    def access_point
      { '_id' => 'ap1', 'mac' => 'aa:00:00:00:00:02', 'name' => 'Attic AP', 'type' => 'uap',
        'uplink' => { 'uplink_mac' => 'aa:00:00:00:00:01', 'uplink_remote_port' => 4 } }
    end

    def routes(extra = {})
      all = { NETWORKS => networks, DEVICES => [switch, access_point] }.merge(extra)
      all[DEVICES].is_a?(Array) ? port_writes(all[DEVICES]).merge(all) { |_, live, _| live } : all
    end

    # What Network 10.6 does with a list of port settings: an empty one is
    # accepted and ignored; any other replaces the stored list, and an entry
    # that lacks them gets the default network and forwarding.
    def port_writes(devices)
      { DEVICES => ->(_) { devices },
        'rest/device/' => lambda { |req|
          list    = req.json_body['port_overrides'].map { |o| { 'forward' => 'all', 'native_networkconf_id' => 'lan' }.merge(o) }
          devices = devices.map { |d| req.path.end_with?("/#{d['_id']}") ? d.merge('port_overrides' => list) : d } if list.any?
          []
        } }
    end

    def assert_refused(fragment, command, args, **options)
      out, requests, status = perform(command, routes, args: args, **options)
      assert_equal 1, status, out
      assert_empty writes(requests)
      assert_includes out, fragment
    end

    def sent(command, args, extra: {}, **options)
      out, requests, status = perform(command, routes(extra), args: args, **options)
      assert_equal 0, status, out
      put = writes(requests).first
      assert_equal 1, writes(requests).size
      assert put.path.end_with?('/rest/device/sw1')
      assert_equal ['port_overrides'], put.json_body.keys
      [out, put.json_body['port_overrides']]
    end

    # --- ports ------------------------------------------------------------------

    def test_ports_show_the_native_network
      out = render(:ports, routes)

      assert_match(/\|\s+2\s+\|\s+Side camera\s+\|\s+up\s+\|\s+IoT \(no tagged VLANs\)/, out)
      assert_match(/\|\s+3\s+\|\s+Port 3\s+\|\s+up\s+\|\s+Default\s+\|/, out)
      assert_match(/\|\s+5\s+\|\s+Port 5\s+\|\s+down\s+\|\s+disabled\s+\|/, out)
    end

    def test_a_gateway_s_internet_port_is_on_no_lan
      gateway = { '_id' => 'gw', 'name' => 'UDM', 'type' => 'udm',
                  'port_table' => [{ 'port_idx' => 9, 'name' => 'WAN', 'up' => true, 'is_uplink' => true }] }

      assert_match(/WAN\s+\|\s+up\s+\|\s+-\s+\|/, render(:ports, routes(DEVICES => [gateway])))
    end

    def gateway
      row = { 'up' => true, 'is_uplink' => false, 'forward' => 'all', 'poe_caps' => 7 }
      { '_id' => 'sw1', 'mac' => 'aa:00:00:00:00:03', 'name' => 'Gate', 'type' => 'udm',
        'port_overrides' => [{ 'port_idx' => 10, 'name' => 'x' }],
        'port_table' => [row.merge('port_idx' => 1, 'name' => 'Port 1', 'network_name' => 'lan'),
                         row.merge('port_idx' => 10, 'name' => 'Port 10', 'network_name' => 'wan2'),
                         row.merge('port_idx' => 11, 'name' => 'Port 11')] }
    end

    def test_a_standby_internet_port_is_not_on_the_default_network
      out = render(:ports, routes(DEVICES => [gateway]))

      assert_match(/Port 1\s+\|\s+up\s+\|\s+Default\s+\|/, out)
      assert_match(/Port 10\s+\|\s+up\s+\|\s+WAN\s+\|/, out)
      assert_match(/Port 11\s+\|\s+up\s+\|\s+-\s+\|/, out)
    end

    # The network names are one column of many.
    def test_ports_are_shown_without_the_network_names
      [403, 500].each do |answer|
        out = render(:ports, routes(DEVICES => [gateway], 'rest/networkconf' => answer))
        assert_match(/Port 1\s+\|\s+up\s+\|\s+\?\s+\|/, out)
        assert_match(/Port 10\s+\|\s+up\s+\|\s+WAN\s+\|/, out)
        assert_match(/Network names: unavailable/, out)
      end
    end

    def test_a_standby_internet_port_is_changed_only_with_force
      devices = { DEVICES => [gateway] }
      [[:port_set, { network: 'IoT' }], [:port_clear, { yes: true }]].each do |command, options|
        out, requests, status = perform(command, routes(devices), args: ['Gate:10'], **options)
        assert_equal 1, status
        assert_empty writes(requests)
        assert_includes out, 'internet port'

        sent(command, ['Gate:10'], extra: devices, force: true, **options)
      end
      sent(:port_set, ['Gate:1'], extra: devices, network: 'IoT')
    end

    def test_power_still_works_on_any_poe_port
      _, overrides = sent(:power, [], extra: { DEVICES => [gateway] }, off: 'Gate:10')

      assert_equal 'off', overrides.last['poe_mode']
    end

    def test_ports_json_is_still_the_device_list
      assert_equal %w[sw1 ap1], JSON.parse(render(:ports, routes, json: true)).map { |d| d['_id'] }
    end

    # --- port-set ---------------------------------------------------------------

    def test_port_set_adds_an_entry_and_keeps_the_others_whole
      out, overrides = sent(:port_set, ['Garage Flex:3'], network: 'IoT', tagged: 'none', name: 'Camera 2')

      assert_equal JSON.generate([OTHER, CAMERA]), JSON.generate(overrides.first(2))
      assert_equal({ 'port_idx' => 3, 'native_networkconf_id' => 'iot', 'tagged_vlan_mgmt' => 'block_all',
                     'forward' => 'native', 'name' => 'Camera 2' }, overrides.last)
      assert_includes out, "network: IoT (VLAN 30)"
      assert_includes out, 'tagged VLANs: blocked'
    end

    def test_port_set_asks_about_a_list_of_vlans_it_cannot_keep
      device = switch
      device['port_table'][2] = device['port_table'][2].merge('forward' => 'customize', 'tagged_vlan_mgmt' => 'custom')
      extra  = { DEVICES => [device] }
      out, requests, status = perform(:port_set, routes(extra), args: ['garage:3'], network: 'IoT')

      assert_equal 1, status
      assert_empty writes(requests)
      assert_includes out, '--tagged all or --tagged none'
      sent(:port_set, ['garage:3'], extra: extra, network: 'IoT', tagged: 'all')

      list   = { 'port_idx' => 3, 'tagged_vlan_mgmt' => 'custom', 'excluded_networkconf_ids' => ['other'] }
      device = device.merge('port_overrides' => [list])
      _, overrides = sent(:port_set, ['garage:3'], extra: { DEVICES => [device] }, network: 'IoT')
      assert_equal ['custom', ['other']], overrides.last.values_at('tagged_vlan_mgmt', 'excluded_networkconf_ids')
    end

    def test_port_set_changes_only_its_own_fields_and_says_what_it_kept
      out, overrides = sent(:port_set, ['garage:2'], network: 'Default')

      assert_equal CAMERA.merge('native_networkconf_id' => 'lan'), overrides.last
      assert_includes out, 'tagged VLANs: blocked (kept)'
    end

    def test_port_set_on_the_default_network_with_all_tagged_is_an_ordinary_port
      _, overrides = sent(:port_set, ['garage:2'], network: 'Default', tagged: 'all')

      assert_equal %w[all auto], overrides.last.values_at('forward', 'tagged_vlan_mgmt')
    end

    def test_port_set_refusals
      assert_refused('uplink port',   :port_set, ['garage:1'], network: 'IoT')
      assert_refused('Attic AP',      :port_set, ['garage:4'], network: 'IoT')
      assert_refused('turned off',    :port_set, ['garage:5'], network: 'IoT')
      assert_refused('not found',     :port_set, ['garage:99'], network: 'IoT')
      assert_refused('DEVICE:PORT',   :port_set, ['garage'], network: 'IoT')
      assert_refused('Invalid port',  :port_set, ['garage:x'], network: 'IoT')
      assert_refused('No device',     :port_set, ['attic switch:1'], network: 'IoT')
      assert_refused('No network',    :port_set, ['garage:3'], network: 'Internet 1')
      assert_refused('No network',    :port_set, ['garage:3'], network: 'Road VPN')
      assert_refused('Tagged',        :port_set, ['garage:3'], network: 'IoT', tagged: 'some')
      assert_refused('--network',     :port_set, ['garage:3'])
    end

    def test_port_set_force_overrides_the_uplink_guard
      %w[garage:1 garage:4 garage:5].each do |port|
        _, overrides = sent(:port_set, [port], network: 'IoT', force: true)
        assert_equal 'iot', overrides.last['native_networkconf_id']
      end
    end

    def test_port_set_leaves_an_unchanged_port_alone
      out, requests, status = perform(:port_set, routes, args: ['garage:2'], network: 'IoT')

      assert_equal 0, status
      assert_empty writes(requests)
      assert_includes out, 'already'
    end

    def test_port_set_warns_about_a_port_profile
      device = switch.merge('port_overrides' => [{ 'port_idx' => 3, 'portconf_id' => 'prof1' }])
      out, overrides = sent(:port_set, ['garage:3'], extra: { DEVICES => [device] }, network: 'IoT')

      assert_equal 'prof1', overrides.last['portconf_id']
      assert_includes out, 'port profile'
    end

    # --- port-clear ---------------------------------------------------------------

    def test_port_clear_removes_the_entry_and_prints_what_it_held
      out, overrides = sent(:port_clear, ['garage:2'], yes: true)

      assert_equal JSON.generate([OTHER, { 'port_idx' => 2 }]), JSON.generate(overrides)
      assert_includes out, 'Cleared Garage Flex port 2'
      ['network: IoT (VLAN 30)', 'name: Side camera', 'PoE mode: auto', 'tagged VLANs: blocked'].each do |line|
        assert_includes out, line
      end
    end

    def test_port_clear_with_nothing_to_clear_says_so
      out, requests, status = perform(:port_clear, routes, args: ['garage:3'], yes: true)

      assert_equal 0, status
      assert_empty writes(requests)
      assert_includes out, 'no settings of its own'
    end

    # Clearing "turned off" along with the rest would turn the port on.
    def test_port_clear_refuses_a_port_that_is_turned_off
      off     = { 'port_idx' => 5, 'forward' => 'disabled' }
      devices = { DEVICES => [switch.merge('port_overrides' => [off])] }
      out, requests, status = perform(:port_clear, routes(devices), args: ['garage:5'], yes: true)

      assert_equal 1, status
      assert_empty writes(requests)
      assert_includes out, 'turned off'

      _, overrides = sent(:port_clear, ['garage:5'], extra: devices, yes: true, force: true)
      assert_equal [{ 'port_idx' => 5 }], overrides
    end

    # The controller ignores an empty list, so the last entry cannot just be
    # left out.
    def test_port_clear_on_the_only_port_with_settings
      out, overrides = sent(:port_clear, ['garage:2'], extra: { DEVICES => [switch.merge('port_overrides' => [CAMERA])] }, yes: true)

      assert_equal [{ 'port_idx' => 2 }], overrides
      assert_includes out, 'Cleared Garage Flex port 2'
    end

    # What a cleared port is left with is no setting of its own.
    def test_port_clear_on_a_cleared_port_has_nothing_to_do
      cleared = { 'port_idx' => 2, 'forward' => 'all', 'native_networkconf_id' => 'lan' }
      devices = { DEVICES => [switch.merge('port_overrides' => [cleared])] }
      out, requests, status = perform(:port_clear, routes(devices), args: ['garage:2'], yes: true)

      assert_equal 0, status
      assert_empty writes(requests)
      assert_includes out, 'no settings of its own'
    end

    def test_port_clear_fails_when_the_controller_keeps_the_settings
      ignoring = routes.merge('rest/device/' => [])
      out, requests, status = perform(:port_clear, ignoring, args: ['garage:2'], yes: true)

      assert_equal 1, status
      assert_equal 1, writes(requests).size
      refute_includes out, 'Cleared'
      ['still has', 'network: IoT (VLAN 30)', 'name: Side camera'].each { |text| assert_includes out, text }
    end

    def test_port_clear_says_when_the_result_could_not_be_read
      [500, []].each do |answer|
        written = false
        failing = routes.merge(DEVICES => ->(_) { written ? answer : [switch] },
                               'rest/device/' => ->(_) { written = true; [] })
        out, _, status = perform(:port_clear, failing, args: ['garage:2'], yes: true)

        assert_equal 1, status
        refute_includes out, 'Cleared'
        assert_includes out, 'could not be checked'
      end
    end

    def test_two_devices_of_one_name_are_told_apart_by_id
      twin    = switch.merge('_id' => 'sw2', 'mac' => 'aa:00:00:00:00:07', 'model' => 'USF5P')
      devices = { DEVICES => [switch, twin] }
      out, requests, status = perform(:port_set, routes(devices), args: ['Garage Flex:3'], network: 'IoT')

      assert_equal 1, status
      assert_empty writes(requests)
      ['2 devices are named', 'sw1', 'sw2', 'aa:00:00:00:00:07'].each { |text| assert_includes out, text }

      _, overrides = sent(:port_set, ['sw1:3'], extra: devices, network: 'IoT')
      assert_equal 3, overrides.last['port_idx']
    end

    def test_port_clear_refusals
      own = [1, 4].map { |idx| { 'port_idx' => idx, 'name' => 'x' } }
      devices = { DEVICES => [switch.merge('port_overrides' => own), access_point] }
      { 'garage:1' => 'uplink port', 'garage:4' => 'Attic AP' }.each do |port, reason|
        out, requests, status = perform(:port_clear, routes(devices), args: [port], yes: true)
        assert_equal 1, status
        assert_empty writes(requests)
        assert_includes out, reason

        _, overrides = sent(:port_clear, [port], extra: devices, yes: true, force: true)
        assert_includes overrides, { 'port_idx' => port[/\d+/].to_i }
        assert_equal 2, overrides.size
      end

      $stdin.stub(:tty?, false) { assert_refused('--yes', :port_clear, ['garage:2']) }
    end

    # --- power ------------------------------------------------------------------

    def test_power_off_goes_through_the_same_careful_write
      out, overrides = sent(:power, [], off: 'garage:2')

      assert_equal [OTHER, CAMERA.merge('poe_mode' => 'off')], overrides
      assert_includes out, 'Turned PoE off for Garage Flex port 2'
    end
  end
end
