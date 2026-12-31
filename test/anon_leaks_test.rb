require_relative 'test_helper'

module UiManage
  # One made-up site whose names turn up wherever a controller puts them. No
  # command may print one of them with --anon, in any form.
  class AnonLeaksTest < TestCase
    ID     = 'a1b2c3d4-0000-4000-8000-0000000000'.freeze
    SECRET = %w[
      Smithbox Smithswitch Smithphone smith-host Smithgone Smithnet Smithwifi Smithvpn Smithforward Smithroute
      Smithcam smithadmin smith@corp.test Smithportal SM17H5ER1AL smith.direct.test a1b2c3d4
      10.77. aa:77: bb77bb77
    ].freeze

    def devices
      [{ '_id' => "#{ID}01", 'mac' => 'aa:77:00:00:00:01', 'name' => 'Smithbox', 'type' => 'udm', 'model' => 'UDMPRO',
         'serial' => 'SM17H5ER1AL', 'hash_id' => 'bb77bb77bb77bb77', 'ip' => '10.77.0.1', 'syslog_key' => 'k' * 64,
         'device_domain' => 'smith.direct.test', 'sys_stats' => { 'mem_total' => 10, 'mem_used' => 5, 'mem_buffer' => 1, 'loadavg_1' => '1' },
         'storage' => [{ 'name' => 'Disk', 'size' => 10, 'used' => 5 }],
         'wan1' => { 'name' => 'wan', 'ip' => '10.77.9.9', 'up' => true, 'mac' => 'aa:77:00:00:00:0f' } },
       { '_id' => "#{ID}02", 'mac' => 'aa:77:00:00:00:02', 'name' => 'Smithswitch', 'type' => 'usw',
         'uplink' => { 'uplink_device_name' => 'Smithbox', 'uplink_mac' => 'aa:77:00:00:00:01' },
         'port_table' => [{ 'port_idx' => 1, 'name' => 'Smithcam', 'up' => true, 'poe_caps' => 7, 'rx_errors' => 5,
                            'native_networkconf_id' => "#{ID}11" },
                          { 'port_idx' => 2, 'name' => 'Port 2', 'up' => true, 'poe_caps' => 7, 'rx_errors' => 5 }] }]
    end

    def clients
      [{ '_id' => "#{ID}21", 'mac' => 'aa:77:00:00:00:21', 'name' => 'Smithphone', 'hostname' => 'smith-host', 'ip' => '10.77.0.21',
         'essid' => 'Smithwifi', 'ap_mac' => 'aa:77:00:00:00:01', 'last_uplink_name' => 'Smithbox', 'signal' => -90,
         'satisfaction' => 5, 'last_seen' => 1, 'fixed_ap_enabled' => true, 'fixed_ap_mac' => 'aa:77:00:00:00:01' },
       { '_id' => "#{ID}22", 'mac' => 'aa:77:00:00:00:22', 'hostname' => 'smith-host', 'ip' => '10.77.0.22', 'is_wired' => true,
         'sw_mac' => 'aa:77:00:00:00:02', 'sw_port' => 1, 'use_fixedip' => true, 'fixed_ip' => '10.77.0.22' }]
    end

    def networks
      [{ '_id' => "#{ID}11", 'name' => 'Smithnet', 'purpose' => 'corporate', 'ip_subnet' => '10.77.0.1/24', 'dhcpd_enabled' => true },
       { '_id' => "#{ID}12", 'name' => 'Smithvpn', 'purpose' => 'remote-user-vpn', 'ip_subnet' => '10.77.8.1/24' }]
    end

    # Smithgone has left the network: only its own log entry names it.
    def log_entries
      [{ 'id' => "#{ID}31", 'key' => 'K', 'severity' => 'HIGH', 'category' => 'SECURITY', 'timestamp' => Time.now.to_i * 1000,
         'title_raw' => 'Client Roamed', 'message_raw' => '{CLIENT} left {WLAN} on {DEVICE}, channel {CHANNEL}. ' + ('x' * 25) + ' {CONSOLE}',
         'parameters' => {
           'CLIENT'  => { 'id' => 'aa:77:00:00:00:99', 'name' => 'Smithgone 00:99', 'hostname' => 'Smithgone' },
           'CHANNEL' => { 'id' => 'aa:77:00:00:00:99', 'name' => '1' },
           'WLAN'    => { 'id' => "#{ID}41", 'name' => 'Smithwifi' },
           'DEVICE'  => { 'id' => 'aa:77:00:00:00:02', 'name' => 'Smithswitch Port 1' },
           'CONSOLE' => { 'id' => 'Smithbox', 'name' => 'Smithbox' }
         } }]
    end

    def site
      log = ->(_) { { 'data' => log_entries, 'totalPageCount' => 1, 'page_number' => 0, 'total_page_count' => 1 } }
      {
        'stat/device' => devices, 'stat/sta' => clients, 'rest/user' => clients, 'rest/networkconf' => networks,
        'rest/wlanconf' => [{ '_id' => "#{ID}41", 'name' => 'Smithwifi', 'security' => 'open', 'networkconf_id' => "#{ID}11", 'enabled' => true }],
        'rest/portforward' => [{ 'name' => 'Smithforward', 'enabled' => true, 'fwd' => '10.77.0.21', 'dst_port' => '22', 'src' => 'any' }],
        'rest/routing' => [{ 'name' => 'Smithroute', 'enabled' => true, 'static-route_network' => '10.77.5.0/24' }],
        'stat/admin' => [{ 'name' => 'smithadmin', 'email' => 'smith@corp.test', 'is_super' => true, 'last_site_name' => 'default' }],
        'get/setting' => [{ 'key' => 'guest_access', 'portal_customized_title' => 'Smithportal', 'network_id' => "#{ID}11",
                            'nested' => { 'filler' => 'x' * 30, 'name' => 'Smithswitch', 'id' => "#{ID}11" } },
                          { 'key' => 'super_identity', 'name' => 'Smithbox', 'hostname' => 'Smithbox' }],
        'stat/health' => [{ 'subsystem' => 'wan', 'status' => 'ok', 'gw_name' => 'Smithbox', 'wan_ip' => '10.77.9.9' }],
        'system-log' => log
      }
    end

    ANON_COMMANDS = CLI.commands.select { |_, c| c.options.key?(:anon) }.keys.map(&:to_sym).freeze

    def assert_no_leak(command, **options)
      out, err, = run_capturing(cli_for(command, site, { anon: true, **options }), command, [])
      SECRET.each { |s| refute_includes (out + err).downcase, s.downcase, "#{command} #{options}" }
      [out, err].join
    end

    def test_no_command_prints_a_name_an_address_or_an_id
      ANON_COMMANDS.each do |command|
        assert_no_leak(command)
        assert_no_leak(command, json: true)
      end
      [{}, { json: true }].each { |form| assert_no_leak(:dhcp, leases: true, **form) }
    end

    def test_every_audit_format
      %w[table json markdown html].each { |format| assert_no_leak(:audit, format: format, all: true, remediate: true) }
    end

    # The option has to be declared: Thor lets an unknown one pass, and the
    # output would look as if it had been cleaned.
    def test_every_command_that_shows_controller_data_has_the_option
      %i[dhcp power storage memory cpu port_forwards].each { |command| assert_includes ANON_COMMANDS, command }
    end

    def test_the_output_still_says_something
      ports = assert_no_leak(:ports)

      assert_match(/Device-\d+/, ports)
      assert_includes ports, 'Port 2'
      assert_match(/Device-\d+ left Network-\d+ on Device-\d+, channel 1\./, assert_no_leak(:events))
      assert_equal 'udm', JSON.parse(assert_no_leak(:identity, json: true))['type']
    end

    # A name that cannot be recognised could be anywhere in free text.
    def test_free_text_is_hidden_when_the_names_were_not_read
      out, _, = run_capturing(cli_for(:events, site.merge('rest/user' => 403), { anon: true }), :events, [])

      SECRET.each { |s| refute_includes out.downcase, s.downcase }
      assert_includes out, Anonymizer::HIDDEN
      refute_includes out, 'left'
    end

    def test_a_short_name_is_replaced_only_as_a_word
      anon = Anonymizer.new(true)
      anon.device_name('Mac')

      assert_equal 'Machine of Device-1', anon.scrub('Machine of Mac')
    end

    # Reading the names costs requests that nothing else needs.
    def test_without_anon_nothing_more_is_read
      shell = cli_for(:health, site, {})
      out,  = run_capturing(shell, :health, [])

      assert_includes out, '10.77.9.9'
      assert_equal 1, shell.transport.requests.size
    end

    # A client called "tcp" must not change what a field says.
    def test_a_name_that_reads_like_a_setting_changes_no_setting
      odd = clients + [{ 'mac' => 'aa:77:00:00:00:23', 'name' => 'tcp' }, { 'mac' => 'aa:77:00:00:00:24', 'name' => 'udm' }]
      forward = [{ 'name' => 'tcp in', 'proto' => 'tcp', 'enabled' => true }]
      doc = JSON.parse(render(:report, site.merge('stat/sta' => odd, 'rest/portforward' => forward), json: true, anon: true))

      assert_equal 'tcp', doc['port_forwards'].first['proto']
      refute_includes doc['port_forwards'].first['name'], 'tcp'
      assert_equal 'udm', doc['identity']['type']
    end

    def test_a_syslog_key_is_a_secret
      [render(:ports, site, json: true), render(:identity, site, json: true)].each { |out| refute_includes out, 'k' * 64 }
      assert_equal Redactor::PLACEHOLDER, Redactor.scrub('lcm_tracker_seed' => 'x')['lcm_tracker_seed']
    end
  end
end
