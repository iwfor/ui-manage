require_relative 'test_helper'

module UiManage
  class FirewallPolicyTest < TestCase
    def build(**settings)
      FirewallPolicy.build(**{ name: 'P', action: 'block', from_zone: 'z1', to_zone: 'z2' }.merge(settings))
    end

    def refuses(fragment, &block)
      error = assert_raises(FirewallPolicy::Invalid, &block)
      assert_includes error.message, fragment
    end

    # --- defaults ---------------------------------------------------------------

    def test_a_block_covers_new_and_invalid_connections_only
      policy = build

      assert_equal 'BLOCK', policy['action']
      assert_equal 'CUSTOM', policy['connection_state_type']
      assert_equal %w[NEW INVALID], policy['connection_states']
      assert_equal false, policy['create_allow_respond']
    end

    def test_an_allow_covers_all_states_and_lets_replies_back
      policy = build(action: 'allow')

      assert_equal 'ALLOW', policy['action']
      assert_equal 'ALL', policy['connection_state_type']
      assert_equal [], policy['connection_states']
      assert_equal true, policy['create_allow_respond']
    end

    def test_a_new_policy_carries_the_whole_record_but_no_server_side_keys
      assert_equal(
        { 'action' => 'BLOCK', 'connection_state_type' => 'CUSTOM', 'connection_states' => %w[NEW INVALID],
          'create_allow_respond' => false, 'description' => '',
          'destination' => { 'match_opposite_ports' => false, 'matching_target' => 'ANY',
                             'port_matching_type' => 'ANY', 'zone_id' => 'z2' },
          'enabled' => true, 'icmp_typename' => 'ANY', 'icmp_v6_typename' => 'ANY', 'ip_version' => 'BOTH',
          'logging' => false, 'match_ip_sec' => false, 'match_opposite_protocol' => false, 'name' => 'P',
          'predefined' => false, 'protocol' => 'all', 'schedule' => { 'mode' => 'ALWAYS' },
          'source' => { 'match_opposite_ports' => false, 'matching_target' => 'ANY',
                        'port_matching_type' => 'ANY', 'zone_id' => 'z1' } }, build
      )
    end

    def test_an_address_and_port_match_the_shape_the_controller_stores
      policy = build(to_ip: '192.0.2.83', to_port: '67', protocol: 'udp', log: true)

      assert_equal({ 'ips' => ['192.0.2.83'], 'match_opposite_ips' => false, 'match_opposite_ports' => false,
                     'matching_target' => 'IP', 'matching_target_type' => 'SPECIFIC', 'port' => '67',
                     'port_matching_type' => 'SPECIFIC', 'zone_id' => 'z2' }, policy['destination'])
      assert_equal 'IPV4', policy['ip_version']
      assert_equal true, policy['logging']
    end

    def test_a_client_is_matched_by_mac_with_no_target_type
      source = build(from_client: 'aa:bb:cc:dd:ee:01')['source']

      assert_equal 'CLIENT', source['matching_target']
      assert_equal ['aa:bb:cc:dd:ee:01'], source['client_macs']
      refute source.key?('matching_target_type')
    end

    # --- validation -------------------------------------------------------------

    def test_addresses_may_be_single_cidr_or_a_list
      assert_equal ['10.0.0.0/8', '192.168.1.5'], build(from_ip: '10.0.0.0/8, 192.168.1.5')['source']['ips']
    end

    def test_bad_addresses_are_refused
      ['', 'nas', '300.1.1.1', '10.0.0.0/33', '10.0.0.0/0', '10.0.0.0/255.0.0.0', '10.0.0.1-10.0.0.9', 'fe80::1',
       '10.0.0.1,,10.0.0.2'].each do |bad|
        assert_raises(FirewallPolicy::Invalid, bad.inspect) { build(from_ip: bad) }
      end
      refuses('192.168.1.0/24') { build(from_ip: '192.168.1.5/24') }
    end

    def test_bad_settings_are_refused
      refuses('name')     { build(name: ' ') }
      refuses('Action')   { build(action: 'drop') }
      refuses('Protocol') { build(protocol: 'gre') }
      refuses('Port')     { build(to_port: '70000', protocol: 'tcp') }
      refuses('state')    { build(states: 'new,old') }
      refuses('state')    { build(states: '') }
      refuses('not both') { build(from_ip: '10.0.0.1', from_client: 'aa:bb:cc:dd:ee:01') }
      refuses('icmpv6')   { build(from_ip: '10.0.0.1', protocol: 'icmpv6') }
    end

    def test_ports_need_a_protocol_that_has_ports
      refuses('tcp') { build(to_port: '80') }
      refuses('tcp') { build(from_port: '80', protocol: 'icmp') }
      %w[tcp udp tcp_udp].each { |p| assert_equal '80', build(to_port: '80', protocol: p)['destination']['port'] }
    end

    def test_return_traffic_makes_no_sense_on_a_block
      refuses('return traffic') { build(return_traffic: true) }
      assert_equal false, build(return_traffic: false)['create_allow_respond']
      assert_equal false, build(action: 'allow', return_traffic: false)['create_allow_respond']
    end

    def test_states_can_be_all_or_a_list
      assert_equal ['ALL', []], build(states: 'all').values_at('connection_state_type', 'connection_states')
      assert_equal ['CUSTOM', %w[NEW ESTABLISHED]],
                   build(states: 'established,new').values_at('connection_state_type', 'connection_states')
    end

    def test_a_block_that_reaches_established_connections_drops_replies
      assert FirewallPolicy.drops_replies?(build(states: 'all'))
      assert FirewallPolicy.drops_replies?(build(states: 'new,established'))
      refute FirewallPolicy.drops_replies?(build)
      refute FirewallPolicy.drops_replies?(build(action: 'allow'))
    end

    # --- change -----------------------------------------------------------------

    def test_a_change_keeps_everything_it_was_not_asked_about
      record = build(states: 'all', to_ip: '10.0.0.1').merge('_id' => 'p1', 'index' => 10_001, 'hits' => 7)
      frozen = Marshal.load(Marshal.dump(record))
      after  = FirewallPolicy.change(record, log: true)

      assert_equal record.merge('logging' => true), after
      assert_equal frozen, record, 'the record given is not changed'
    end

    def test_naming_block_again_drops_return_traffic_nobody_asked_for
      odd = build.merge('create_allow_respond' => true)

      assert_equal false, FirewallPolicy.change(odd, action: 'block')['create_allow_respond']
      assert_equal true, FirewallPolicy.change(odd, log: true)['create_allow_respond'], 'not touched unasked'
      refuses('return traffic') { FirewallPolicy.change(odd, action: 'block', return_traffic: true) }
    end

    def test_a_new_icmp_protocol_drops_the_type_an_older_one_left
      { 'icmp' => 'icmp_typename', 'icmpv6' => 'icmp_v6_typename' }.each do |protocol, key|
        stale = build(protocol: 'tcp').merge(key => 'ECHO_REQUEST')
        assert_equal 'ANY', FirewallPolicy.change(stale, protocol: protocol)[key]
        assert_equal 'ECHO_REQUEST', FirewallPolicy.change(stale, protocol: 'udp')[key], 'not asked about, and without effect'

        same = build(protocol: protocol).merge(key => 'ECHO_REQUEST')
        assert_equal 'ECHO_REQUEST', FirewallPolicy.change(same, protocol: protocol)[key]
      end
    end

    def test_a_schedule_of_an_unknown_kind_is_not_always
      assert FirewallPolicy.always?(build)
      block = build.merge('_id' => 'b', 'index' => 1, 'schedule' => { 'days' => ['mon'] })
      refute FirewallPolicy.always?(block)
      assert_nil FirewallPolicy.shadowing(build(action: 'allow'), [block])
    end

    def test_a_new_action_brings_its_own_states_and_return_traffic
      allow = FirewallPolicy.change(build, action: 'allow')
      assert_equal ['ALL', [], true],
                   allow.values_at('connection_state_type', 'connection_states', 'create_allow_respond')

      block = FirewallPolicy.change(allow, action: 'block')
      assert_equal ['CUSTOM', %w[NEW INVALID], false],
                   block.values_at('connection_state_type', 'connection_states', 'create_allow_respond')

      assert_equal 'ALL', FirewallPolicy.change(allow, action: 'block', states: 'all')['connection_state_type']
    end

    def test_repeating_the_action_does_not_reset_the_states
      record = build(states: 'all')

      assert_equal 'ALL', FirewallPolicy.change(record, action: 'block', log: true)['connection_state_type']
    end

    def test_a_change_is_checked_against_the_record_it_leaves
      record = build(to_port: '80', protocol: 'tcp')
      refuses('tcp')            { FirewallPolicy.change(record, protocol: 'all') }
      refuses('return traffic') { FirewallPolicy.change(record, return_traffic: true) }
      refuses('icmpv6')         { FirewallPolicy.change(build(to_ip: '10.0.0.1'), protocol: 'icmpv6') }
      assert_equal '443', FirewallPolicy.change(record, to_port: '443')['destination']['port']
    end

    def test_any_lifts_a_limit
      record = build(to_ip: '10.0.0.1', to_port: '80', protocol: 'tcp')
      after  = FirewallPolicy.change(record, to_ip: 'any', to_port: 'any')

      assert_equal build['destination'], after['destination']
      assert_equal 'BOTH', after['ip_version']
    end

    # Lifting an address must not quietly lift a limit of another kind.
    def test_any_address_does_not_lift_a_client_limit
      record = build(from_client: 'aa:bb:cc:dd:ee:01')

      refuses('client') { FirewallPolicy.change(record, from_ip: 'any') }
      assert_equal 'ANY', FirewallPolicy.change(record, from_client: 'any')['source']['matching_target']
    end

    # "Everything except" flags belong to the value they were set with.
    def test_a_new_value_does_not_inherit_an_opposite_match
      record = build(to_ip: '10.0.0.1', to_port: '80', protocol: 'tcp')
      record['destination'].merge!('match_opposite_ips' => true, 'match_opposite_ports' => true)
      record['match_opposite_protocol'] = true
      after = FirewallPolicy.change(record, to_ip: '10.0.0.2', to_port: '81', protocol: 'udp')

      assert_equal false, after['destination']['match_opposite_ips']
      assert_equal false, after['destination']['match_opposite_ports']
      assert_equal false, after['match_opposite_protocol']
    end

    def test_a_new_kind_of_target_replaces_the_old_one
      after = FirewallPolicy.change(build(from_ip: '10.0.0.1'), from_client: 'aa:bb:cc:dd:ee:01')

      refute after['source'].key?('ips')
      assert_equal 'BOTH', after['ip_version']
    end

    def test_the_ip_version_is_left_alone_unless_an_address_changes
      record = build.merge('ip_version' => 'IPV6')

      assert_equal 'IPV6', FirewallPolicy.change(record, log: true)['ip_version']
      assert_equal 'IPV6', FirewallPolicy.change(record, from_client: 'aa:bb:cc:dd:ee:01')['ip_version']
    end

    # --- shadowing --------------------------------------------------------------

    def shadowed_by(later, *earlier)
      list = earlier.each_with_index.map { |p, i| { 'index' => 10_000 + i, '_id' => "e#{i}" }.merge(p) }
      FirewallPolicy.shadowing(later, list)&.fetch('_id')
    end

    # The case this exists for: replies are not in the block's states, but an
    # allow whose new connections are dropped never sees any.
    def test_a_zone_wide_block_shadows_a_later_allow
      assert_equal 'e0', shadowed_by(build(action: 'allow'), build)
      assert_equal 'e0', shadowed_by(build(action: 'allow', to_ip: '10.0.0.1', to_port: '80', protocol: 'tcp'), build)
    end

    # Dropping new connections settles what a later allow sees. Allowing them
    # settles nothing about the invalid or established traffic a later block
    # still drops.
    def test_an_earlier_allow_must_cover_every_state_of_a_later_block
      new_only = build(action: 'allow', states: 'new')

      assert_nil shadowed_by(build(states: 'all'), new_only)
      assert_nil shadowed_by(build, new_only)
      assert_equal 'e0', shadowed_by(build(states: 'new'), new_only)
      assert_equal 'e0', shadowed_by(build, build(action: 'allow'))
      assert_equal 'e0', shadowed_by(build(action: 'allow'), build(states: 'new'))
    end

    def test_only_an_enabled_custom_opposite_policy_on_the_same_zones_shadows
      allow = build(action: 'allow')

      assert_nil shadowed_by(allow, build(enabled: false))
      assert_nil shadowed_by(allow, build(action: 'allow'))
      assert_nil shadowed_by(allow, build(from_zone: 'z2', to_zone: 'z1'))
      assert_nil shadowed_by(allow, build.merge('predefined' => true))
      assert_equal 'e0', shadowed_by(allow, build.merge('action' => 'REJECT'))
    end

    def test_an_earlier_policy_must_cover_all_the_traffic
      allow = build(action: 'allow', from_ip: '10.0.1.0/24', to_port: '80-90', protocol: 'tcp')

      assert_equal 'e0', shadowed_by(allow, build(from_ip: '10.0.0.0/16', to_port: '1-1024', protocol: 'tcp_udp'))
      assert_nil shadowed_by(allow, build(from_ip: '10.0.1.5'))
      assert_nil shadowed_by(allow, build(to_port: '80', protocol: 'tcp'))
      assert_nil shadowed_by(allow, build(protocol: 'udp'))
      assert_nil shadowed_by(allow, build(from_client: 'aa:bb:cc:dd:ee:01'))
      assert_nil shadowed_by(allow, build(states: 'invalid'))
      assert_nil shadowed_by(build(action: 'allow'), build.merge('ip_version' => 'IPV4'))
      assert_nil shadowed_by(allow, build.merge('schedule' => { 'mode' => 'EVERY_DAY' }))
      assert_nil shadowed_by(allow, build.merge('match_ip_sec' => true))
    end

    def test_ranges_that_together_cover_an_address_range_cover_it
      earlier = build(from_ip: '10.0.0.0/25,10.0.0.128/25')

      assert_equal 'e0', shadowed_by(build(action: 'allow', from_ip: '10.0.0.0/24'), earlier)
      assert_nil shadowed_by(build(action: 'allow', from_ip: '10.0.0.0/23'), earlier)
    end

    # --- one end that limits nothing ----------------------------------------------

    def end_with(**keys) = FirewallPolicy::ENDPOINT.merge(keys)

    def ips(*list, **keys) = end_with('matching_target' => 'IP', 'ips' => list, **keys)

    def ports(spec, **keys) = end_with('port_matching_type' => 'SPECIFIC', 'port' => spec, **keys)

    def test_an_end_that_covers_everything_is_unrestricted
      [end_with, ips('0.0.0.0/0'), ips('0.0.0.0/1', '128.0.0.0/1'), ips('::/0'), ips('0.0.0.0-255.255.255.255'),
       ips('10.0.0.1', 'match_opposite_ips' => true), ports('1-65535'), ports('1-1024,1025-65535'),
       ports('25', 'match_opposite_ports' => true)].each do |part|
        assert FirewallPolicy.unrestricted?(part), part.inspect
      end
    end

    def test_an_end_that_leaves_something_out_is_restricted
      [ips('0.0.0.0/1'), ips('10.0.0.1'), ips, ports('1-1024'), ips('0.0.0.0/0', 'match_opposite_ips' => true),
       ports('1-65535', 'match_opposite_ports' => true), end_with('matching_target' => 'CLIENT', 'client_macs' => ['x']),
       end_with('port_matching_type' => 'OBJECT')].each do |part|
        refute FirewallPolicy.unrestricted?(part), part.inspect
      end
    end

    def test_an_equal_index_settles_no_order
      allow = build(action: 'allow').merge('_id' => 'me', 'index' => 10_000)
      rival = build.merge('_id' => 'r', 'index' => 10_000)

      assert_nil FirewallPolicy.shadowing(allow, [rival])
      assert_equal rival, FirewallPolicy.unordered_rival(allow, [rival])
      assert_equal rival.merge('index' => nil), FirewallPolicy.unordered_rival(allow, [rival.merge('index' => nil)])
      assert_nil FirewallPolicy.unordered_rival(allow, [rival.merge('index' => 10_001)])
    end

    def test_an_opposite_match_is_never_taken_to_cover
      earlier = build(from_ip: '10.0.0.0/8')
      earlier['source']['match_opposite_ips'] = true

      assert_nil shadowed_by(build(action: 'allow', from_ip: '10.0.0.1'), earlier)
    end

    def test_an_existing_policy_is_only_shadowed_by_those_before_it
      allow = build(action: 'allow').merge('_id' => 'me', 'index' => 10_000)

      assert_nil shadowed_by(allow, build.merge('index' => 10_001))
      assert_equal 'e0', shadowed_by(allow.merge('index' => 10_005), build)
    end
  end
end
