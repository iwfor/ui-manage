require_relative 'test_helper'

module UiManage
  class FirewallActionsTest < TestCase
    NETWORKS = 'rest/networkconf'.freeze
    USERS    = 'rest/user'.freeze
    ZONES    = 'firewall/zone'.freeze
    POLICIES = 'firewall-policies'.freeze
    LEGACY   = 'rest/firewallrule'.freeze

    def networks
      [{ '_id' => 'lan', 'name' => 'Default', 'purpose' => 'corporate', 'attr_no_delete' => true },
       { '_id' => 'cam', 'name' => 'CamNet', 'purpose' => 'corporate', 'vlan' => 50 }]
    end

    def zones
      [{ '_id' => 'z-int', 'name' => 'Internal', 'zone_key' => 'internal', 'default_zone' => true, 'network_ids' => ['lan'] },
       { '_id' => 'z-ext', 'name' => 'External', 'zone_key' => 'external', 'default_zone' => true, 'network_ids' => [] },
       { '_id' => 'z-cam', 'name' => 'Cameras', 'zone_key' => nil, 'default_zone' => false, 'network_ids' => ['cam'],
         'external_id' => 'x1', 'attr_no_edit' => false },
       { '_id' => 'z-old', 'name' => 'Spare', 'zone_key' => nil, 'default_zone' => false, 'network_ids' => [] }]
    end

    def users = [{ '_id' => 'u1', 'mac' => 'aa:bb:cc:dd:ee:01', 'name' => 'Work Laptop' }]

    def policy(name, from: 'z-cam', to: 'z-int', action: 'block', id: name, index: 10_000, predefined: false, **settings)
      FirewallPolicy.build(name: name, action: action, from_zone: from, to_zone: to, **settings)
                    .merge('_id' => id, 'index' => index, 'predefined' => predefined)
    end

    def policies
      [policy('Allow All Traffic', from: 'z-int', to: 'z-ext', action: 'allow', index: 2_147_483_647, predefined: true),
       policy('Allow Return Traffic', id: 'ret', index: 30_000, predefined: true, action: 'allow')
         .merge('connection_state_type' => 'RESPOND_ONLY'),
       policy('NAS for cameras', id: 'nas', index: 10_001, action: 'allow', to_ip: '192.168.1.9', to_port: '445',
                                 protocol: 'tcp', enabled: false),
       policy('Cameras block LAN', id: 'cbl', log: true)]
    end

    def routes(extra = {})
      { NETWORKS => networks, USERS => users, POLICIES => echo(policies), ZONES => echo(zones) }.merge(extra)
    end

    # Lists on a GET, and answers a write the way the controller does: with
    # the object it stored, or with nothing at all to a DELETE.
    def echo(list)
      lambda do |req|
        case req.method
        when :get    then list
        when :delete then FakeTransport.status(204)
        else FakeTransport.bare({ '_id' => 'new' }.merge(req.json_body))
        end
      end
    end

    def assert_refused(fragment, command, args, extra: {}, **options)
      out, requests, status = perform(command, routes(extra), args: args, **options)
      assert_equal 1, status, out
      assert_empty writes(requests)
      assert_includes out, fragment
      out
    end

    def written(command, args, extra: {}, **options)
      out, requests, status = perform(command, routes(extra), args: args, **options)
      assert_equal 0, status, out
      assert_equal 1, writes(requests).size
      [out, writes(requests).first]
    end

    # --- zones ------------------------------------------------------------------

    def test_zones_lists_kind_networks_and_custom_policy_count
      out = render(:zones, routes)

      assert_match(/Internal\s+\|\s+built-in\s+\|\s+Default\s+\|\s+2\s/, out)
      assert_match(/Cameras\s+\|\s+custom\s+\|\s+CamNet\s+\|\s+2\s/, out)
      assert_match(/External\s+\|\s+built-in\s+\|\s+-\s+\|\s+0\s/, out)
    end

    def test_zones_do_not_count_policies_they_could_not_read
      out = render(:zones, routes(POLICIES => 403))

      assert_match(/Cameras.*\|\s+\?\s/, out)
      assert_includes out, 'not permitted'
    end

    def test_zones_say_so_when_there_are_none_to_read
      assert_includes render(:zones, routes(ZONES => 404)), 'unavailable'
    end

    def test_zones_json_and_anon
      assert_equal zones, JSON.parse(render(:zones, routes, json: true))

      [render(:zones, routes, anon: true), render(:zones, routes, json: true, anon: true)].each do |out|
        refute_includes out, 'Cameras'
        refute_includes out, 'CamNet'
        assert_includes out, 'Internal'
      end
    end

    def test_zone_create_posts_an_empty_zone_and_explains_its_defaults
      out, post = written(:zone_create, [' Garage '])

      assert_equal :post, post.method
      assert_equal({ 'name' => 'Garage', 'network_ids' => [] }, post.json_body)
      assert_includes out, "Created zone 'Garage'"
      assert_includes out, 'Internal -> Garage is blocked'
      assert_includes out, 'Garage -> Gateway and Garage -> External are allowed'
    end

    def test_zone_create_refusals
      assert_refused('empty', :zone_create, [' '])
      assert_refused('already', :zone_create, ['cameras'])
      assert_refused('already', :zone_create, ['INTERNAL'])
      assert_refused('unavailable', :zone_create, ['X'], extra: { ZONES => 403 })
    end

    def test_zone_set_sends_only_what_the_controller_takes
      out, put = written(:zone_set, ['Cameras'], rename: 'Eyes')

      assert_equal :put, put.method
      assert put.path.end_with?('/firewall/zone/z-cam')
      assert_equal({ '_id' => 'z-cam', 'name' => 'Eyes', 'network_ids' => ['cam'] }, put.json_body)
      assert_includes out, "Renamed zone 'Cameras' to 'Eyes'"
    end

    # Sending no list, or a made-up empty one, could take its networks out.
    def test_zone_set_refuses_a_zone_whose_networks_are_not_known
      [zones[2].except('network_ids'), zones[2].merge('network_ids' => nil)].each do |odd|
        assert_refused('network_ids', :zone_set, ['Cameras'], extra: { ZONES => echo([odd]) }, rename: 'Eyes')
      end
    end

    def test_zone_set_can_change_the_case_of_its_own_name
      _, put = written(:zone_set, ['Cameras'], rename: 'CAMERAS')

      assert_equal 'CAMERAS', put.json_body['name']
    end

    def test_zone_set_refusals
      assert_refused('built-in', :zone_set, ['Internal'], rename: 'X')
      assert_refused('already',  :zone_set, ['Cameras'], rename: 'spare')
      assert_refused('Nothing to change', :zone_set, ['Cameras'])
      assert_refused('Nothing to change', :zone_set, ['Cameras'], rename: 'Cameras')
      assert_refused('empty', :zone_set, ['Cameras'], rename: '')
      assert_refused('No zone', :zone_set, ['Nope'], rename: 'X')
    end

    # A zone that does not say it is custom is not touched.
    def test_a_zone_of_unknown_kind_counts_as_built_in
      unknown = { ZONES => [{ '_id' => 'z', 'name' => 'Odd', 'network_ids' => [] }] }

      assert_refused('built-in', :zone_delete, ['Odd'], extra: unknown, yes: true)
    end

    def test_zone_delete_deletes_an_unused_zone
      out, delete = written(:zone_delete, ['Spare'], yes: true)

      assert_equal :delete, delete.method
      assert delete.path.end_with?('/firewall/zone/z-old')
      assert_includes out, "Deleted zone 'Spare'"
    end

    def test_zone_delete_lists_everything_still_using_the_zone
      out = assert_refused('still in use', :zone_delete, ['Cameras'], yes: true)

      ['CamNet', 'Cameras block LAN', 'NAS for cameras'].each { |use| assert_includes out, use }
      refute_includes out, 'Allow Return Traffic'
    end

    # A network can name its zone before the zone lists the network.
    def test_zone_delete_reads_the_networks_side_too
      nets = networks + [{ '_id' => 'n9', 'name' => 'Late', 'purpose' => 'corporate', 'firewall_zone_id' => 'z-old' }]

      assert_refused('Late', :zone_delete, ['Spare'], extra: { NETWORKS => nets }, yes: true)
    end

    def test_zone_delete_refusals
      assert_refused('built-in', :zone_delete, ['External'], yes: true)
      assert_refused('could not be read', :zone_delete, ['Spare'], extra: { POLICIES => 403 }, yes: true)
      $stdin.stub(:tty?, false) { assert_refused('--yes', :zone_delete, ['Spare']) }
    end

    # --- firewall ---------------------------------------------------------------

    def test_firewall_shows_custom_policies_in_evaluation_order
      out = render(:firewall, routes)

      assert_operator out.index('Cameras block LAN'), :<, out.index('NAS for cameras')
      assert_match(/NAS for cameras\s+\|\s+no\s+\|\s+allow\s+\|\s+Cameras\s+\|\s+Internal 192\.168\.1\.9 port 445\s+\|\s+tcp\s+\|\s+all\s+\|\s+no\s+\|\s+10001/, out)
      assert_match(/Cameras block LAN\s+\|\s+YES\s+\|\s+block\s+.*new, invalid\s+\|\s+yes/, out)
      refute_includes out, 'Allow All Traffic'
      assert_match(/2 predefined.*--all/, out)
    end

    def test_firewall_all_adds_the_predefined_policies
      out = render(:firewall, routes, all: true)

      assert_includes out, 'Allow All Traffic'
      assert_includes out, 'return only'
      refute_includes out, '--all'
    end

    def test_firewall_enabled_filters_both_the_list_and_the_hidden_count
      off = policies.map { |p| p['name'] == 'Allow All Traffic' ? p.merge('enabled' => false) : p }
      out = render(:firewall, routes(POLICIES => off), enabled: true)

      refute_includes out, 'NAS for cameras'
      assert_match(/1 predefined/, out)
    end

    def test_firewall_with_only_predefined_policies_does_not_claim_there_are_none
      out = render(:firewall, routes(POLICIES => policies.first(2)))

      assert_includes out, 'No custom firewall policies'
      assert_includes out, '2 predefined'
    end

    def test_firewall_names_clients_and_networks
      by_client  = policy('By client', from_client: 'aa:bb:cc:dd:ee:01', from: 'z-int')
      by_network = policy('By network')
      by_network['source'].merge!('matching_target' => 'NETWORK', 'network_ids' => ['cam'])
      list = { POLICIES => [by_client, by_network] }

      out = render(:firewall, routes(list))
      assert_includes out, 'Internal Work Laptop'
      assert_includes out, 'Cameras CamNet'

      out = render(:firewall, routes(list), anon: true)
      ['Work Laptop', 'CamNet', 'Cameras'].each { |name| refute_includes out, name }
    end

    # An operator names a policy after what it is for, whether or not the
    # policy refers to it by anything but an address.
    def test_anon_replaces_names_inside_policy_names_in_every_form
      list = { POLICIES => [policy('Work Laptop to CamNet in Cameras', id: 'p1', from_ip: '10.0.0.1')] }
      outs = [{}, { json: true }].flat_map do |options|
        [render(:firewall, routes(list), anon: true, **options), render(:report, routes(list), anon: true, **options)]
      end
      outs[0, 1].concat(outs[2, 1]).each do |out|
        ['Work Laptop', 'CamNet', 'Cameras'].each { |name| refute_includes out, name }
      end

      name = JSON.parse(outs[3])['firewall'].first['name']
      ['Work Laptop', 'CamNet', 'Cameras'].each { |real| refute_includes name, real }
    end

    def test_firewall_shows_an_opposite_match_as_such
      except = policy('Except', to_ip: '10.0.0.1')
      except['destination']['match_opposite_ips'] = true

      assert_includes render(:firewall, routes(POLICIES => [except])), 'Internal not 10.0.0.1'
    end

    def test_firewall_json_follows_the_same_filter
      assert_equal %w[cbl nas], JSON.parse(render(:firewall, routes, json: true)).map { |p| p['_id'] }
      assert_equal 4, JSON.parse(render(:firewall, routes, json: true, all: true)).size
    end

    def test_firewall_refuses_a_ruleset_on_a_zone_controller
      assert_refused('--ruleset', :firewall, [], ruleset: 'WAN_IN')
    end

    def legacy_rule
      { 'name' => 'Old rule', 'enabled' => true, 'ruleset' => 'LAN_IN', 'rule_index' => 2000, 'action' => 'drop' }
    end

    def test_firewall_falls_back_to_the_legacy_rules
      [404, []].each do |answer|
        out = render(:firewall, routes(POLICIES => answer, LEGACY => [legacy_rule]))
        assert_includes out, 'Old rule'
        assert_includes out, 'LAN_IN'
      end

      extra = { POLICIES => 404, ZONES => 404, LEGACY => [legacy_rule] }
      assert_includes render(:firewall, routes(extra), ruleset: 'lan_in'), 'Old rule'
      assert_equal 1, JSON.parse(render(:firewall, routes(extra), json: true)).size
    end

    def test_an_empty_legacy_list_is_not_no_rules_when_policies_were_not_read
      [403, 404].each do |status|
        out = render(:firewall, routes(POLICIES => status))

        assert_includes out, 'unavailable'
        assert_includes out, "HTTP #{status}"
        refute_match(/no firewall rules/i, out)
      end
    end

    def test_json_stays_json_when_policies_were_not_read
      [[], [legacy_rule]].each do |legacy|
        shell    = cli_for(:firewall, routes(POLICIES => 403, LEGACY => legacy), { json: true })
        out, err = run_capturing(shell, :firewall, [])
        doc      = JSON.parse(out)

        assert_includes err, 'not permitted'
        assert_includes doc['unavailable'], 'not permitted'
        assert_equal legacy, doc['older_rules']
      end
    end

    def test_the_json_report_marks_leftover_rules_when_policies_were_not_read
      doc = JSON.parse(render(:report, routes(POLICIES => 403, LEGACY => [legacy_rule]), json: true))

      assert_includes doc['firewall']['unavailable'], 'not permitted'
      assert_equal [legacy_rule], doc['firewall']['older_rules']
    end

    # A zone-based firewall always has policies of its own, so none at all is
    # a gap in what was read.
    def test_zones_without_any_policy_are_not_no_rules
      out = render(:firewall, routes(POLICIES => []))
      assert_includes out, 'unavailable'
      refute_match(/no firewall rules/i, out)

      doc = JSON.parse(render(:firewall, routes(POLICIES => []), json: true))
      assert_includes doc['unavailable'], 'zones'
    end

    # --- anonymising without the names ------------------------------------------

    def test_anon_shows_nothing_when_it_cannot_tell_what_to_hide
      [{}, { json: true }].each do |options|
        shell            = cli_for(:firewall, routes(USERS => 403), { anon: true, **options })
        out, err, status = run_capturing(shell, :firewall, [])

        assert_equal 1, status
        assert_empty out
        assert_includes err, 'Cannot hide names'
        assert_includes err, '--anon'
      end
    end

    def test_an_anon_report_notes_the_section_and_goes_on
      shell = cli_for(:report, routes(USERS => 403), { anon: true })
      out,  = run_capturing(shell, :report, [])

      assert_includes out, 'Cannot hide names'
      refute_includes out, 'Cameras block LAN'
      assert_includes out, 'Port Forwards'

      # Only this section: the DHCP one reads the same list and ends a report.
      shell  = cli_for(:report, routes(USERS => 403), { anon: true, json: true })
      client = shell.send(:resolve_client)
      doc    = shell.send(:report_section_json) do
        shell.send(:show_firewall, client: client, anon: Anonymizer.new(true))
      end
      assert_match(/\ACannot hide names/, doc['unavailable'])
    end

    def test_anon_json_replaces_names_only_where_text_is_free
      odd = %w[tcp IPV4 IP BLOCK ALWAYS].each_with_index.map do |name, i|
        { '_id' => "o#{i}", 'mac' => "aa:bb:cc:dd:ee:2#{i}", 'name' => name }
      end
      one = policy('tcp for all', to_ip: '10.0.0.1', to_port: '80', protocol: 'tcp').merge('description' => 'BLOCK it')
      doc = JSON.parse(render(:firewall, routes(USERS => odd, POLICIES => [one]), json: true, anon: true)).first

      assert_equal %w[tcp IPV4 BLOCK], doc.values_at('protocol', 'ip_version', 'action')
      assert_equal 'IP', doc['destination']['matching_target']
      refute_includes doc['name'], 'tcp'
      refute_includes doc['description'], 'BLOCK'
      refute_equal ['10.0.0.1'], doc['destination']['ips']

      own = zones + [{ '_id' => 'z9', 'name' => 'internal', 'zone_key' => nil, 'default_zone' => false }]
      doc = JSON.parse(render(:zones, routes(ZONES => own), json: true, anon: true))
      assert_equal 'internal', doc.first['zone_key']
      refute_equal 'internal', doc.last['name']
    end

    # Names learnt for the policies are replaced there only. A later section
    # has fields of its own that happen to read like a client's name.
    def test_the_firewall_section_of_a_report_leaves_the_others_alone
      odd     = [{ '_id' => 'o1', 'mac' => 'aa:bb:cc:dd:ee:21', 'name' => 'tcp' }]
      forward = [{ 'name' => 'Web', 'enabled' => true, 'proto' => 'tcp_udp', 'fwd' => '192.168.1.9', 'dst_port' => '80' }]
      one     = policy('tcp to NAS', to_ip: '192.168.1.9')
      extra   = { USERS => odd, POLICIES => [one], 'rest/portforward' => forward }

      doc = JSON.parse(render(:report, routes(extra), json: true, anon: true))
      assert_equal 'tcp_udp', doc['port_forwards'].first['proto']
      refute_includes doc['firewall'].first['name'], 'tcp'
      assert_equal doc['firewall'].first['destination']['ips'], [doc['port_forwards'].first['fwd']]
      refute_equal '192.168.1.9', doc['port_forwards'].first['fwd']
    end

    def test_anon_hides_every_address_whatever_its_form
      forms = ['fd12:3456::9', 'fd12:3456::/64', '10.1.2.3', '10.1.2.0/24', '10.1.2.3-10.1.2.9', 'FD12::1-fd12::9', 'nas.home']
      one   = policy('Many')
      one['destination'].merge!('matching_target' => 'IP', 'ips' => forms)

      [{}, { json: true }].each do |options|
        out = render(:firewall, routes(POLICIES => [one]), anon: true, **options)
        %w[fd12 10.1.2. nas home].each { |real| refute_includes out.downcase, real }
      end
      assert_includes render(:firewall, routes(POLICIES => [one])), 'fd12:3456::/64'
    end

    def test_anon_replaces_names_in_older_rules_too
      extra = { POLICIES => 404, ZONES => 404, LEGACY => [legacy_rule.merge('name' => 'Work Laptop to CamNet')] }
      [{}, { json: true }].each do |options|
        out = render(:firewall, routes(extra), anon: true, **options)
        assert_includes out, 'LAN_IN'
        ['Work Laptop', 'CamNet'].each { |real| refute_includes out, real }

        out, _, status = run_capturing(cli_for(:firewall, routes(extra.merge(USERS => 403)), { anon: true, **options }), :firewall, [])
        assert_equal 1, status
        assert_empty out
      end
    end

    # A policy can be named after a zone, too.
    def test_anon_shows_nothing_when_the_zones_were_not_read
      [403, 500].each do |answer|
        out, err, status = run_capturing(cli_for(:firewall, routes(ZONES => answer), { anon: true }), :firewall, [])
        assert_equal 1, status
        assert_empty out
        assert_includes err, 'Cannot hide names'
      end
    end

    # --- answers that are errors ---------------------------------------------------

    def bad_answers
      [400, 500, FakeTransport.bare({ 'odd' => 1 }), FakeTransport.status(200, '<html>')]
    end

    def test_anon_reasons_do_not_name_the_controller
      down = ->(_) { raise CurlTransport::TransportError, 'curl failed (exit 7): curl: (7) Failed to connect to unifi.lan port 443' }
      runs = [[:firewall, { POLICIES => down }], [:firewall, { POLICIES => down, LEGACY => [legacy_rule] }], [:firewall, { ZONES => down }],
              [:firewall, { USERS => down }], [:zones, { POLICIES => down }], [:ports, { NETWORKS => down, 'stat/device' => [
                { '_id' => 'd', 'name' => 'S', 'port_table' => [{ 'port_idx' => 1 }] }
              ] }]]
      runs.product([{}, { json: true }]).each do |(command, extra), options|
        out, err, = run_capturing(cli_for(command, routes(extra), { anon: true, **options }), command, [])
        refute_includes out + err, 'unifi.lan', "#{command} #{extra.keys} #{options}"
        assert_includes out + err, 'exit 7' unless options[:json] && command != :firewall
      end
      assert_includes render(:firewall, routes(POLICIES => down)), 'unifi.lan'
    end

    def test_policies_that_fail_to_load_end_neither_the_view_nor_the_report
      bad_answers.each do |answer|
        out, _, status = run_capturing(cli_for(:firewall, routes(POLICIES => answer), {}), :firewall, [])
        assert_equal 0, status
        assert_includes out, 'Firewall policies: unavailable'

        assert_match(/\?/, render(:zones, routes(POLICIES => answer)))

        out, _, status = run_capturing(cli_for(:report, routes(POLICIES => answer), { json: true }), :report, [])
        assert_equal 0, status
        doc = JSON.parse(out)
        assert doc['firewall'].key?('unavailable')
        assert doc.key?('threats')
      end
    end

    def test_zones_that_fail_to_load_do_not_stop_the_policies
      out, _, status = run_capturing(cli_for(:firewall, routes(ZONES => 500), {}), :firewall, [])

      assert_equal 0, status
      assert_includes out, 'Cameras block LAN'
      assert_includes out, 'z-cam'
    end

    def test_writes_still_refuse_when_they_cannot_read
      [400, 500].each do |answer|
        [POLICIES, ZONES].each do |endpoint|
          extra = { endpoint => answer }
          assert_refused('error', :policy_create, ['X'], extra: extra, action: 'block', from: 'Cameras', to: 'Internal')
          assert_refused('error', :policy_set, ['Cameras block LAN'], extra: extra, log: false)
        end
        assert_refused('error', :zone_delete, ['Spare'], extra: { POLICIES => answer }, yes: true)
        assert_refused('error', :policy_delete, ['Cameras block LAN'], extra: { POLICIES => answer }, yes: true)
      end
    end

    def test_zone_delete_refuses_when_what_uses_the_zone_was_not_read
      odd = FakeTransport.bare({})
      [{ POLICIES => [] }, { POLICIES => [], LEGACY => [legacy_rule] }, { POLICIES => odd }, { NETWORKS => odd },
       { NETWORKS => [] }, { NETWORKS => 403 }].each do |extra|
        assert_refused('', :zone_delete, ['Spare'], extra: extra, yes: true)
      end
    end

    def test_zones_do_not_count_policies_that_cannot_be_all_there_are
      out = render(:zones, routes(POLICIES => []))

      assert_match(/Cameras.*\|\s+\?\s/, out)
      assert_includes out, 'Custom policies: unavailable'
    end

    def test_older_rules_come_with_a_warning_when_the_zones_were_not_read
      [401, 403, 500, FakeTransport.status(200, '<html>')].each do |answer|
        out = render(:firewall, routes(POLICIES => [], ZONES => answer, LEGACY => [legacy_rule]))
        assert_includes out, 'Old rule'
        assert_includes out, 'Zone policies were not read'
      end
      out = render(:firewall, routes(POLICIES => 404, ZONES => 404, LEGACY => [legacy_rule]))
      refute_includes out, 'not read'
    end

    def test_anon_hides_ipv6_in_names_and_older_rules
      text = { 'name' => 'To fd12::9', 'description' => 'was fd12::8' }
      one  = policy('x').merge(text)
      [{}, { json: true }].each do |options|
        refute_includes render(:firewall, routes(POLICIES => [one]), anon: true, **options), 'fd12'

        old = legacy_rule.merge(text, 'src_address_ipv6' => 'fd12::7/64', 'dst_address_ipv6' => 'fd12::6')
        out = render(:firewall, routes(POLICIES => 404, ZONES => 404, LEGACY => [old]), anon: true, **options)
        refute_includes out, 'fd12'
      end
    end

    def test_policy_set_says_when_the_ip_version_changes
      out, put = written(:policy_set, ['NAS for cameras'], to_ip: 'any')
      assert_equal 'BOTH', put.json_body['ip_version']
      assert_includes out, 'IP version: IPv4 and IPv6'

      out, = written(:policy_set, ['Cameras block LAN'], to_ip: '10.0.0.1')
      assert_includes out, 'IP version: IPv4'
      out, = written(:policy_set, ['Cameras block LAN'], log: false)
      refute_includes out, 'IP version'
    end

    # --- names that are only for show -------------------------------------------------

    def test_a_policy_is_changed_without_the_names_only_shown
      by_client = policies.map { |p| p['_id'] == 'cbl' ? FirewallPolicy.change(p, from_client: users[0]['mac']) : p }
      [403, 500].each do |answer|
        extra = { POLICIES => echo(by_client), USERS => answer }
        out, = written(:policy_set, ['Cameras block LAN'], extra: extra, to_ip: '10.0.0.1')
        assert_includes out, 'to: Internal 10.0.0.1'

        out, = written(:policy_set, ['Cameras block LAN'], extra: extra, from: 'Spare')
        assert_includes out, 'aa:bb:cc:dd:ee:01'
        assert_includes render(:firewall, routes(extra)), 'aa:bb:cc:dd:ee:01'

        written(:policy_delete, ['Cameras block LAN'], extra: extra.merge(ZONES => answer), yes: true)
      end
      # Finding the client that was named is not for show.
      out, requests, status = perform(:policy_set, routes(USERS => 500), args: ['Cameras block LAN'], from_client: 'laptop')
      assert_equal 1, status, out
      assert_empty writes(requests)
    end

    # --- limits beyond the usual columns ---------------------------------------------

    def limits(policy) = PolicyPresenter.new(zones: zones).facts(policy)['other limits']

    def test_every_other_limit_is_shown
      assert_equal 'none', limits(policy('Plain'))
      assert_equal 'none', limits(policy('Plain').merge('schedule' => nil, 'ip_version' => nil))
      assert_equal 'none', limits(policy('By address', to_ip: '10.0.0.1')), 'the address says IPv4 already'
      assert_equal 'IPv6 only', limits(policy('Six').merge('ip_version' => 'IPV6'))
      assert_equal 'IPsec only', limits(policy('Sec').merge('match_ip_sec' => true))
      assert_equal 'ICMP type echo request', limits(policy('Ping', protocol: 'icmp').merge('icmp_typename' => 'ECHO_REQUEST'))
      assert_equal 'ICMP type echo request',
                   limits(policy('Ping', protocol: 'icmpv6').merge('icmp_v6_typename' => 'ECHO_REQUEST'))
      assert_equal 'schedule: every day (times: see the UniFi UI)', limits(policy('Night').merge('schedule' => { 'mode' => 'EVERY_DAY' }))
      [{ 'days' => ['mon'] }, 'NIGHTS', { 'mode' => '' }].each do |odd|
        assert_equal 'schedule: of an unknown kind (see the UniFi UI)', limits(policy('Odd').merge('schedule' => odd))
      end

      except = policy('Except', to_ip: '10.0.0.1')
      except['destination']['match_opposite_ips'] = true
      assert_equal 'IPv4 only', limits(except), 'everything but one address is not a range of them'
    end

    def test_opposite_matches_are_shown_whatever_they_apply_to
      odd = policy('Odd')
      odd['destination'].merge!('port_matching_type' => 'OBJECT', 'match_opposite_ports' => true)
      assert_includes PolicyPresenter.new(zones: zones).facts(odd)['to'], 'not (port list)'
      assert_equal 'not tcp', PolicyPresenter.new(zones: zones).facts(odd.merge('protocol' => 'tcp', 'match_opposite_protocol' => true))['protocol']
    end

    def test_the_table_has_a_limits_column_only_when_one_is_limited
      refute_includes render(:firewall, routes), 'Other Limits'

      night = policies.last.merge('schedule' => { 'mode' => 'EVERY_DAY' })
      out   = render(:firewall, routes(POLICIES => policies.first(3) + [night]))
      assert_includes out, 'Other Limits'
      assert_includes out, 'schedule: every day'
    end

    # --- after the write ----------------------------------------------------------

    # Serves +list+ until something is written, and refuses from then on.
    def until_write(list, state)
      lambda do |req|
        state[:written] = true unless req.method == :get
        next FakeTransport.bare(req.json_body) unless req.method == :get

        state[:written] ? 500 : list
      end
    end

    # The policy exists by then: failing would say it does not.
    def test_a_read_that_fails_after_the_write_does_not_fail_the_command
      state = {}
      extra = { POLICIES => until_write(policies, state), USERS => until_write(users, state),
                NETWORKS => until_write(networks, state) }
      out, = written(:policy_create, ['X'], extra: extra, action: 'block', from: 'Internal', to: 'Cameras',
                                            from_client: 'laptop', states: 'all')
      assert_includes out, 'Work Laptop (aa:bb:cc:dd:ee:01)'
      assert_match(/Warning:.*replies/, out)

      state.clear
      out, = written(:policy_set, ['Cameras block LAN'], extra: extra, from_client: 'laptop', states: 'all')
      assert_includes out, 'Work Laptop (aa:bb:cc:dd:ee:01)'
      assert_match(/Warning:.*replies/, out)

      state.clear
      by_client = policies.map { |p| p['_id'] == 'cbl' ? FirewallPolicy.change(p, from_client: users[0]['mac']) : p }
      extra[POLICIES] = until_write(by_client, state)
      out, = written(:policy_delete, ['Cameras block LAN'], extra: extra, yes: true)
      assert_includes out, 'Deleted policy'
    end

    # --- order after a change of zones --------------------------------------------

    def moving(index_after)
      rival = policy('Spare block', id: 'riv', from: 'z-old', index: 10_005)
      mover = policy('Mover', id: 'mov', action: 'allow', index: 10_900)
      moved = nil
      lambda do |req|
        if req.method == :put
          moved = req.json_body
          next FakeTransport.bare(moved)
        end
        next [rival, mover] if moved.nil?

        index_after ? [rival, moved.merge('index' => index_after)] : 500
      end
    end

    def test_a_policy_moved_to_other_zones_is_judged_by_its_new_index
      { 10_001 => nil, 10_006 => /Warning: 'Spare block'.*comes first/, 10_005 => /order is not certain/,
        nil => /order is not certain/ }.each do |index, expected|
        out, = written(:policy_set, ['Mover'], extra: { POLICIES => moving(index) }, from: 'Spare')

        expected ? assert_match(expected, out) : refute_match(/Spare block/, out)
      end
    end

    # No policies and no zones to have them: the older list is the firewall.
    def test_an_older_controller_with_no_rules_has_no_rules
      extra = { POLICIES => 404, ZONES => 404 }

      assert_includes render(:firewall, routes(extra)), 'No firewall rules found'
      assert_equal [], JSON.parse(render(:firewall, routes(extra), json: true))
    end

    def test_a_filter_that_matches_no_legacy_rule_is_not_an_unread_list
      out = render(:firewall, routes(POLICIES => 404, LEGACY => [legacy_rule]), ruleset: 'WAN_IN')

      assert_includes out, 'No firewall rules match'
    end

    def test_the_json_report_carries_policies_or_why_they_were_not_read
      doc = JSON.parse(render(:report, routes, json: true))
      assert_equal %w[cbl nas], doc['firewall'].map { |p| p['_id'] }

      doc = JSON.parse(render(:report, routes(POLICIES => 403), json: true))
      assert_includes doc['firewall']['unavailable'], 'not permitted'
    end

    def test_the_text_report_shows_policies
      assert_includes render(:report, routes), 'Cameras block LAN'
    end

    # --- policy-create ------------------------------------------------------------

    def test_policy_create_posts_a_whole_record
      out, post = written(:policy_create, ['Block NAS'], action: 'block', from: 'Cameras', to: 'internal',
                                                         to_ip: '192.168.1.9', to_port: '445', protocol: 'tcp', log: true)

      assert_equal :post, post.method
      assert post.path.end_with?('/firewall-policies')
      assert_equal FirewallPolicy.build(name: 'Block NAS', action: 'block', from_zone: 'z-cam', to_zone: 'z-int',
                                        to_ip: '192.168.1.9', to_port: '445', protocol: 'tcp', log: true), post.json_body
      assert_includes out, "Created policy 'Block NAS'"
      assert_includes out, 'Internal 192.168.1.9 port 445'
      refute_includes out, 'Warning'
    end

    def test_policy_create_takes_a_client_by_name_and_can_start_disabled
      _, post = written(:policy_create, ['Laptop'], action: 'allow', from: 'Internal', to: 'Cameras',
                                                    from_client: 'laptop', disabled: true)

      assert_equal ['aa:bb:cc:dd:ee:01'], post.json_body['source']['client_macs']
      assert_equal false, post.json_body['enabled']
    end

    def test_policy_output_shows_which_client_was_meant
      out, = written(:policy_create, ['Laptop'], action: 'allow', from: 'Internal', to: 'Cameras', from_client: 'laptop')
      assert_includes out, 'Work Laptop (aa:bb:cc:dd:ee:01)'

      out, = written(:policy_set, ['Cameras block LAN'], from_client: 'laptop')
      assert_includes out, 'Work Laptop (aa:bb:cc:dd:ee:01)'
    end

    def test_a_client_name_or_zone_name_that_is_shared_is_refused
      twins = users + [{ '_id' => 'u2', 'mac' => 'aa:bb:cc:dd:ee:02', 'hostname' => 'work laptop' }]
      base  = { action: 'block', from: 'Cameras', to: 'Internal' }
      out   = assert_refused('aa:bb:cc:dd:ee:02', :policy_create, ['X'], extra: { USERS => twins }, **base,
                                                                         from_client: 'Work Laptop')
      assert_includes out, 'aa:bb:cc:dd:ee:01'

      list = zones + [zones[2].merge('_id' => 'z-cam2')]
      assert_refused('z-cam2', :policy_create, ['X'], extra: { ZONES => list }, **base)
      assert_refused('z-cam2', :policy_create, ['X'], extra: { ZONES => list }, **base, from: 'Internal', to: 'cameras')
    end

    def test_policy_create_warns_when_an_earlier_policy_shadows_it
      out, = written(:policy_create, ['Cams to NAS'], action: 'allow', from: 'Cameras', to: 'Internal')

      assert_match(/Warning:.*'Cameras block LAN'/, out)
      assert_includes out, 'never'
    end

    def test_policy_create_warns_about_a_block_on_every_state
      out, post = written(:policy_create, ['Hard'], action: 'block', from: 'Cameras', to: 'External', states: 'all')

      assert_equal 'ALL', post.json_body['connection_state_type']
      assert_match(/Warning:.*replies/, out)
    end

    def test_policy_create_mentions_the_return_policy_only_for_an_allow_that_has_one
      out, = written(:policy_create, ['A'], action: 'allow', from: 'Internal', to: 'Cameras')
      assert_includes out, '(Return)'

      out, = written(:policy_create, ['A'], action: 'allow', from: 'Internal', to: 'Cameras', return_traffic: false)
      refute_includes out, '(Return)'
    end

    def test_policy_create_refusals
      base = { action: 'block', from: 'Cameras', to: 'Internal' }

      assert_refused('already', :policy_create, ['cameras BLOCK lan'], **base)
      assert_refused('No firewall zone', :policy_create, ['X'], **base, from: 'Nope')
      assert_refused('No client', :policy_create, ['X'], **base, from_client: 'nobody')
      assert_refused('tcp', :policy_create, ['X'], **base, to_port: '80')
      assert_refused('return traffic', :policy_create, ['X'], **base, return_traffic: true)
      assert_refused('unavailable', :policy_create, ['X'], extra: { POLICIES => 403 }, **base)
      assert_refused('unavailable', :policy_create, ['X'], extra: { ZONES => 404 }, **base)
    end

    # --- policy-set ---------------------------------------------------------------

    def test_policy_set_sends_the_whole_record_with_the_change
      out, put = written(:policy_set, ['Cameras block LAN'], log: false, rename: 'Cams out')

      assert_equal :put, put.method
      assert put.path.end_with?('/firewall-policies/cbl')
      assert_equal policies.last.merge('logging' => false, 'name' => 'Cams out'), put.json_body
      assert_includes out, "Updated policy 'Cameras block LAN'"
      assert_includes out, 'logging: no'
      refute_includes out, 'protocol:'
    end

    def test_policy_set_changes_the_action_and_what_goes_with_it
      out, put = written(:policy_set, ['Cameras block LAN'], action: 'allow')

      assert_equal ['ALLOW', 'ALL', [], true],
                   put.json_body.values_at('action', 'connection_state_type', 'connection_states', 'create_allow_respond')
      assert_includes out, 'return traffic: yes'
    end

    def test_policy_set_warns_when_the_result_is_shadowed
      out, = written(:policy_set, ['NAS for cameras'], enabled: true)

      assert_match(/Warning:.*'Cameras block LAN'/, out)
    end

    def test_policy_set_refusals
      assert_refused('Nothing to change', :policy_set, ['Cameras block LAN'])
      assert_refused('predefined', :policy_set, ['Allow All Traffic'], log: true)
      assert_refused('already', :policy_set, ['Cameras block LAN'], rename: 'nas for cameras')
      assert_refused('No policy', :policy_set, ['Nope'], log: true)
      assert_refused('No policy', :policy_set, [''], log: true)
      assert_refused('multiple', :policy_set, ['cameras'], log: true)
    end

    def test_policy_set_leaves_an_unchanged_policy_alone
      out, requests, status = perform(:policy_set, routes, args: ['Cameras block LAN'], log: true)

      assert_equal 0, status
      assert_empty writes(requests)
      assert_includes out, 'already'
    end

    def test_two_policies_of_one_name_are_not_guessed_between
      twins = [policy('Twin', id: 'a'), policy('Twin', id: 'b', index: 10_001)]

      assert_refused('2 policies are named', :policy_set, ['Twin'], extra: { POLICIES => twins }, log: true)
      out = assert_refused('2 policies are named', :policy_delete, ['twin'], extra: { POLICIES => twins }, yes: true)
      assert_includes out, 'Cameras -> Internal'

      _, delete = written(:policy_delete, ['b'], extra: { POLICIES => echo(twins) }, yes: true)
      assert delete.path.end_with?('/firewall-policies/b')
    end

    def test_an_id_of_a_predefined_policy_or_built_in_zone_is_refused_too
      assert_refused('predefined', :policy_delete, ['ret'], yes: true)
      assert_refused('built-in', :zone_delete, ['z-int'], yes: true)
    end

    # The full name of a predefined policy is not a fragment of a custom one.
    def test_a_predefined_name_is_never_read_as_part_of_a_custom_one
      list = policies + [policy('Allow All Traffic to NAS', id: 'x')]

      assert_refused('predefined', :policy_delete, ['Allow All Traffic'], extra: { POLICIES => list }, yes: true)
    end

    def test_a_policy_that_does_not_say_it_is_custom_is_not_touched
      odd = policy('Odd').reject { |key, _| key == 'predefined' }

      assert_refused('predefined', :policy_delete, ['Odd'], extra: { POLICIES => [odd] }, yes: true)
    end

    # --- policy-delete --------------------------------------------------------------

    def test_policy_delete_deletes_a_custom_policy
      out, delete = written(:policy_delete, ['nas for'], yes: true)

      assert_equal :delete, delete.method
      assert delete.path.end_with?('/firewall-policies/nas')
      assert_includes out, "Deleted policy 'NAS for cameras'"
    end

    def test_policy_delete_refusals
      assert_refused('predefined', :policy_delete, ['Allow Return Traffic'], yes: true)
      $stdin.stub(:tty?, false) { assert_refused('--yes', :policy_delete, ['Cameras block LAN']) }
    end
  end
end
