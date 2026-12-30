require_relative '../test_helper'

module UiManage
  module Audit
    class SecurityChecksTest < TestCase
      def settings_section(key, fields = {}) = [{ 'key' => key }.merge(fields)]

      def wlan(**overrides)
        { 'name' => 'Home', 'enabled' => true, 'security' => 'wpapsk', 'wpa_mode' => 'wpa2',
          'wpa_enc' => 'ccmp', 'pmf_mode' => 'required',
          'x_passphrase' => 'a-long-enough-passphrase' }.merge(overrides)
      end

      def forward(**overrides)
        { 'name' => 'Web', 'enabled' => true, 'src' => '203.0.113.5',
          'dst_port' => '8080', 'fwd' => '10.0.0.5', 'fwd_port' => '8080' }.merge(overrides)
      end

      def rule(**overrides)
        { 'name' => 'Rule', 'enabled' => true, 'action' => 'drop', 'ruleset' => 'LAN_IN',
          'logging' => true }.merge(overrides)
      end

      # --- wlan_pmf ----------------------------------------------------------

      def test_pmf_disabled_is_reported
        report = audit_report(:wlan_pmf, { 'wlanconf' => [wlan('pmf_mode' => 'disabled')] })

        assert_equal :medium, report.worst_severity
        assert_includes report.findings.first.message, 'deauthentication'
      end

      def test_pmf_optional_or_required_passes
        %w[optional required].each do |mode|
          assert audit_report(:wlan_pmf, { 'wlanconf' => [wlan('pmf_mode' => mode)] }).clean?
        end
      end

      # An open network has no management frame protection to turn on, and is
      # already reported by wlan_encryption.
      def test_an_open_network_is_not_also_reported_for_pmf
        report = audit_report(:wlan_pmf,
                              { 'wlanconf' => [wlan('security' => 'open', 'pmf_mode' => 'disabled')] })

        assert report.clean?
      end

      # --- wlan_guest_network ------------------------------------------------

      def test_a_guest_ssid_on_a_corporate_network_is_reported
        report = audit_report(:wlan_guest_network,
                              'wlanconf'    => [wlan('is_guest' => true, 'networkconf_id' => 'n1')],
                              'networkconf' => [{ '_id' => 'n1', 'name' => 'LAN', 'purpose' => 'corporate' }])

        assert_equal :high, report.worst_severity
        assert_includes report.findings.first.message, 'not isolated'
      end

      def test_a_guest_ssid_on_a_guest_network_passes
        report = audit_report(:wlan_guest_network,
                              'wlanconf'    => [wlan('is_guest' => true, 'networkconf_id' => 'n1')],
                              'networkconf' => [{ '_id' => 'n1', 'name' => 'Guest', 'purpose' => 'guest' }])

        assert report.clean?
      end

def test_a_guest_ssid_on_a_hotspot_zone_network_passes
  report = audit_report(:wlan_guest_network,
                        "wlanconf"      => [wlan("is_guest" => true, "networkconf_id" => "n1")],
                        "networkconf"   => [{ "_id" => "n1", "name" => "Guest", "purpose" => "corporate" }],
                        "firewall/zone" => [{ "name" => "Hotspot", "zone_key" => "hotspot", "network_ids" => ["n1"] }])

  assert_empty report.findings
end

def test_a_guest_ssid_on_an_internal_zone_network_is_reported_with_the_zone
  report = audit_report(:wlan_guest_network,
                        "wlanconf"      => [wlan("is_guest" => true, "networkconf_id" => "n1")],
                        "networkconf"   => [{ "_id" => "n1", "name" => "LAN", "purpose" => "corporate" }],
                        "firewall/zone" => [{ "name" => "Internal", "zone_key" => "internal", "network_ids" => ["n1"] }])

  assert_equal 1, report.findings.size
  assert_equal "Internal", report.findings.first.evidence["zone"]
end

      def test_a_non_guest_ssid_is_not_judged
        report = audit_report(:wlan_guest_network,
                              'wlanconf'    => [wlan('networkconf_id' => 'n1')],
                              'networkconf' => [{ '_id' => 'n1', 'name' => 'LAN', 'purpose' => 'corporate' }])

        assert report.clean?
      end

      # --- rogue_ap_impersonation --------------------------------------------

      def test_a_neighbour_broadcasting_our_ssid_is_critical
        report = audit_report(:rogue_ap_impersonation,
                              'rogueap'  => [{ 'essid' => 'Home', 'bssid' => 'aa:bb:cc:00:00:01', 'signal' => -40 }],
                              'wlanconf' => [wlan('name' => 'Home')])

        assert_equal :critical, report.worst_severity
        assert_includes report.findings.first.message, '-40 dBm'
      end

      def test_an_unrelated_neighbour_passes
        report = audit_report(:rogue_ap_impersonation,
                              'rogueap'  => [{ 'essid' => 'Cafe', 'bssid' => 'aa:bb:cc:00:00:01' }],
                              'wlanconf' => [wlan('name' => 'Home')])

        assert report.clean?
      end

      # A hidden neighbour reports a blank ESSID; that is not a match for
      # every SSID we run.
      def test_a_hidden_neighbour_is_not_treated_as_a_match
        report = audit_report(:rogue_ap_impersonation,
                              'rogueap'  => [{ 'essid' => '', 'bssid' => 'aa:bb:cc:00:00:01' }],
                              'wlanconf' => [wlan('name' => 'Home')])

        assert report.clean?
      end

      def test_the_check_skips_when_the_wlan_list_cannot_be_read
        report = audit_report(:rogue_ap_impersonation,
                              'rogueap'  => [{ 'essid' => 'Home', 'bssid' => 'aa:bb:cc:00:00:01' }],
                              'wlanconf' => 403)

        assert_equal 1, report.skipped.size
        assert_empty report.passed
      end

      # --- port_forward_sensitive --------------------------------------------

      def test_a_forward_exposing_ssh_is_critical
        report = audit_report(:port_forward_sensitive,
                              { 'portforward' => [forward('name' => 'SSH', 'dst_port' => '22', 'fwd_port' => '22')] })

        assert_equal :critical, report.worst_severity
        assert_includes report.findings.first.message, '22'
      end

      def test_a_port_range_covering_a_sensitive_port_is_caught
        report = audit_report(:port_forward_sensitive,
                              { 'portforward' => [forward('dst_port' => '20-30', 'fwd_port' => '20-30')] })

        refute report.clean?
        assert_includes report.findings.first.evidence['ports'], 22
      end

      def test_an_ordinary_forward_passes
        assert audit_report(:port_forward_sensitive, { 'portforward' => [forward] }).clean?
      end

      def test_a_disabled_forward_is_not_reported
        report = audit_report(:port_forward_sensitive,
                              { 'portforward' => [forward('dst_port' => '22', 'enabled' => false)] })

        assert report.clean?
      end

      def test_which_ports_count_as_sensitive_is_configurable
        routes   = { 'portforward' => [forward('dst_port' => '8080', 'fwd_port' => '8080')] }
        settings = Settings.new(path: nil, thresholds: { 'sensitive_ports' => [8080] })

        assert audit_report(:port_forward_sensitive, routes).clean?
        refute audit_report(:port_forward_sensitive, routes, settings: settings).clean?
      end

      # --- port_forward_open_source ------------------------------------------

      def test_a_forward_from_any_source_is_reported
        ['', 'any', '0.0.0.0/0'].each do |src|
          report = audit_report(:port_forward_open_source, { 'portforward' => [forward('src' => src)] })

          refute report.clean?, "#{src.inspect} should count as any source"
        end
      end

      def test_a_forward_with_a_named_source_passes
        assert audit_report(:port_forward_open_source, { 'portforward' => [forward] }).clean?
      end

      # --- upnp / ssh / snmp / ips / auto-update ------------------------------

      def test_upnp_enabled_is_reported
        report = audit_report(:upnp_enabled, { 'get/setting' => settings_section('usg', 'upnp_enabled' => true) })

        assert_equal :high, report.worst_severity
      end

      def test_upnp_disabled_passes
        report = audit_report(:upnp_enabled, { 'get/setting' => settings_section('usg', 'upnp_enabled' => false) })

        assert report.clean?
      end

      # The failure this guards against: a field the controller never sent
      # reads as nil, and nil looks like "disabled".
      def test_a_setting_the_controller_does_not_report_skips_rather_than_passing
        report = audit_report(:upnp_enabled, { 'get/setting' => settings_section('usg') })

        assert_equal 1, report.skipped.size
        assert_empty report.passed
        assert_includes report.skipped.first.reason, 'upnp_enabled'
      end

      def test_a_missing_settings_section_skips_rather_than_passing
        report = audit_report(:upnp_enabled, { 'get/setting' => settings_section('mgmt') })

        assert_equal 1, report.skipped.size
        assert_includes report.skipped.first.reason, "'usg'"
      end

      def test_ssh_with_a_shared_password_outranks_ssh_with_keys
        with_password = audit_report(:device_ssh,
                                     { 'get/setting' => settings_section('mgmt', 'x_ssh_enabled' => true) })
        with_keys     = audit_report(:device_ssh,
                                     { 'get/setting' => settings_section('mgmt', 'x_ssh_enabled' => true,
                                                                                 'x_ssh_keys' => [{ 'name' => 'k' }]) })

        assert_equal :high,   with_password.worst_severity
        assert_equal :medium, with_keys.worst_severity
      end

      def test_ssh_disabled_passes
        report = audit_report(:device_ssh, { 'get/setting' => settings_section('mgmt', 'x_ssh_enabled' => false) })

        assert report.clean?
      end

      def test_snmp_v1_is_reported_and_a_default_community_adds_a_finding
        report = audit_report(:snmp_insecure,
                              { 'get/setting' => settings_section('snmp', 'enabled' => true,
                                                                          'community' => 'public') })

        assert_equal 2, report.findings.size
        assert report.findings.any? { |f| f.subject == 'community string' }
      end

      # The community string is a credential; the finding names the fact, not
      # the value.
      def test_the_snmp_community_string_is_never_printed
        report = audit_report(:snmp_insecure,
                              { 'get/setting' => settings_section('snmp', 'enabled' => true,
                                                                          'community' => 'sup3rs3cret') })

        report.findings.each do |finding|
          refute_includes finding.message, 'sup3rs3cret'
          refute_includes finding.evidence.to_s, 'sup3rs3cret'
        end
      end

      def test_ips_disabled_outranks_ips_in_detect_only_mode
        off    = audit_report(:ips_disabled, { 'get/setting' => settings_section('ips', 'ips_mode' => 'disabled') })
        detect = audit_report(:ips_disabled, { 'get/setting' => settings_section('ips', 'ips_mode' => 'detect') })
        block  = audit_report(:ips_disabled, { 'get/setting' => settings_section('ips', 'ips_mode' => 'detect_and_block') })

        assert_equal :high,   off.worst_severity
        assert_equal :medium, detect.worst_severity
        assert block.clean?
      end

      def test_an_unrecognised_ips_mode_skips_rather_than_guessing
        report = audit_report(:ips_disabled, { 'get/setting' => settings_section('ips', 'ips_mode' => 'somethingnew') })

        assert_equal 1, report.skipped.size
      end

      def test_auto_updates_disabled_is_reported
        report = audit_report(:auto_firmware_updates,
                              { 'get/setting' => settings_section('auto_upgrade', 'enabled' => false) })

        assert_equal :medium, report.worst_severity
      end

      # --- firewall ----------------------------------------------------------

      def test_an_any_any_accept_from_the_wan_is_critical
        report = audit_report(:firewall_permissive_rule,
                              { 'firewallrule' => [rule('action' => 'accept', 'ruleset' => 'WAN_IN')] })

        assert_equal :critical, report.worst_severity
      end

      def test_an_any_any_accept_between_internal_networks_is_high
        report = audit_report(:firewall_permissive_rule,
                              { 'firewallrule' => [rule('action' => 'accept', 'ruleset' => 'LAN_IN')] })

        assert_equal :high, report.worst_severity
      end

      def test_a_rule_restricted_by_address_or_group_passes
        by_address = audit_report(:firewall_permissive_rule,
                                  { 'firewallrule' => [rule('action' => 'accept', 'src_address' => '10.0.0.0/8')] })
        by_group   = audit_report(:firewall_permissive_rule,
                                  { 'firewallrule' => [rule('action' => 'accept',
                                                            'src_firewallgroup_ids' => ['g1'])] })

        assert by_address.clean?
        assert by_group.clean?
      end

      def test_a_drop_rule_is_not_a_permissive_rule
        assert audit_report(:firewall_permissive_rule, { 'firewallrule' => [rule] }).clean?
      end

      # One finding for the whole set rather than one per rule, which would
      # bury everything else on a site that never turned logging on.
      def test_unlogged_blocking_rules_produce_a_single_finding
        rules  = 5.times.map { |i| rule('name' => "Block #{i}", 'logging' => false) }
        report = audit_report(:firewall_rule_logging, { 'firewallrule' => rules })

        assert_equal 1, report.findings.size
        assert_equal 5, report.findings.first.evidence['count']
      end

      def test_logged_blocking_rules_pass
        assert audit_report(:firewall_rule_logging, { 'firewallrule' => [rule] }).clean?
      end

      def test_an_unreferenced_firewall_group_is_reported
        report = audit_report(:firewall_unused_group,
                              'firewallgroup' => [{ '_id' => 'g1', 'name' => 'Orphan', 'group_members' => [] }],
                              'firewallrule'  => [rule])

        assert_equal :info, report.worst_severity
        assert_equal 'Orphan', report.findings.first.subject
      end

      def test_a_referenced_firewall_group_passes
        report = audit_report(:firewall_unused_group,
                              'firewallgroup' => [{ '_id' => 'g1', 'name' => 'Used' }],
                              'firewallrule'  => [rule('dst_firewallgroup_ids' => ['g1'])])

        assert report.clean?
      end

      # --- firewall, on a zone-based controller --------------------------------

      ZONE_LIST = [{ '_id' => 'int', 'name' => 'Internal', 'zone_key' => 'internal', 'default_zone' => true },
                   { '_id' => 'cam', 'name' => 'Cameras', 'zone_key' => nil, 'default_zone' => false },
                   { '_id' => 'ext', 'name' => 'External', 'zone_key' => 'external', 'default_zone' => true }].freeze

      def policy(from: 'cam', to: 'int', action: 'allow', predefined: false, **settings)
        FirewallPolicy.build(name: 'Policy', action: action, from_zone: from, to_zone: to, **settings)
                      .merge('_id' => 'p', 'index' => 10_000, 'predefined' => predefined)
      end

      def zone_report(id, policies, extra = {})
        audit_report(id, { 'firewall-policies' => policies, 'firewall/zone' => ZONE_LIST }.merge(extra))
      end

      def test_an_any_any_allow_policy_is_reported
        report = zone_report(:firewall_permissive_rule, [policy])
        assert_equal :high, report.worst_severity
        assert_includes report.findings.first.message, 'Cameras to Internal'

        assert_equal :critical, zone_report(:firewall_permissive_rule, [policy(from: 'ext')]).worst_severity
      end

      def test_a_narrowed_disabled_predefined_or_reply_only_policy_is_not_permissive
        replies = policy.merge('connection_state_type' => 'RESPOND_ONLY')
        [policy(to_ip: '10.0.0.1'), policy(to_port: '443', protocol: 'tcp'), policy(enabled: false),
         policy(from_client: 'aa:bb:cc:dd:ee:ff'), policy(predefined: true), policy(action: 'block'), replies].each do |p|
          assert_equal 1, zone_report(:firewall_permissive_rule, [p]).passed.size
        end
      end

      def test_an_unlogged_block_policy_is_reported_unless_it_is_unifi_s_own
        report = zone_report(:firewall_rule_logging, [policy(action: 'block'), policy(action: 'block', predefined: true)])
        assert_equal 1, report.findings.first.evidence['count']

        assert_equal 1, zone_report(:firewall_rule_logging, [policy(action: 'block', log: true)]).passed.size
        assert_equal 1, zone_report(:firewall_rule_logging, [policy(action: 'block', predefined: true)]).passed.size
      end

      # The legacy list is empty on a zone-based controller whatever its
      # firewall does, so an empty one proves nothing by itself.
      def test_firewall_checks_skip_when_policies_cannot_be_read
        %i[firewall_permissive_rule firewall_rule_logging firewall_unused_group].each do |id|
          [403, 404].each do |status|
            report = zone_report(id, status, 'firewallgroup' => [{ '_id' => 'g1', 'name' => 'G' }])

            assert_equal 1, report.skipped.size, "#{id} with HTTP #{status}"
            assert_empty report.passed
          end
        end
      end

      # Refused is not the same as absent: rules left over from before the
      # move to zones say nothing about the policies in force.
      def test_leftover_legacy_rules_do_not_stand_in_for_refused_policies
        report = zone_report(:firewall_rule_logging, 403, 'firewallrule' => [rule])

        assert_equal 1, report.skipped.size
        assert_includes report.skipped.first.reason, 'not permitted'
      end

      def test_an_older_controller_is_still_judged_by_its_legacy_rules
        open_rule = rule('action' => 'accept', 'ruleset' => 'WAN_IN')
        old       = { 'firewall-policies' => 404, 'firewall/zone' => 404 }

        assert_equal :critical,
                     audit_report(:firewall_permissive_rule, old.merge('firewallrule' => [open_rule])).worst_severity
        assert_equal 1, audit_report(:firewall_permissive_rule, old.merge('firewallrule' => [rule])).passed.size
      end

      # Neither endpoint exists: the older lists are the whole firewall, and
      # an empty one is an answer.
      def test_an_older_controller_with_no_rules_is_judged_not_skipped
        old    = { 'firewall-policies' => 404, 'firewall/zone' => 404 }
        groups = { 'firewallgroup' => [{ '_id' => 'g1', 'name' => 'G' }] }

        %i[firewall_permissive_rule firewall_rule_logging].each do |id|
          assert_equal 1, audit_report(id, old).passed.size, id
        end
        assert_equal 1, audit_report(:firewall_unused_group, old.merge(groups)).findings.size
      end

      def test_missing_policies_are_not_explained_by_zones_that_were_refused
        refused = { 'firewall-policies' => 404, 'firewall/zone' => 403 }

        assert_equal 1, audit_report(:firewall_rule_logging, refused).skipped.size
      end

      # Zones in use mean leftover rules are not what the gateway follows.
      def test_leftover_rules_are_not_judged_where_zones_exist
        assert_equal 1, zone_report(:firewall_rule_logging, 404, 'firewallrule' => [rule]).skipped.size
      end

      def test_a_policy_that_only_looks_narrowed_is_permissive
        spread = { to_ip: '0.0.0.0/1,128.0.0.0/1' }
        except = policy(to_ip: '10.0.0.1')
        except['destination']['match_opposite_ips'] = true

        [policy(**spread), except, policy(to_port: '1-65535', protocol: 'tcp')].each do |wide|
          assert_equal :high, zone_report(:firewall_permissive_rule, [wide]).worst_severity
        end
        assert_includes zone_report(:firewall_permissive_rule, [except]).findings.first.message, 'with exceptions'
      end

      def test_a_specific_icmp_type_or_ipsec_match_is_a_limit
        [policy(protocol: 'icmp').merge('icmp_typename' => 'ECHO_REQUEST'),
         policy(protocol: 'icmpv6').merge('icmp_v6_typename' => 'ECHO_REQUEST'),
         policy.merge('match_ip_sec' => true)].each do |limited|
          assert_equal 1, zone_report(:firewall_permissive_rule, [limited]).passed.size
        end

        # A type left behind by another protocol limits nothing.
        stale = policy(protocol: 'tcp').merge('icmp_typename' => 'ECHO_REQUEST')
        assert_equal 1, zone_report(:firewall_permissive_rule, [stale]).findings.size
      end

      def test_zones_with_neither_policies_nor_rules_are_skipped
        groups = { 'firewallgroup' => [{ '_id' => 'g1', 'name' => 'G' }] }
        %i[firewall_permissive_rule firewall_rule_logging firewall_unused_group].each do |id|
          assert_equal 1, zone_report(id, [], groups).skipped.size, id
        end

        # Rules without policies are a controller not yet moved to zones.
        built_in = { 'firewall/zone' => ZONE_LIST.select { |z| z['default_zone'] } }
        assert_equal 1, zone_report(:firewall_rule_logging, [], built_in.merge('firewallrule' => [rule])).passed.size
      end

      def test_policies_that_fail_to_load_are_skipped_with_the_reason
        open_rule = rule('action' => 'accept', 'ruleset' => 'WAN_IN')
        [400, 500].each do |answer|
          %i[firewall_permissive_rule firewall_rule_logging].each do |id|
            report = zone_report(id, answer, 'firewallrule' => [open_rule])
            assert_equal 1, report.skipped.size
            assert_includes report.skipped.first.reason, "HTTP #{answer}"
          end
        end

        # Zones only name the ends: the policy is still judged.
        assert_equal 1, zone_report(:firewall_permissive_rule, [policy], 'firewall/zone' => 500).findings.size
      end

      def test_a_reply_that_is_no_list_is_never_a_pass
        old = { 'firewall-policies' => 404, 'firewall/zone' => 404 }
        [FakeTransport.bare({}), 403].each do |answer|
          %i[firewall_permissive_rule firewall_rule_logging firewall_unused_group].each do |id|
            assert_equal 1, audit_report(id, old.merge('firewallrule' => answer, 'firewallgroup' => answer)).skipped.size, id
          end
          assert_equal 1, audit_report(:wlan_encryption, 'wlanconf' => answer).skipped.size
        end
      end

      # With no policies and zones that were not read, one older rule does not
      # make this an older controller.
      def test_leftover_rules_are_not_judged_when_the_zones_were_not_read
        [401, 403, 500, FakeTransport.status(200, '<html>'), FakeTransport.bare({})].each do |answer|
          extra = { 'firewallrule' => [rule], 'firewall/zone' => answer }
          %i[firewall_permissive_rule firewall_rule_logging].each do |id|
            assert_equal 1, zone_report(id, [], extra).skipped.size
          end
        end
        assert_equal 1, zone_report(:firewall_rule_logging, [], 'firewallrule' => [rule], 'firewall/zone' => 404).passed.size
      end

      def test_policies_are_judged_without_the_older_rules
        report = zone_report(:firewall_permissive_rule, [policy], 'firewallrule' => 403)
        assert_equal 1, report.findings.size
        assert_equal 1, zone_report(:firewall_rule_logging, [policy(action: 'block')], 'firewallrule' => 403).findings.size
      end

      def test_anon_hides_custom_zone_and_policy_names_in_their_own_finding_only
        own    = [{ '_id' => 'cam', 'name' => 'port', 'default_zone' => false }, ZONE_LIST[0]]
        report = zone_report(:firewall_permissive_rule, [policy], 'firewall/zone' => own)
        other  = Finding.new(check_id: :x, severity: :low, message: 'A port is open', evidence: { 'port' => 'port' })
        both   = Report.new(results: report.results + [Result.fail(Registry.find(:wlan_encryption), [other])], suppressed: 0)

        Renderer::FORMATS.each do |format|
          out = Renderer.render(both, format: format, anon: Anonymizer.new(true))
          refute_includes out, 'from port'
          assert_includes out, 'to Internal'
          assert_includes out, 'A port is open'
        end
        found, untouched = JSON.parse(Renderer.render(both, format: 'json', anon: Anonymizer.new(true)))['findings']
        assert_match(/\AName-\d+\z/, found['evidence']['from'])
        assert_includes found['message'], "from #{found['evidence']['from']} to Internal"
        assert_equal 'Internal', found['evidence']['to']
        assert_equal({ 'port' => 'port' }, untouched['evidence'])

        logging = zone_report(:firewall_rule_logging, [policy(action: 'block').merge('name' => 'Block Bob')])
        refute_includes Renderer.render(logging, format: 'json', anon: Anonymizer.new(true)), 'Bob'
        assert_includes Renderer.render(logging, format: 'json'), 'Block Bob'
      end

      # A zone somebody made means the move to zones has happened.
      def test_leftover_rules_are_not_judged_beside_a_custom_zone
        assert_equal 1, zone_report(:firewall_rule_logging, [], 'firewallrule' => [rule]).skipped.size
      end

      def test_the_permissive_finding_names_a_limited_protocol
        message = ->(p) { zone_report(:firewall_permissive_rule, [p]).findings.first.message }

        assert_includes message[policy], 'allows anything from'
        assert_includes message[policy(protocol: 'icmp')], 'allows all icmp traffic from'
        assert_includes message[policy(protocol: 'tcp').merge('match_opposite_protocol' => true)],
                        'allows everything but tcp traffic from'
      end

      def test_unused_groups_are_not_judged_on_a_zone_controller
        report = zone_report(:firewall_unused_group, [policy], 'firewallgroup' => [{ '_id' => 'g1', 'name' => 'G' }])

        assert_equal 1, report.skipped.size
        assert_empty report.findings
      end

      def test_no_groups_at_all_is_a_pass_whatever_the_policies
        assert_equal 1, zone_report(:firewall_unused_group, [policy]).passed.size
      end

      # --- admins ------------------------------------------------------------

      def test_an_admin_without_two_factor_is_reported
        report = audit_report(:admin_two_factor,
                              { 'stat/admin' => [{ 'name' => 'alice', 'x_has_totp' => false }] })

        assert_equal :high, report.worst_severity
      end

      def test_a_super_admin_without_two_factor_is_critical
        report = audit_report(:admin_two_factor,
                              { 'stat/admin' => [{ 'name' => 'root', 'is_super' => true, 'x_has_totp' => false }] })

        assert_equal :critical, report.worst_severity
      end

      def test_admins_with_two_factor_pass
        report = audit_report(:admin_two_factor,
                              { 'stat/admin' => [{ 'name' => 'alice', 'x_has_totp' => true }] })

        assert report.clean?
      end

      # Judging a controller that reports nothing as "nobody has 2FA" would be
      # a fabricated finding.
      def test_a_controller_reporting_no_two_factor_state_skips_the_check
        report = audit_report(:admin_two_factor, { 'stat/admin' => [{ 'name' => 'alice', 'role' => 'admin' }] })

        assert_equal 1, report.skipped.size
        assert_empty report.passed
      end

      # But when it reports for some and not others, the gap is stated rather
      # than assumed either way.
      def test_a_partially_reported_admin_list_reports_the_gap_at_info
        report = audit_report(:admin_two_factor,
                              { 'stat/admin' => [{ 'name' => 'alice', 'x_has_totp' => true },
                                              { 'name' => 'bob' }] })

        assert_equal 1, report.findings.size
        assert_equal :info, report.findings.first.severity
        assert_equal 'bob', report.findings.first.subject
      end

      def test_too_many_super_admins_is_reported
        admins = 4.times.map { |i| { 'name' => "admin#{i}", 'is_super' => true } }
        report = audit_report(:admin_super_count, { 'stat/admin' => admins })

        assert_equal :medium, report.worst_severity
        assert_equal 4, report.findings.first.evidence['count']
      end

      def test_the_super_admin_limit_is_configurable
        admins   = 3.times.map { |i| { 'name' => "admin#{i}", 'is_super' => true } }
        settings = Settings.new(path: nil, thresholds: { 'max_super_admins' => 5 })

        refute audit_report(:admin_super_count, { 'stat/admin' => admins }).clean?
        assert audit_report(:admin_super_count, { 'stat/admin' => admins }, settings: settings).clean?
      end

      # --- threat detections, devices, TLS -----------------------------------

      def test_recent_detections_are_grouped_by_signature
        events = [
          { 'inner_alert_signature' => 'ET SCAN', 'inner_alert_severity' => 1, 'src_ip' => '203.0.113.1' },
          { 'inner_alert_signature' => 'ET SCAN', 'inner_alert_severity' => 1, 'src_ip' => '203.0.113.2' },
          { 'inner_alert_signature' => 'ET INFO', 'inner_alert_severity' => 3, 'src_ip' => '203.0.113.3' }
        ]
        report = audit_report(:ips_recent_detections, { 'system-log' => events })

        assert_equal 2, report.findings.size
        scan = report.findings.find { |f| f.subject == 'ET SCAN' }
        assert_equal 2, scan.evidence['count']
        assert_equal :high, scan.severity
      end

      def test_detections_from_the_system_log_are_grouped_by_title
        events = [
          { 'title_raw' => 'ET SCAN', 'severity' => 'HIGH',   'message_raw' => 'x' },
          { 'title_raw' => 'ET SCAN', 'severity' => 'MEDIUM', 'message_raw' => 'x' },
          { 'title_raw' => 'ET INFO', 'severity' => 'LOW',    'message_raw' => 'y' }
        ]
        report = audit_report(:ips_recent_detections, { 'system-log' => events })

        assert_equal 2, report.findings.size
        assert_equal :high,   report.findings.find { |f| f.subject == 'ET SCAN' }.severity
        assert_equal :medium, report.findings.find { |f| f.subject == 'ET INFO' }.severity
      end

      def test_no_detections_passes
        assert audit_report(:ips_recent_detections, { 'system-log' => [] }).clean?
      end

      def test_an_unadopted_device_is_reported
        report = audit_report(:device_unadopted,
                              { 'stat/device' => [{ 'model' => 'U6', 'mac' => 'aa:bb', 'state' => 2 }] })

        refute report.clean?
        assert_includes report.findings.first.message, 'pending adoption'
      end

      def test_a_failed_adoption_outranks_a_pending_one
        failed  = audit_report(:device_unadopted, { 'stat/device' => [{ 'mac' => 'a', 'state' => 9 }] })
        pending = audit_report(:device_unadopted, { 'stat/device' => [{ 'mac' => 'a', 'state' => 2 }] })

        assert_equal :high,   failed.worst_severity
        assert_equal :medium, pending.worst_severity
      end

      def test_an_adopted_device_passes
        assert audit_report(:device_unadopted, { 'stat/device' => [{ 'mac' => 'a', 'state' => 1 }] }).clean?
      end

      def test_an_unverified_controller_connection_is_reported
        refute audit_report(:controller_tls, {}, device: { 'verify_ssl' => false }).clean?
        assert audit_report(:controller_tls, {}, device: { 'verify_ssl' => true }).clean?
      end

      # A device saved before the setting existed also connects without
      # verification, so an absent value is not a pass.
      def test_a_device_with_no_tls_setting_recorded_is_reported
        refute audit_report(:controller_tls, {}, device: {}).clean?
      end
    end
  end
end
