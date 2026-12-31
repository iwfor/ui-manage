require_relative 'test_helper'

module UiManage
  class ClientTest < TestCase
    SITE_PREFIX = '/proxy/network/api/s/default'.freeze

    def test_requires_some_credential
      assert_raises(ArgumentError) { Client.new(host: 'unifi.test') }
      assert_raises(ArgumentError) { Client.new(host: 'unifi.test', username: 'admin') }
    end

    # --- endpoint table -------------------------------------------------------

    def test_every_declared_network_endpoint_hits_its_site_scoped_path
      Client::NETWORK_ENDPOINTS.each do |name, path|
        transport = FakeTransport.new { FakeTransport.ok([{ 'x' => 1 }]) }
        client    = build_client(transport)

        assert_equal [{ 'x' => 1 }], client.public_send(name), "#{name} returned the wrong payload"
        assert_equal "#{SITE_PREFIX}#{path}", transport.paths.first, "#{name} used the wrong path"
        assert_equal :get, transport.requests.first.method
      end
    end

    def test_site_name_is_used_in_the_path
      transport = FakeTransport.new { FakeTransport.ok }
      build_client(transport, site: 'office').devices

      assert_equal '/proxy/network/api/s/office/stat/device', transport.paths.first
    end

    def test_os_endpoints_bypass_the_network_proxy_and_have_no_envelope
      payload   = { 'name' => 'Dream Machine', 'version' => '4.0.6' }
      transport = FakeTransport.new { FakeTransport.bare(payload) }

      assert_equal payload, build_client(transport).os_system
      assert_equal '/api/system', transport.paths.first
    end

    def test_optional_endpoints_cover_everything_outside_the_core_set
      declared = Client::NETWORK_ENDPOINTS.keys + Client::OS_ENDPOINTS.keys
      expected = declared - Client::CORE_ENDPOINTS

      expected.each do |name|
        assert_includes Client::OPTIONAL_ENDPOINTS, name, "#{name} should be optional"
      end
      Client::CORE_ENDPOINTS.each do |name|
        refute_includes Client::OPTIONAL_ENDPOINTS, name, "#{name} should not be optional"
      end
    end

    # --- system log -------------------------------------------------------------

    SYSTEM_LOG = '/proxy/network/v2/api/site/default/system-log/all'.freeze

    # The v2 endpoint answers {data, page_number, ...} with no meta block.
    def system_log_page(entries)
      FakeTransport.bare({ 'data' => entries, 'page_number' => 0, 'total_page_count' => 1 })
    end

    def test_events_read_one_page_of_the_system_log_over_the_window
      transport = FakeTransport.new { system_log_page([{ 'key' => 'X' }]) }
      before    = (Time.now.to_f * 1000).to_i

      assert_equal [{ 'key' => 'X' }], build_client(transport).events(within: 12, limit: 50)

      req = transport.requests.first
      assert_equal :post, req.method
      assert_equal SYSTEM_LOG, req.path
      body = req.json_body
      assert_equal 0,  body['pageNumber']
      assert_equal 50, body['pageSize']
      assert_in_delta 12 * 60 * 60 * 1000, body['timestampTo'] - body['timestampFrom'], 1000
      assert_operator body['timestampTo'], :>=, before
      refute body.key?('categories')
      refute body.key?('severities')
    end

    def test_threats_are_the_security_category_and_alarms_the_severe_entries
      transport = FakeTransport.new { system_log_page([]) }
      client    = build_client(transport)
      client.ips_events
      client.alarms

      assert_equal ['SECURITY'], transport.requests[0].json_body['categories']
      assert_equal %w[WARNING HIGH VERY_HIGH], transport.requests[1].json_body['severities']
    end

    def test_archived_alarms_are_left_out_unless_asked_for
      entries   = [{ 'key' => 'live', 'status' => 'NEW' }, { 'key' => 'old', 'status' => 'ARCHIVED' }]
      transport = FakeTransport.new { system_log_page(entries) }
      client    = build_client(transport)

      assert_equal ['live'], client.alarms.map { |e| e['key'] }
      assert_equal %w[live old], client.alarms(archived: true).map { |e| e['key'] }
    end

    def test_the_system_log_is_cached_on_its_arguments_not_the_time_of_the_call
      transport = FakeTransport.new { system_log_page([]) }
      client    = build_client(transport)
      client.events(within: 24)
      client.events(within: 24)
      client.events(within: 48)

      assert_equal 2, transport.requests.size
    end

    # A controller from before the system log existed still has the endpoints
    # it replaced.
    def test_an_older_controller_falls_back_to_the_legacy_endpoints
      transport = FakeTransport.new do |req|
        req.path == SYSTEM_LOG ? FakeTransport.status(404) : FakeTransport.ok([{ 'key' => 'legacy' }])
      end
      client = build_client(transport)

      assert_equal [{ 'key' => 'legacy' }], client.alarms(within: 72)
      assert_equal "#{SITE_PREFIX}/stat/alarm", transport.paths.last
      assert_equal({ 'within' => '72', 'archived' => 'false' }, transport.requests.last.query)

      client.events(within: 12, limit: 50)
      assert_equal({ 'within' => '12', '_limit' => '50' }, transport.requests.last.query)

      client.ips_events
      assert_equal "#{SITE_PREFIX}/stat/ips/event", transport.paths.last
    end

    def test_when_neither_the_system_log_nor_the_legacy_endpoint_answers_both_are_named
      transport = FakeTransport.new { FakeTransport.status(404) }
      error     = assert_raises(Client::EndpointUnavailable) { build_client(transport).events }

      assert_includes error.message, '/system-log/all'
      assert_includes error.message, '/stat/event'
    end

    # --- administrators -------------------------------------------------------

    def test_admins_are_read_controller_wide_and_narrowed_to_this_site
      admins = [
        { 'name' => 'root',  'is_super' => true },
        { 'name' => 'here',  'roles' => [{ 'site_name' => 'default', 'role' => 'admin' }] },
        { 'name' => 'there', 'roles' => [{ 'site_name' => 'branch', 'role' => 'admin' }] },
        { 'name' => 'bare' }
      ]
      transport = FakeTransport.new { FakeTransport.ok(admins) }
      req_names = build_client(transport).admins.map { |a| a['name'] }

      assert_equal %w[root here bare], req_names
      assert_equal :get, transport.requests.first.method
      assert_equal '/proxy/network/api/stat/admin', transport.paths.first
    end

    def test_os_users_come_from_the_console_user_service_unwrapped
      transport = FakeTransport.new { FakeTransport.bare({ 'code' => 1, 'data' => [{ 'full_name' => 'Op' }] }) }

      assert_equal [{ 'full_name' => 'Op' }], build_client(transport).os_users
      assert_equal '/proxy/users/api/v2/users', transport.paths.first
    end

    def test_site_stats_posts_a_bounded_time_range
      transport = FakeTransport.new { FakeTransport.ok }
      build_client(transport).site_stats(days: 2)
      body = transport.requests.first.json_body

      assert_operator body['end'], :>, body['start']
      assert_in_delta 2 * 24 * 60 * 60 * 1000, body['end'] - body['start'], 1000
      assert_includes body['attrs'], 'time'
    end

    # --- caching --------------------------------------------------------------

    def test_repeated_reads_hit_the_controller_once
      transport = FakeTransport.new { FakeTransport.ok }
      client    = build_client(transport)
      3.times { client.devices }

      assert_equal 1, transport.requests.size
    end

    def test_cache_is_keyed_by_arguments
      transport = FakeTransport.new { FakeTransport.ok }
      client    = build_client(transport)
      client.alarms(within: 24)
      client.alarms(within: 24)
      client.alarms(within: 48)

      assert_equal 2, transport.requests.size
    end

    def test_clear_cache_forces_a_refetch
      transport = FakeTransport.new { FakeTransport.ok }
      client    = build_client(transport)
      client.devices
      client.clear_cache!
      client.devices

      assert_equal 2, transport.requests.size
    end

    def test_a_write_invalidates_the_cache
      transport = FakeTransport.new { FakeTransport.ok }
      client    = build_client(transport)
      client.networks
      client.update_network('n1', 'name' => 'IoT')
      client.networks

      assert_equal %i[get put get], transport.requests.map(&:method)
    end

    # --- degradation ----------------------------------------------------------

    def test_optional_returns_nil_and_records_a_reason_when_forbidden
      transport = FakeTransport.new { FakeTransport.status(403) }
      client    = build_client(transport)

      assert_nil client.optional(:admins)
      assert client.degraded?(:admins)
      assert_includes client.degradations[:admins], 'not permitted'
    end

    def test_optional_records_a_version_hint_for_a_missing_endpoint
      transport = FakeTransport.new { FakeTransport.status(404) }
      client    = build_client(transport)

      assert_nil client.optional(:ips_events)
      assert_includes client.degradations[:ips_events], 'does not provide it'
    end

    def test_a_degraded_endpoint_is_not_retried
      transport = FakeTransport.new { FakeTransport.status(403) }
      client    = build_client(transport)
      3.times { client.optional(:wlans) }

      assert_equal 1, transport.requests.size
    end

    def test_optional_treats_a_permission_error_in_the_envelope_as_unavailable
      transport = FakeTransport.new { FakeTransport.api_error('api.err.NoPermission') }
      client    = build_client(transport)

      assert_nil client.optional(:settings)
      assert_includes client.degradations[:settings], 'api.err.NoPermission'
    end

    # Anything but a list, read as an empty one, would say "none" about
    # something that was never read.
    def test_a_list_endpoint_that_answers_with_something_else_is_unavailable
      null = { 'meta' => { 'rc' => 'ok' }, 'data' => nil }
      [{}, { '_id' => 'x' }, null, { 'meta' => { 'rc' => 'ok' }, 'data' => { 'a' => 1 } }].each do |odd|
        reads = Client::NETWORK_ENDPOINTS.keys + Client::V2_ENDPOINTS.keys + %i[alarms events ips_events rogue_aps admins site_stats os_users]
        reads.each do |name|
          client = build_client(FakeTransport.new { FakeTransport.bare(odd) })
          error  = assert_raises(Client::EndpointUnavailable, "#{name} with #{odd}") { client.public_send(name) }
          assert_includes error.message, 'not a list'
        end
      end
    end

    def test_a_write_may_answer_with_a_bare_object
      client = build_client(FakeTransport.new { FakeTransport.bare({ '_id' => 'n1' }) })

      assert_equal({ '_id' => 'n1' }, client.create_firewall_zone('name' => 'X'))
      client.delete_network('n1')
    end

    def test_optional_does_not_swallow_a_genuine_api_error
      transport = FakeTransport.new { FakeTransport.api_error('api.err.InvalidPayload') }
      client    = build_client(transport)

      error = assert_raises(Client::ApiError) { client.optional(:settings) }
      assert_includes error.message, 'api.err.InvalidPayload'
      refute client.degraded?(:settings)
    end

    def test_optional_rejects_an_endpoint_that_is_not_optional
      client = build_client(FakeTransport.new { FakeTransport.ok })

      assert_raises(ArgumentError) { client.optional(:devices) }
    end

    def test_core_endpoints_still_raise_rather_than_degrade
      transport = FakeTransport.new { FakeTransport.status(403) }
      client    = build_client(transport)

      error = assert_raises(Client::EndpointUnavailable) { client.devices }
      assert_equal 403, error.status
      assert_equal '/stat/device', error.endpoint
      assert_empty client.degradations
    end

    def test_degradations_are_a_copy
      transport = FakeTransport.new { FakeTransport.status(403) }
      client    = build_client(transport)
      client.optional(:admins)
      client.degradations[:admins] = 'tampered'

      refute_equal 'tampered', client.degradations[:admins]
    end

    # --- errors ---------------------------------------------------------------

    def test_a_server_error_is_reported_with_its_status
      transport = FakeTransport.new { FakeTransport.status(500, 'boom') }
      client    = build_client(transport)

      error = assert_raises(Client::ApiError) { client.devices }
      assert_includes error.message, '500'
    end

    def test_a_v2_error_reports_the_message_field
      transport = FakeTransport.new { FakeTransport.bare({ 'errorCode' => 400, 'message' => 'bad filter' }, status: 400) }
      client    = build_client(transport)

      error = assert_raises(Client::ApiError) { client.events }
      assert_includes error.message, 'bad filter'
    end

    def test_unparseable_json_names_the_endpoint
      transport = FakeTransport.new { FakeTransport.status(200, '<html>login</html>') }
      client    = build_client(transport)

      error = assert_raises(Client::ApiError) { client.devices }
      assert_includes error.message, '/stat/device'
    end

    def test_transport_failure_surfaces_as_an_api_error
      transport = FakeTransport.new { raise CurlTransport::TransportError, 'curl not found in PATH' }
      client    = build_client(transport)

      error = assert_raises(Client::ApiError) { client.devices }
      assert_includes error.message, 'curl not found'
    end

    # --- authentication -------------------------------------------------------

    def test_api_key_is_sent_as_a_secret_header
      transport = FakeTransport.new { FakeTransport.ok }
      build_client(transport, api_key: 'sekrit').devices
      req = transport.requests.first

      assert_equal 'sekrit', req.header('X-API-Key')
      assert_includes req.secret_headers, 'X-API-Key'
    end

    def test_session_auth_logs_in_once_then_reuses_the_token
      transport = FakeTransport.new do |req|
        req.path == '/api/auth/login' ? FakeTransport.login_ok : FakeTransport.ok
      end
      client = build_client(transport, username: 'admin', password: 'pw')
      client.devices
      client.clear_cache!
      client.devices

      assert_equal 1, transport.paths.count('/api/auth/login')
      assert_equal 'TOKEN=session-token', transport.requests.last.header('Cookie')
      assert_equal 'csrf-token', transport.requests.last.header('X-Csrf-Token')
    end

    def test_session_and_csrf_headers_are_marked_secret
      transport = FakeTransport.new do |req|
        req.path == '/api/auth/login' ? FakeTransport.login_ok : FakeTransport.ok
      end
      build_client(transport, username: 'admin', password: 'pw').devices

      assert_equal %w[Cookie X-Csrf-Token], transport.requests.last.secret_headers
    end

    def test_an_expired_session_is_renewed_once_and_the_request_retried
      calls = Hash.new(0)
      transport = FakeTransport.new do |req|
        calls[req.path] += 1
        if req.path == '/api/auth/login'
          FakeTransport.login_ok(token: "token-#{calls[req.path]}")
        elsif calls[req.path] == 1
          FakeTransport.status(401)
        else
          FakeTransport.ok([{ 'name' => 'switch' }])
        end
      end
      client = build_client(transport, username: 'admin', password: 'pw')

      assert_equal [{ 'name' => 'switch' }], client.devices
      assert_equal 2, transport.paths.count('/api/auth/login')
      assert_equal 'TOKEN=token-2', transport.requests.last.header('Cookie')
    end

    def test_a_persistent_401_is_reported_rather_than_looping
      transport = FakeTransport.new do |req|
        req.path == '/api/auth/login' ? FakeTransport.login_ok : FakeTransport.status(401)
      end
      client = build_client(transport, username: 'admin', password: 'pw')

      assert_raises(Client::EndpointUnavailable) { client.devices }
      assert_equal 2, transport.paths.count('/api/auth/login')
    end

    def test_an_api_key_session_is_never_re_logged_in
      transport = FakeTransport.new { FakeTransport.status(401) }
      client    = build_client(transport, api_key: 'sekrit')

      assert_raises(Client::EndpointUnavailable) { client.devices }
      refute_includes transport.paths, '/api/auth/login'
    end

    def test_a_rejected_login_reports_an_auth_error
      transport = FakeTransport.new { FakeTransport.api_error('api.err.Invalid', status: 400) }
      client    = build_client(transport, username: 'admin', password: 'wrong')

      error = assert_raises(Client::AuthError) { client.login }
      assert_includes error.message, 'api.err.Invalid'
    end

    def test_a_login_without_a_token_is_an_auth_error
      transport = FakeTransport.new { FakeTransport.ok }
      client    = build_client(transport, username: 'admin', password: 'pw')

      assert_raises(Client::AuthError) { client.login }
    end

    def test_login_falls_back_to_the_csrf_token_in_the_body
      transport = FakeTransport.new do |req|
        next FakeTransport.ok unless req.path.include?('login')

        CurlTransport::Response.new(
          status:  200,
          headers: ['HTTP/1.1 200 OK', 'Set-Cookie: TOKEN=abc; Path=/'],
          body:    JSON.generate('meta' => { 'rc' => 'ok' }, 'data' => { 'csrf_token' => 'from-body' })
        )
      end
      client = build_client(transport, username: 'admin', password: 'pw')
      client.login
      client.devices

      assert_equal 'from-body', transport.requests.last.header('X-Csrf-Token')
    end

    # --- URLs -----------------------------------------------------------------

    def test_a_bare_host_is_addressed_over_https
      transport = FakeTransport.new { FakeTransport.ok }
      build_client(transport, host: '192.168.1.1').devices

      assert transport.requests.first.url.start_with?('https://192.168.1.1/')
    end

    def test_an_explicit_scheme_and_port_are_preserved
      transport = FakeTransport.new { FakeTransport.ok }
      build_client(transport, host: 'http://unifi.test:8443').devices

      assert transport.requests.first.url.start_with?('http://unifi.test:8443/')
    end

    # --- behaviour ------------------------------------------------------------

    def test_gateway_device_prefers_the_udm
      devices = [{ 'type' => 'usw' }, { 'type' => 'udm', 'name' => 'gw' }]
      client  = build_client(FakeTransport.new { FakeTransport.ok(devices) })

      assert_equal 'gw', client.gateway_device['name']
    end

    def test_gateway_device_falls_back_to_a_device_reporting_system_stats
      devices = [{ 'type' => 'usw' }, { 'type' => 'uap', 'sys_stats' => {}, 'name' => 'ap' }]
      client  = build_client(FakeTransport.new { FakeTransport.ok(devices) })

      assert_equal 'ap', client.gateway_device['name']
    end

    # A transport serving +device+ from /stat/device, as the re-read before a
    # port override write sees it.
    def device_transport(device) = stub_transport('stat/device' => [device])

    def sent_overrides(transport) = writes(transport.requests).last.json_body['port_overrides']

    def test_setting_poe_preserves_other_port_overrides
      device    = { '_id' => 'dev1',
                    'port_overrides' => [{ 'port_idx' => 1, 'poe_mode' => 'auto' },
                                         { 'port_idx' => 2, 'name' => 'uplink' }] }
      transport = device_transport(device)
      build_client(transport).set_port_poe(device: device, port_idx: 2, enabled: false)
      overrides = sent_overrides(transport)

      assert_equal 'auto', overrides.find { |o| o['port_idx'] == 1 }['poe_mode']
      assert_equal 'off',  overrides.find { |o| o['port_idx'] == 2 }['poe_mode']
      assert_equal 'uplink', overrides.find { |o| o['port_idx'] == 2 }['name']
    end

    def test_setting_poe_on_an_unlisted_port_adds_an_override
      [[], nil].each do |none|
        device    = { '_id' => 'dev1', 'port_overrides' => none }
        transport = device_transport(device)
        build_client(transport).set_port_poe(device: device, port_idx: 5, enabled: true)

        assert_equal [{ 'port_idx' => 5, 'poe_mode' => 'auto' }], sent_overrides(transport)
      end
    end

    def test_setting_poe_does_not_mutate_the_caller_s_device
      device = { '_id' => 'dev1', 'port_overrides' => [{ 'port_idx' => 1, 'poe_mode' => 'auto' }] }
      build_client(device_transport(device)).set_port_poe(device: device, port_idx: 1, enabled: false)

      assert_equal 'auto', device['port_overrides'].first['poe_mode']
    end

    # port_overrides is written whole, so a write built on a stale copy would
    # undo whatever changed since it was read.
    def test_a_port_override_write_starts_from_a_fresh_read_of_the_device
      reads     = 0
      transport = stub_transport('stat/device' => lambda { |_|
        reads += 1
        [{ '_id' => 'dev1', 'port_overrides' => reads == 1 ? [] : [{ 'port_idx' => 9, 'name' => 'new' }] }]
      })
      client = build_client(transport)
      client.set_port_poe(device: client.devices.first, port_idx: 1, enabled: true)

      assert_equal [{ 'port_idx' => 9, 'name' => 'new' }, { 'port_idx' => 1, 'poe_mode' => 'auto' }],
                   sent_overrides(transport)
    end

    def test_a_port_override_write_stops_when_the_device_has_gone
      transport = stub_transport
      error = assert_raises(Client::ApiError) do
        build_client(transport).set_port_poe(device: { '_id' => 'dev1' }, port_idx: 1, enabled: true)
      end

      assert_includes error.message, 'no longer'
      assert_empty writes(transport.requests)
    end

    def test_clearing_a_port_empties_its_entry_and_keeps_the_rest_whole
      kept      = { 'port_idx' => 1, 'stp_port_mode' => false, 'dot1x_ctrl' => 'auto',
                    'stormctrl_bcast_rate' => 100, 'x' => { 'nested' => [1, nil] } }
      gone      = { 'port_idx' => 2, 'name' => 'Cam' }
      transport = device_transport('_id' => 'dev1', 'port_overrides' => [kept, gone])

      assert_equal gone, build_client(transport).clear_port_override(device: { '_id' => 'dev1' }, port_idx: 2)
      assert_equal JSON.generate([kept, { 'port_idx' => 2 }]), JSON.generate(sent_overrides(transport))
    end

    def test_clearing_a_port_with_no_entry_writes_nothing
      transport = device_transport('_id' => 'dev1', 'port_overrides' => nil)

      assert_nil build_client(transport).clear_port_override(device: { '_id' => 'dev1' }, port_idx: 2)
      assert_empty writes(transport.requests)
    end

    # --- v2 (zones and policies) ------------------------------------------------

    V2 = '/proxy/network/v2/api/site/default'.freeze

    def test_v2_writes_use_the_v2_path_and_return_a_bare_object
      transport = FakeTransport.new { |req| FakeTransport.bare({ '_id' => 'new' }.merge(req.json_body)) }
      client    = build_client(transport)

      assert_equal 'new', client.create_firewall_zone('name' => 'Cams', 'network_ids' => [])['_id']
      assert_equal 'P',   client.create_firewall_policy('name' => 'P')['name']
      assert_equal [[:post, "#{V2}/firewall/zone"], [:post, "#{V2}/firewall-policies"]],
                   transport.requests.map { |r| [r.method, r.path] }
      assert_equal({ 'name' => 'Cams', 'network_ids' => [] }, transport.requests.first.json_body)
    end

    def test_a_v2_delete_with_an_empty_body_succeeds_and_drops_the_cache
      transport = FakeTransport.new do |req|
        req.method == :delete ? FakeTransport.status(204) : FakeTransport.bare([])
      end
      client = build_client(transport)
      client.firewall_zones
      assert_nil client.delete_firewall_zone('z1')
      client.firewall_zones
      client.delete_firewall_policy('p1')

      assert_equal [[:get, "#{V2}/firewall/zone"], [:delete, "#{V2}/firewall/zone/z1"],
                    [:get, "#{V2}/firewall/zone"], [:delete, "#{V2}/firewall-policies/p1"]],
                   transport.requests.map { |r| [r.method, r.path] }
    end

    # The networks sent are the ones in the zone now, not when it was first
    # read, and no field goes with them that the controller would refuse.
    def test_a_zone_update_rereads_the_record_and_sends_the_fields_it_takes
      reads     = 0
      transport = stub_transport('firewall/zone' => lambda { |req|
        next req.json_body if req.method == :put

        reads += 1
        [{ '_id' => 'z1', 'name' => 'Cams', 'network_ids' => reads == 1 ? [] : ['n1'], 'extra' => 1 }]
      })
      client = build_client(transport)
      client.firewall_zones
      client.update_firewall_zone('z1') { |zone| zone.merge('name' => 'Eyes') }

      put = writes(transport.requests).first
      assert_equal [:put, "#{V2}/firewall/zone/z1"], [put.method, put.path]
      assert_equal({ '_id' => 'z1', 'name' => 'Eyes', 'network_ids' => ['n1'] }, put.json_body)
    end

    def test_a_v2_update_stops_when_the_record_has_gone
      transport = stub_transport('firewall-policies' => [])
      assert_raises(Client::ApiError) { build_client(transport).update_firewall_policy('p1') { |p| p } }
      assert_empty writes(transport.requests)
    end

    # A list endpoint answering with something else has not been read.
    def test_a_v2_list_that_is_not_a_list_is_unavailable_rather_than_empty
      client = build_client(FakeTransport.new { FakeTransport.bare({ 'odd' => 1 }) })

      assert_nil client.optional(:firewall_policies)
      assert_includes client.degradations[:firewall_policies], '/firewall-policies'
    end

    def test_an_empty_reply_to_a_read_is_still_an_error
      client = build_client(FakeTransport.new { FakeTransport.status(200, '') })

      assert_raises(Client::ApiError) { client.devices }
    end

    # "This controller has no such endpoint" and "you may not read it" lead to
    # different conclusions about what the controller holds.
    def test_a_missing_endpoint_is_told_apart_from_a_refused_one
      { 404 => true, 403 => false }.each do |status, missing|
        client = build_client(FakeTransport.new { FakeTransport.status(status) })
        client.optional(:firewall_policies)

        assert_equal missing, client.not_provided?(:firewall_policies)
      end
    end

# --- writes ---------------------------------------------------------------

def test_create_network_posts_and_returns_the_stored_record
  transport = FakeTransport.new { FakeTransport.ok([{ "_id" => "n1", "name" => "IoT" }]) }
  net = build_client(transport).create_network("name" => "IoT")

  assert_equal "n1", net["_id"]
  assert_equal :post, transport.requests.first.method
  assert_equal "/proxy/network/api/s/default/rest/networkconf", transport.requests.first.path
  assert_equal({ "name" => "IoT" }, transport.requests.first.json_body)
end

def test_update_and_delete_hit_the_record_by_id_and_drop_the_cache
  transport = FakeTransport.new { FakeTransport.ok([]) }
  client    = build_client(transport)
  client.networks
  client.update_network("n1", "name" => "Renamed")
  client.networks
  client.delete_network("n1")
  client.networks

  methods = transport.requests.map { |r| [r.method, r.path.split("/").last(2).join("/")] }
  assert_equal [[:get, "rest/networkconf"], [:put, "networkconf/n1"], [:get, "rest/networkconf"],
                [:delete, "networkconf/n1"], [:get, "rest/networkconf"]], methods
end

def test_wlan_and_known_client_updates_are_partial_puts
  transport = FakeTransport.new { FakeTransport.ok([]) }
  client    = build_client(transport)
  client.update_wlan("w1", "is_guest" => true)
  client.update_known_client("u1", "virtual_network_override_enabled" => true)

  assert_equal "/proxy/network/api/s/default/rest/wlanconf/w1", transport.requests[0].path
  assert_equal({ "is_guest" => true }, transport.requests[0].json_body)
  assert_equal "/proxy/network/api/s/default/rest/user/u1", transport.requests[1].path
  assert_equal :put, transport.requests[1].method
end

def test_firewall_zones_read_the_v2_endpoint_and_are_optional
  transport = FakeTransport.new { |req| req.path.include?("firewall/zone") ? FakeTransport.ok([{ "zone_key" => "hotspot" }]) : FakeTransport.status(404) }
  client    = build_client(transport)

  assert_equal "hotspot", client.firewall_zones.first["zone_key"]
  assert_equal "/proxy/network/v2/api/site/default/firewall/zone", transport.requests.first.path
  assert_nil build_client(FakeTransport.new { FakeTransport.status(404) }).optional(:firewall_zones)
end
  end
end
