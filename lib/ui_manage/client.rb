require 'json'
require 'uri'

module UiManage
  class Client
    class ApiError  < StandardError; end
    class AuthError < StandardError; end

    # Raised when the controller refuses or does not implement an endpoint:
    # a credential without the necessary privilege (reading the administrator
    # list, say), or a Network application too old to expose it. Audit
    # checks that depend on such an endpoint degrade to a "skipped" result
    # rather than failing the whole run — see #optional.
    class EndpointUnavailable < ApiError
      attr_reader :endpoint, :status

      def initialize(message, endpoint:, status: nil)
        super(message)
        @endpoint = endpoint
        @status   = status
      end
    end

    NETWORK_PREFIX = '/proxy/network/api/s'

    # The Network application's newer API, which is where the system log
    # (events, alarms, IDS/IPS detections) moved in version 9.
    V2_PREFIX = '/proxy/network/v2/api/site'

    # HTTP statuses that mean "this credential or controller can't give you
    # this endpoint" rather than "the request was wrong".
    UNAVAILABLE_STATUSES = [401, 403, 404, 405, 501].freeze

    # The ones among them that mean the controller has no such endpoint, as
    # opposed to refusing this credential.
    NOT_PROVIDED_STATUSES = [404, 405, 501].freeze

    # Controller-level error codes carrying the same meaning.
    UNAVAILABLE_ERRORS = %w[api.err.NoPermission api.err.NoSiteContext api.err.InvalidObject].freeze

    # Site-scoped Network application endpoints that are plain GETs, as
    # `method_name => path`. Defined as data so adding an endpoint does not
    # mean repeating a method body; anything needing arguments, a different
    # verb, or post-processing is written out explicitly below.
    NETWORK_ENDPOINTS = {
      # Core — present on every Network application version we support.
      firewall_rules:  '/rest/firewallrule',
      firewall_groups: '/rest/firewallgroup',
      port_forwards:   '/rest/portforward',
      networks:        '/rest/networkconf',
      dhcp_leases:     '/rest/user',
      devices:         '/stat/device',
      sysinfo:         '/stat/sysinfo',
      clients:         '/stat/sta',

      # Audit endpoints. Availability varies by Network application version
      # and by credential privilege, so all of them are listed in
      # OPTIONAL_ENDPOINTS and reached through #optional.
      wlans:           '/rest/wlanconf',
      settings:        '/get/setting',
      health:          '/stat/health',
      port_profiles:   '/rest/portconf',
      routes:          '/rest/routing',
      dynamic_dns:     '/rest/dynamicdns',
      radius_profiles: '/rest/radiusprofile',
      radius_accounts: '/rest/account',
      user_groups:     '/rest/usergroup',
      dpi_apps:        '/rest/dpiapp'
    }.freeze

    # Core endpoints every supported controller exposes. A failure here is a
    # real error, not a degradation.
    CORE_ENDPOINTS = %i[firewall_rules firewall_groups port_forwards networks
                        dhcp_leases devices sysinfo clients].freeze

    # Network application v2 endpoints, site-scoped under V2_PREFIX. These
    # answer with a bare list (or, to a write, a bare object) rather than the
    # {meta, data} envelope, and none of them exists before Network 9, so all
    # are optional.
    V2_ENDPOINTS = {
      # Zone-based firewall zones. Which zone a network sits in is what
      # decides whether its clients can reach the other networks.
      firewall_zones: '/firewall/zone',

      # Zone-based firewall policies, UniFi's own (predefined) ones included.
      # On a controller that has them the legacy rule list is empty, whatever
      # the firewall really does.
      firewall_policies: '/firewall-policies'
    }.freeze

    # UniFi OS console endpoints. These sit outside the Network application
    # proxy and return bare JSON rather than the {meta, data} envelope.
    OS_ENDPOINTS = {
      os_system: '/api/system'
    }.freeze

    # Endpoints an audit must be able to run without. #optional swallows an
    # EndpointUnavailable from any of these and records it in #degradations.
    OPTIONAL_ENDPOINTS = (
      (NETWORK_ENDPOINTS.keys - CORE_ENDPOINTS) +
      V2_ENDPOINTS.keys +
      OS_ENDPOINTS.keys +
      %i[alarms events ips_events rogue_aps admins site_stats os_users]
    ).freeze

    attr_reader :site

    def initialize(host:, site: 'default', verify_ssl: false, username: nil, password: nil,
                   api_key: nil, verbose: false, timeout: nil, transport: nil)
      raise ArgumentError, 'Provide either api_key or username+password' if api_key.nil? && (username.nil? || password.nil?)

      @host         = host
      @api_key      = api_key
      @username     = username
      @password     = password
      @site         = site
      @token        = nil
      @csrf_token   = nil
      @cache        = {}
      @degradations = {}
      @unreadable   = {}
      @not_provided = {}
      @transport    = transport ||
                      CurlTransport.new(verify_ssl: verify_ssl, verbose: verbose,
                                        timeout: timeout || CurlTransport::DEFAULT_TIMEOUT)
    end

    NETWORK_ENDPOINTS.each do |name, path|
      define_method(name) { network_get(path) }
    end

    V2_ENDPOINTS.each do |name, path|
      define_method(name) { v2_get(path) }
    end

    OS_ENDPOINTS.each do |name, path|
      define_method(name) { os_get(path) }
    end

    # Every client the controller has ever seen, with whatever the operator
    # has pinned to it: a name, a fixed IP, a network override. The same
    # endpoint `dhcp_leases` reads, under the name that fits that use.
    def known_clients = dhcp_leases

    # Recent alarms: the system log at warning severity and above. Archived
    # alarms are excluded by default — an audit cares about what is still
    # outstanding.
    def alarms(within: 24, archived: false, limit: 500)
      entries = system_log(within: within, limit: limit, severities: SystemLog::ALARM_SEVERITIES) do
        network_get('/stat/alarm', within: within, archived: archived)
      end
      archived ? entries : entries.reject { |e| SystemLog.archived?(e) }
    end

    def events(within: 24, limit: 500)
      system_log(within: within, limit: limit) do
        network_get('/stat/event', within: within, _limit: limit)
      end
    end

    # IDS/IPS detections: the SECURITY category of the system log. Only
    # present when Threat Management is licensed and enabled, so this is one
    # of the endpoints most likely to degrade.
    def ips_events(within: 24, limit: 500)
      system_log(within: within, limit: limit, categories: SystemLog::THREAT_CATEGORIES) do
        network_get('/stat/ips/event', within: within, _limit: limit)
      end
    end

    # Access points seen nearby that this site does not manage.
    def rogue_aps(within: 24)
      network_get('/stat/rogueap', within: within)
    end

    # Site administrators. The controller lists every administrator it has,
    # each with the sites they hold a role on, so this keeps the ones who can
    # administer this site. A credential without the right to read the list
    # answers 401/403 — the case #optional exists to absorb.
    def admins
      controller_get('/stat/admin').select { |a| AdminAccount.member_of?(a, @site) }
    end

    # UniFi OS console users, from the OS's own user service.
    def os_users
      path  = '/proxy/users/api/v2/users'
      reply = os_get(path)
      list!(reply.is_a?(Hash) ? reply['data'] : reply, path)
    end

    # Daily rollups for the site, used to compare current readings against a
    # recent baseline. +attrs+ names the counters to return.
    def site_stats(days: 7, attrs: %w[bytes wan-tx_bytes wan-rx_bytes wlan_bytes num_sta time])
      now   = (Time.now.to_f * 1000).to_i
      start = now - (days * 24 * 60 * 60 * 1000)
      network_post('/stat/report/daily.site', body: { attrs: attrs, start: start, end: now })
    end

    def gateway_device = self.class.gateway_of(devices)

    # Which device carries the gateway/controller figures — WAN state,
    # storage, memory. Defined here rather than inline so the audit
    # context picks the same device this does.
    def self.gateway_of(devices)
      devices.find { |d| d['type'] == 'udm' } ||
        devices.find { |d| d.key?('sys_stats') } ||
        devices.first
    end

    # Calls an endpoint that may not be available, returning nil instead of
    # raising when the controller refuses it. The reason is recorded in
    # #degradations so a caller can report a check as skipped rather than
    # silently passing it.
    def optional(name, **args)
      unless OPTIONAL_ENDPOINTS.include?(name)
        raise ArgumentError, "#{name} is not an optional endpoint"
      end
      return nil if @degradations.key?(name)

      public_send(name, **args)
    rescue EndpointUnavailable => e
      @degradations[name] = e.message
      @not_provided[name] = NOT_PROVIDED_STATUSES.include?(e.status)
      nil
    end

    # Like #optional, for a view or an audit: nil for any failure, so that one
    # broken endpoint does not end a whole report. Commands that write use
    # #optional, and stop at such an answer. Kept apart from #degradations for
    # the same reason: #optional must still raise.
    def readable(name)
      return nil if @unreadable.key?(name)

      optional(name)
    rescue ApiError => e
      @unreadable[name] = e.message
      nil
    end

    # Why #readable returned nil.
    def unread_reason(name) = @degradations[name] || @unreadable[name]

    # Endpoint name => reason, for every optional endpoint this client tried
    # and could not reach.
    def degradations = @degradations.dup

    def degraded?(name) = @degradations.key?(name)

    # Whether an optional endpoint tried earlier does not exist on this
    # controller, rather than being refused to this credential. The first
    # means there is nothing to read; the second, that there may be.
    def not_provided?(name) = !!@not_provided[name]

    # Whether this controller has no zone-based firewall at all, so that the
    # legacy rules are its whole firewall and an empty list of them means
    # there are none. Not so when either v2 list was refused, or when there
    # are zones but no policies to read.
    def legacy_firewall?
      readable(:firewall_policies).nil? && not_provided?(:firewall_policies) && without_zones?
    end

    # Why the zone policies in force here are not known, or nil when they were
    # read or there are none. A firewall with zones always has policies, so
    # an empty list is a gap too — unless there are older rules and no zone
    # somebody made, which means the controller has not moved to zones yet.
    def policies_unread
      policies = readable(:firewall_policies)
      return if policies&.any? || legacy_firewall?
      return unread_reason(:firewall_policies) if policies.nil?
      return if without_zones?

      zones = readable(:firewall_zones)
      return "the controller returned no policies, and its zones could not be read (#{unread_reason(:firewall_zones)})" if zones.nil?
      return if older_rules? && zones.none? { |z| FirewallZone.custom?(z) }

      'the controller returned no policies, though a firewall with zones always has some'
    end

    # --- Switch ports ----------------------------------------------------------

    # Turns PoE on ('auto') or off for a single port on the given device,
    # preserving any other ports' existing overrides.
    def set_port_poe(device:, port_idx:, enabled:)
      update_port_override(device: device, port_idx: port_idx) { { 'poe_mode' => enabled ? 'auto' : 'off' } }
    end

    # Changes one port's own settings. The block gets the port's entry in
    # `port_overrides` ({} when it has none) and its `port_table` row, both
    # freshly read, and returns the settings to merge into the entry — or nil
    # to leave the port alone. Returns the entry sent, or nil.
    def update_port_override(device:, port_idx:)
      merged = nil
      write_port_overrides(device) do |overrides, fresh|
        attrs = yield(PortConfig.entry(overrides, port_idx) || {}, PortConfig.row(fresh, port_idx) || {})
        next if attrs.nil?

        changed = PortConfig.merge(overrides, port_idx, attrs)
        merged  = PortConfig.entry(changed, port_idx)
        changed
      end
      merged
    end

    # Empties one port's own settings and returns the entry it had, or nil
    # when it had none. The controller can accept this and change nothing, so
    # the caller has to read the port again.
    def clear_port_override(device:, port_idx:)
      removed = nil
      write_port_overrides(device) do |overrides, _|
        removed = PortConfig.entry(overrides, port_idx)
        removed && PortConfig.reset(overrides, port_idx)
      end
      removed
    end

    # --- Firewall zones and policies -------------------------------------------

    # Both are written through the v2 API. A PUT there is taken to replace the
    # whole object, so an update yields a freshly read record and sends what
    # the block returns: all of a policy, but only ZONE_FIELDS of a zone. A
    # block returning nil sends nothing.
    { zone: :firewall_zones, policy: :firewall_policies }.each do |kind, endpoint|
      define_method(:"create_firewall_#{kind}") { |attrs| v2_write(:post, V2_ENDPOINTS[endpoint], body: attrs) }

      define_method(:"delete_firewall_#{kind}") { |id| v2_write(:delete, "#{V2_ENDPOINTS[endpoint]}/#{id}") }
    end

    def update_firewall_policy(id, &change) = v2_update(:firewall_policies, id, &change)

    # The fields a zone is sent back with. The controller refuses the record
    # as read: it does not know `attr_no_edit` there.
    ZONE_FIELDS = %w[_id name network_ids].freeze

    # Stops when the zone read has no list of networks: a zone sent without
    # one could lose those in it.
    def update_firewall_zone(id)
      v2_update(:firewall_zones, id) do |fresh|
        unless fresh['network_ids'].is_a?(Array)
          raise ApiError, "the controller did not say which networks are in the zone (no network_ids), so it was not changed"
        end

        yield(fresh)&.slice(*ZONE_FIELDS)
      end
    end

    # --- Networks (VLANs) ------------------------------------------------------

    # Creates a network from a full attribute hash (see NetworkConfig.build)
    # and returns the record the controller stored.
    def create_network(attrs)
      Array(network_create('/rest/networkconf', body: attrs)).first
    end

    # Changes only the given attributes of an existing network. The
    # controller merges a partial update, so nothing else is resent — which
    # also means nothing stale is written back over a concurrent change.
    def update_network(id, attrs)
      Array(network_put("/rest/networkconf/#{id}", body: attrs)).first
    end

    def delete_network(id)
      network_delete("/rest/networkconf/#{id}")
    end

    # --- WLANs -----------------------------------------------------------------

    def update_wlan(id, attrs)
      Array(network_put("/rest/wlanconf/#{id}", body: attrs)).first
    end

    # --- Known clients ---------------------------------------------------------

    # Changes the operator-set fields on a known client: its network
    # override, fixed IP, name. Identified by the record's own id rather than
    # its MAC, which is how /rest/user is keyed.
    def update_known_client(id, attrs)
      Array(network_put("/rest/user/#{id}", body: attrs)).first
    end

    def login
      response = request(:post, '/api/auth/login',
                         body: { username: @username, password: @password })

      unless (200..299).cover?(response.status)
        raise AuthError, "Authentication failed (#{response.status}): #{error_message(response.body)}"
      end

      cookie_str  = response.headers.grep(/\Aset-cookie:/i).join('; ')
      @token      = cookie_str[/TOKEN=([^;]+)/i, 1] || cookie_str[/unifises=([^;]+)/i, 1]

      csrf_line   = response.headers.find { |h| h.match?(/\Ax-csrf-token:/i) }
      @csrf_token = csrf_line&.split(':', 2)&.last&.strip
      @csrf_token ||= csrf_from_body(response.body)

      raise AuthError, 'No session token received — check credentials' unless @token
      true
    end

    # Drops every memoized response. Called after a write, and available to
    # callers that need to re-read a controller they just changed.
    def clear_cache!
      @cache.clear
      self
    end

    private

    # Responses are memoized for the life of the client: an audit reads the
    # same endpoints from many independent checks, and the controller should
    # see one request per endpoint rather than one per check.
    #
    # Every site-scoped read is of a list.
    def network_get(path, **params)
      cached(:network, path, params) do
        list!(send_api(:get, network_path(path), params: params, endpoint: path), path)
      end
    end

    # Anything but a list counts as unavailable: reading it as empty would
    # report "none" about something that was never read.
    def list!(reply, path)
      return reply if reply.is_a?(Array)

      raise EndpointUnavailable.new("#{path} unavailable (the reply was not a list)", endpoint: path)
    end

    def network_post(path, body:)
      cached(:network_post, path, body) do
        list!(send_api(:post, network_path(path), body: body, endpoint: path), path)
      end
    end

    def os_get(path)
      cached(:os, path, {}) do
        send_api(:get, path, endpoint: path, envelope: false)
      end
    end

    def v2_get(path)
      cached(:v2, path, {}) { list!(send_api(:get, v2_path(path), endpoint: path), path) }
    end

    # A Network application endpoint that is not site-scoped.
    def controller_get(path)
      cached(:controller, path, {}) do
        list!(send_api(:get, "/proxy/network/api#{path}", endpoint: path), path)
      end
    end

    # One page of the system log, newest first, filtered to +categories+
    # and +severities+ when given. Falls back to the block — the legacy
    # endpoint the log replaced — on a controller too old to serve it, and
    # reports both refusals if neither answers.
    #
    # Cached on the logical arguments rather than the request body, since the
    # body carries the time of the call.
    def system_log(within:, limit:, categories: nil, severities: nil)
      cached(:system_log, 'all', [within, limit, categories, severities]) do
        now  = (Time.now.to_f * 1000).to_i
        body = { pageNumber: 0, pageSize: limit, timestampFrom: now - (within * 60 * 60 * 1000), timestampTo: now }
        body[:categories] = categories if categories
        body[:severities] = severities if severities

        begin
          list!(send_api(:post, v2_path('/system-log/all'), body: body, endpoint: '/system-log/all'), '/system-log/all')
        rescue EndpointUnavailable => v2_error
          begin
            yield
          rescue EndpointUnavailable => legacy_error
            raise EndpointUnavailable.new("#{v2_error.message}; #{legacy_error.message}",
                                          endpoint: legacy_error.endpoint, status: legacy_error.status)
          end
        end
      end
    end

    # Writes. Each drops the response cache afterwards, so a read that
    # follows sees the controller's new state rather than the memoized old
    # one.
    def network_put(path, body:)    = network_write(:put, path, body: body)
    def network_create(path, body:) = network_write(:post, path, body: body)
    def network_delete(path)        = network_write(:delete, path)

    def network_write(method, path, body: nil) = write_api(method, network_path(path), body: body, endpoint: path)
    def v2_write(method, path, body: nil)      = write_api(method, v2_path(path), body: body, endpoint: path)

    def write_api(method, path, endpoint:, body: nil)
      result = send_api(method, path, body: body, endpoint: endpoint, allow_empty: true)
      clear_cache!
      result
    end

    def v2_update(endpoint, id)
      record = yield(fresh_record(endpoint, id))
      record && v2_write(:put, "#{V2_ENDPOINTS[endpoint]}/#{id}", body: record)
    end

    # `port_overrides` is one list for the whole device and is written whole,
    # so every change to it goes through here: read the device again, let the
    # block work on that copy, send the result. A block returning nil sends
    # nothing.
    def write_port_overrides(device)
      fresh     = fresh_record(:devices, device['_id'])
      overrides = yield(fresh['port_overrides'] || [], fresh)
      overrides && network_put("/rest/device/#{device['_id']}", body: { 'port_overrides' => overrides })
    end

    # A record as the controller has it now, not as it was memoized.
    def fresh_record(endpoint, id)
      clear_cache!
      public_send(endpoint).find { |r| r['_id'] == id } or
        raise ApiError, "the record to change (#{id}) is no longer on the controller"
    end

    def cached(scope, path, params)
      key = [scope, path, params]
      return @cache[key] if @cache.key?(key)

      @cache[key] = yield
    end

    def without_zones?
      zones = readable(:firewall_zones)
      zones ? zones.empty? : not_provided?(:firewall_zones)
    end

    def older_rules?
      firewall_rules.any?
    rescue ApiError
      false
    end

    def network_path(path) = "#{NETWORK_PREFIX}/#{@site}#{path}"
    def v2_path(path)      = "#{V2_PREFIX}/#{@site}#{path}"

    # Issues the request, refreshing an expired session once before giving up.
    # +allow_empty+ is for writes: a DELETE may answer with no body at all,
    # while a read that does has gone wrong.
    def send_api(method, path, endpoint:, params: {}, body: nil, envelope: true, allow_empty: false)
      ensure_authenticated
      response = request(method, path, params: params, body: body)

      if response.status == 401 && !@api_key && @token
        @token = @csrf_token = nil
        login
        response = request(method, path, params: params, body: body)
      end

      parse_response(response, endpoint: endpoint, envelope: envelope, allow_empty: allow_empty)
    end

    def ensure_authenticated
      return if @api_key

      login unless @token
    end

    def request(method, path, params: {}, body: nil)
      @transport.request(
        method:  method,
        url:     build_url(path, params),
        headers: build_headers(body),
        body:    body && JSON.generate(body)
      )
    rescue CurlTransport::TransportError => e
      raise ApiError, e.message
    end

    def build_headers(body)
      headers = []
      if @api_key
        headers << CurlTransport::Header.new(name: 'X-API-Key', value: @api_key, secret: true)
      else
        headers << CurlTransport::Header.new(name: 'Cookie', value: "TOKEN=#{@token}", secret: true) if @token
        headers << CurlTransport::Header.new(name: 'X-Csrf-Token', value: @csrf_token, secret: true) if @csrf_token
      end
      headers << CurlTransport::Header.new(name: 'Content-Type', value: 'application/json', secret: false) if body
      headers
    end

    def build_url(path, params = {})
      base = @host.match?(%r{\Ahttps?://}) ? @host : "https://#{@host}"
      url  = URI.join(base, path)
      url.query = URI.encode_www_form(params) unless params.nil? || params.empty?
      url.to_s
    end

    def parse_response(response, endpoint:, envelope: true, allow_empty: false)
      if UNAVAILABLE_STATUSES.include?(response.status)
        raise EndpointUnavailable.new(
          "#{endpoint} unavailable (HTTP #{response.status}#{unavailable_hint(response.status)})",
          endpoint: endpoint, status: response.status
        )
      end

      unless (200..299).cover?(response.status)
        raise ApiError, "API error (HTTP #{response.status}): #{error_message(response.body)}"
      end

      return nil if allow_empty && response.body.to_s.strip.empty?

      data = JSON.parse(response.body)
      return data unless envelope
      # v2 endpoints answer with a bare list, or {data, page_number, ...}
      # without a meta block; the legacy ones wrap everything in {meta, data}.
      # A bare object is the answer to a write. Reads go through #list!, which
      # refuses one.
      return data unless data.is_a?(Hash) && (data.key?('meta') || data.key?('data'))

      if data.dig('meta', 'rc') == 'error'
        msg = data.dig('meta', 'msg').to_s
        if UNAVAILABLE_ERRORS.include?(msg)
          raise EndpointUnavailable.new("#{endpoint} unavailable (#{msg})", endpoint: endpoint, status: response.status)
        end

        raise ApiError, "API error: #{msg}"
      end

      data['data']
    rescue JSON::ParserError => e
      raise ApiError, "Invalid JSON response from #{endpoint}: #{e.message}"
    end

    def unavailable_hint(status)
      case status
      when 401, 403 then ' — this credential is not permitted to read it'
      when 404, 405, 501 then ' — this controller version does not provide it'
      else ''
      end
    end

    # Older controllers return the CSRF token in the login body rather than a
    # header. `data` is an array on most versions, so this cannot dig blindly.
    def csrf_from_body(body)
      data = JSON.parse(body)['data']
      data['csrf_token'] if data.is_a?(Hash)
    rescue JSON::ParserError
      nil
    end

    # Legacy endpoints carry the reason in meta.msg, v2 ones in `message`.
    def error_message(body)
      parsed = JSON.parse(body)
      parsed.dig('meta', 'msg') || parsed['message'] || 'unknown error'
    rescue StandardError
      'unknown error'
    end
  end
end
