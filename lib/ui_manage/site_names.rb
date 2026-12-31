module UiManage
  # Teaches an Anonymizer every name in use on a site, so that --anon can
  # replace one wherever it turns up: in a log message, a port's label, or an
  # audit finding. A name has no shape to recognise it by, as an address has.
  module SiteNames
    module_function

    # The lists that free text cannot be cleaned without.
    REQUIRED = %i[devices clients known_clients networks wlans].freeze

    # Reads nothing unless +anon+ is enabled.
    def teach(anon, client)
      return anon unless anon.enabled?

      found = REQUIRED.to_h { |name| [name, read(client, name)] }
      anon.names_unread! if found.any? { |name, list| list.nil? && !client.not_provided?(name) }

      devices(anon, found[:devices])
      [*found[:clients], *found[:known_clients]].each { |c| c.values_at('name', 'hostname', 'display_name').each { |n| anon.device_name(n) } }
      Array(found[:networks]).each { |n| anon.label(n['name']) }
      Array(found[:wlans]).each { |w| anon.ssid(w['name']) }
      others(anon, client)
      anon
    end

    def devices(anon, list)
      Array(list).each do |device|
        anon.device_name(device['name'])
        Array(device['port_table']).each { |port| anon.port_name(port['name']) }
      end
    end

    # Names that are seldom seen outside their own view. When such a list
    # cannot be read, neither can the view.
    def others(anon, client)
      %i[port_forwards routes].each { |name| Array(read(client, name)).each { |r| anon.label(r['name']) } }
      Array(read(client, :firewall_zones)).each { |z| anon.label(z['name']) if FirewallZone.custom?(z) }
      Array(read(client, :admins)).each { |a| anon.person(AdminAccount.name(a)) && anon.email(a['email']) }
      Array(read(client, :os_users)).each { |u| anon.person(u['full_name']) && anon.person(u['username']) && anon.email(u['email']) }
    end

    def read(client, name)
      Client::OPTIONAL_ENDPOINTS.include?(name) ? client.readable(name) : client.public_send(name)
    rescue Client::ApiError
      nil
    end
  end
end
