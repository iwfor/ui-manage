module UiManage
  # Reads the zone-based firewall's zones (Network 9 and later).
  #
  # Shared by the `vlans` view, the guest-network audit check, and the
  # management commands, so all three agree on which zone a network sits in
  # and which zone counts as guest treatment.
  module FirewallZone
    # The zone whose networks reach the internet and nothing internal — what
    # a guest network is on a zone-based controller.
    GUEST_KEY = 'hotspot'.freeze

    # The zone that is the internet.
    EXTERNAL_KEY = 'external'.freeze

    module_function

    # network id => zone record, for every network any zone lists.
    def by_network(zones)
      Array(zones).each_with_object({}) do |zone, index|
        Array(zone['network_ids']).each { |id| index[id] = zone }
      end
    end

    def guest?(zone) = zone && zone['zone_key'].to_s == GUEST_KEY

    # A zone the operator made. One that does not say is taken as built in,
    # so nothing here changes it.
    def custom?(zone) = zone['default_zone'] == false

    def external?(zone) = zone['zone_key'].to_s == EXTERNAL_KEY

    # The zones named by a display name ("Hotspot"), key ("hotspot"), or id.
    # The closest kind of match wins; more than one zone means the name does
    # not settle it.
    def matching(zones, name)
      typed = name.to_s.strip
      return [] if typed.empty?

      names = ->(z) { [z['name'], z['zone_key']].map(&:to_s) }
      [->(z) { names[z].include?(typed) },
       ->(z) { z['_id'] == typed },
       ->(z) { names[z].any? { |n| n.casecmp?(typed) } }]
        .map { |rule| Array(zones).select(&rule) }.find(&:any?) || []
    end
  end
end
