require 'ipaddr'

module UiManage
  # Replaces identifying values (IPs, MACs, serials, device IDs) with
  # realistic-looking placeholders, so command output can be shared (screenshots,
  # support tickets, bug reports) without exposing real network details.
  #
  # The same real value always maps to the same placeholder within one
  # Anonymizer instance, so entries stay cross-referenceable across sections of
  # a report. When disabled, every method is a no-op passthrough.
  class Anonymizer
    # RFC 5737 documentation ranges — reserved for exactly this purpose, so a
    # reader immediately recognizes them as placeholders rather than real hosts.
    IP_BLOCKS = ['192.0.2', '198.51.100', '203.0.113'].freeze
    IP_WILDCARDS = %w[0.0.0.0 0.0.0.0/0 255.255.255.255].freeze

    MAC_RE = /\b[0-9A-Fa-f]{2}(?::[0-9A-Fa-f]{2}){5}\b/
    IP_RE  = /\b\d{1,3}(?:\.\d{1,3}){3}(?:\/\d{1,2})?\b/

    def initialize(enabled = false)
      @enabled    = !!enabled
      @ips        = {}
      @macs       = {}
      @serials    = {}
      @device_ids = {}
      @aliases    = {}
      @in_text    = {}
      @other_ips  = {}
    end

    # One for a single section of a report. It gives every value the same
    # placeholder as the others do, but the names it learns are replaced in
    # free text only there: a client called "tcp" must not change what a
    # later section says a protocol is.
    def section = dup.tap { |copy| copy.instance_variable_set(:@in_text, @in_text.dup) }

    def enabled? = @enabled

    def ip(value)
      return value if IP_WILDCARDS.include?(value.to_s)
      return address(value) if value.to_s.include?(':')

      placeholder(@ips, value) do |n|
        block = IP_BLOCKS[(n / 254) % IP_BLOCKS.length]
        "#{block}.#{(n % 254) + 1}"
      end
    end

    def mac(value)
      # 02:00:00 is a locally-administered OUI prefix — never assigned to real
      # hardware, so it reads as obviously synthetic.
      placeholder(@macs, value) do |n|
        format('02:00:00:%02X:%02X:%02X', (n >> 16) & 0xFF, (n >> 8) & 0xFF, n & 0xFF)
      end
    end

    def serial(value)
      placeholder(@serials, value) { |n| format('ANON%08d', n + 1) }
    end

    def device_id(value)
      placeholder(@device_ids, value) { |n| format('%024x', n + 1) }
    end

    # Names that identify a place or a person rather than a machine. IPs and
    # MACs follow a fixed format #scrub can recognise anywhere; a name like
    # "Guest" or "AP-Garage" does not, so it has to be replaced where the field
    # is read. Every value registered here is remembered and also replaced
    # wherever it later turns up in free text — so an audit finding naming an
    # SSID is anonymised along with the column that named it.
    def ssid(value) = named(value) { |n| "Network-#{n}" }

    def device_name(value) = named(value) { |n| "Device-#{n}" }

    def person(value) = named(value) { |n| "Person-#{n}" }

    def email(value) = named(value) { |n| "person#{n}@example.com" }

    # For a value whose kind is not known where it is read — an audit finding's
    # subject, which may be any of the above.
    def label(value) = named(value) { |n| "Name-#{n}" }

    # Scans free-form text for embedded IPs (with optional /cidr) and MACs and
    # replaces just those substrings, leaving the rest of the text intact.
    def scrub(text)
      return text unless @enabled
      return text if text.nil? || text.to_s.empty?

      scrub_addresses(replace_names(text.to_s))
    end

    # The same for a field that holds no free text. A client named "tcp" must
    # not change what a record says its protocol is.
    def scrub_addresses(text)
      return text unless @enabled

      s = text.gsub(IPV6_CANDIDATE) { |m| scrub_ipv6(m) }
      s = s.gsub(MAC_RE) { |m| mac(m) }
      s.gsub(IP_RE) do |m|
        next m if IP_WILDCARDS.include?(m)

        ip_part, _, cidr = m.partition('/')
        cidr.empty? ? ip(ip_part) : "#{ip(ip_part)}/#{cidr}"
      end
    end

    # Why something could not be read. What curl says after its exit code can
    # name the controller, by address or by host name.
    def reason(text)
      return text if !@enabled || text.nil?

      scrub_addresses(text.sub(/(curl failed \(exit \d+\)): .*?([).]*)\z/m, '\1\2'))
    end

    IPV4_ENTRY = /\A\d{1,3}(?:\.\d{1,3}){3}(?:\/\d{1,2})?\z/
    ANY_IPV6   = %w[:: ::/0].freeze

    # Anything with two colons in it. Most of it is something else (a MAC
    # address, a time), so #ipv6? decides.
    IPV6_CANDIDATE = /[\w.]*:[\w.]*:[\w.:]*/

    # How the addresses in use begin: global, private, link-local, multicast.
    IPV6_START = /\A(?:[23]\h{3}|f[cdef]\h{2}):/i

    # An entry of an address list: an address, a range, or anything else a
    # controller puts there. Nothing in it is taken as harmless for looking
    # unfamiliar. A prefix length is kept.
    def address(value)
      return value if !@enabled || value.to_s.strip.empty?

      value.to_s.split('-').map { |part| address_part(part.strip) }.join('-')
    end

    # Recursively scrubs IPs/MACs out of an arbitrary JSON-shaped structure
    # (Hash/Array/String), leaving other value types untouched.
    def deep_scrub(obj)
      case obj
      when Hash   then obj.each_with_object({}) { |(k, v), h| h[k] = deep_scrub(v) }
      when Array  then obj.map { |v| deep_scrub(v) }
      when String then scrub(obj)
      else obj
      end
    end

    # The fields of a firewall record in which a person writes free text.
    FREE_TEXT = %w[name description].freeze

    # The fields that hold addresses and nothing else.
    ADDRESSES = %w[ips src_address dst_address src_address_ipv6 dst_address_ipv6].freeze

    # #deep_scrub for a firewall record: addresses are replaced everywhere,
    # names only in the free-text fields.
    def scrub_record(obj, key = nil)
      case obj
      when Hash   then obj.to_h { |k, v| [k, scrub_record(v, k)] }
      when Array  then obj.map { |v| scrub_record(v, key) }
      when String
        return address(obj) if ADDRESSES.include?(key)

        FREE_TEXT.include?(key) ? scrub(obj) : scrub_addresses(obj)
      else obj
      end
    end

    private

    # Replaces the address in a run of text without spaces, which can have a
    # label before it ("dst:fd00::1") and punctuation after it.
    def scrub_ipv6(run)
      body = run.sub(/(?:(?<!:):|\.)+\z/, '')
      tail = run[body.length..]
      return ipv6(body) + tail if ipv6?(body)

      label, colon, rest = body.partition(':')
      ipv6?(rest) ? "#{label}#{colon}#{ipv6(rest)}#{tail}" : run
    end

    # "a::b" is a valid address too, but far more likely a name. A short form
    # counts only with a digit in it or a beginning that is in use.
    def ipv6?(text)
      return false unless text.count(':') >= 2 && IPAddr.new(text).ipv6?

      !text.include?('::') || text.match?(/\d/) || text.match?(IPV6_START)
    rescue IPAddr::Error
      false
    end

    # RFC 3849 documentation range, the IPv6 match for IP_BLOCKS. One address
    # has several spellings, and all get the same placeholder.
    def ipv6(host)
      key = begin
        IPAddr.new(host).to_s
      rescue IPAddr::Error
        host.downcase
      end
      placeholder(@other_ips, key) { |n| format('2001:db8::%x', n + 1) }
    end

    def address_part(part)
      return scrub_addresses(part) if part.match?(IPV4_ENTRY)
      return part if ANY_IPV6.include?(part)

      host, prefix = part.split('/', 2)
      hidden = ipv6(host)
      prefix.to_s.match?(/\A\d{1,3}\z/) ? "#{hidden}/#{prefix}" : hidden
    end

    # Registers a placeholder for a whole field value. Numbering is shared
    # across the kinds, so one original always maps to one placeholder
    # whichever helper saw it first.
    def named(value)
      return value unless @enabled
      return value if value.nil? || value.to_s.empty?

      @in_text[value.to_s] = true
      @aliases[value.to_s] ||= yield(@aliases.size + 1)
    end

    # Longest first, so a name containing a shorter one is replaced whole
    # rather than having its substring swapped out from under it.
    def replace_names(text)
      return text if @in_text.empty?

      @in_text.keys.sort_by { |original| -original.length }
              .reduce(text) { |acc, original| acc.gsub(original, @aliases[original]) }
    end

    # Returns the stable placeholder for value, generating one from the cache
    # size on first sight; passes value through untouched when anonymization is
    # disabled or the value is blank.
    def placeholder(cache, value)
      return value unless @enabled
      return value if value.nil? || value.to_s.empty?

      cache[value] ||= yield(cache.size)
    end
  end
end
