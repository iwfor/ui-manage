module UiManage
  # Matching for the port specifications UniFi stores on forwarding rules,
  # which may be a single port ("22"), a range ("8000-8010"), or a comma
  # separated list of either ("80,443,8000-8010").
  module PortSpec
    PORTS = (1..65_535)

    module_function

    # Every port a spec covers, as an array. Ranges wider than +cap+ are
    # summarised rather than expanded, so a rule forwarding all 65535 ports
    # cannot turn into a 65535-element array.
    def ranges(spec)
      spec.to_s.split(',').filter_map do |part|
        part = part.strip
        next if part.empty?

        low, _, high = part.partition('-')
        next if low.empty?

        (low.to_i..(high.empty? ? low : high).to_i)
      end
    end

    def include?(spec, port)
      ranges(spec).any? { |r| r.cover?(port) }
    end

    # Which of +ports+ the spec covers.
    def intersection(spec, ports)
      Array(ports).select { |p| include?(spec, p.to_i) }
    end

    def any?(spec) = ranges(spec).any?

    # The spec as the controller stores it ("80,443,8000-8010"), or nil when
    # it is not one: every port must be 1-65535 and every range in order.
    def normalize(spec)
      parts = spec.to_s.split(',', -1).map do |part|
        low, high = part.strip.match(/\A(\d+)(?:\s*-\s*(\d+))?\z/)&.captures
        return nil if low.nil?

        ports = [low, high].compact.map(&:to_i)
        return nil unless ports.all? { |p| PORTS.cover?(p) } && ports == ports.sort

        ports.join('-')
      end
      parts.empty? ? nil : parts.join(',')
    end

    # Whether +spec+ includes every port of +other+.
    def cover?(spec, other) = ranges_cover?(ranges(spec), ranges(other))

    # Whether the integer ranges in +outer+ together include all of +inner+.
    def ranges_cover?(outer, inner)
      merged = outer.sort_by(&:begin).each_with_object([]) do |range, list|
        if list.any? && range.begin <= list.last.end + 1
          list[-1] = (list.last.begin..[list.last.end, range.end].max)
        else
          list << range
        end
      end
      inner.all? { |range| merged.any? { |m| m.cover?(range) } }
    end
  end
end
