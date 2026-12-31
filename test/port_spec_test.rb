require_relative 'test_helper'

module UiManage
  class PortSpecTest < TestCase
    def test_normalize_accepts_ports_ranges_and_lists
      { '22' => '22', '8000-8010' => '8000-8010', '80, 443,8000 - 8010' => '80,443,8000-8010',
        '1' => '1', '65535' => '65535', 443 => '443' }.each do |given, stored|
        assert_equal stored, PortSpec.normalize(given)
      end
    end

    def test_normalize_rejects_anything_else
      ['', '0', '65536', '10-5', '80,,443', '80,', '-80', '80-', 'http', '80-90-100', '1.5', '0x50', nil].each do |bad|
        assert_nil PortSpec.normalize(bad), "#{bad.inspect} should be refused"
      end
    end

    def test_cover_compares_whole_specs
      assert PortSpec.cover?('1-1024', '80,443')
      assert PortSpec.cover?('80-85,86-90', '84-88'), 'adjoining ranges count as one'
      refute PortSpec.cover?('80', '80,443')
      refute PortSpec.cover?('80-90', '85-95')
    end
  end
end
