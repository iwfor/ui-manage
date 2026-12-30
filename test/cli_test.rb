require_relative 'test_helper'

module UiManage
  class CLITest < TestCase
    def cli(**options)
      CLI.new([], Thor::CoreExt::HashWithIndifferentAccess.new(options))
    end

    # --- policy labels --------------------------------------------------------

    def test_policy_labels_distinguish_unset_from_a_deliberate_no
      assert_equal 'expected',     cli.send(:policy_label, true)
      assert_equal 'not expected', cli.send(:policy_label, false)
      assert_equal 'unset',        cli.send(:policy_label, nil)
    end

    # --- remote access prompt -------------------------------------------------

    def test_an_explicit_flag_is_taken_without_prompting
      assert_equal true,  cli(remote_access: true).send(:remote_access_policy)
      assert_equal false, cli(remote_access: false).send(:remote_access_policy)
    end

    def test_a_non_interactive_run_leaves_the_policy_unset_and_says_so
      result = nil
      out, = capture_io { result = with_stdin(tty: false) { cli.send(:remote_access_policy) } }

      assert_nil result
      assert_includes out, 'ui-manage policy'
    end

    def test_an_interactive_run_asks_and_takes_the_answer
      [true, false].each do |answer|
        shell = interactive_cli(answer: answer)
        result = nil
        capture_io { result = with_stdin(tty: true) { shell.send(:remote_access_policy) } }

        assert_equal answer, result
        assert_includes shell.asked.to_s, 'Remote access expected'
      end
    end

    def test_an_explicit_flag_wins_over_the_prompt
      shell = interactive_cli(answer: true, remote_access: false)
      result = with_stdin(tty: true) { shell.send(:remote_access_policy) }

      assert_equal false, result
      assert_nil shell.asked
    end

    def test_the_prompt_explains_what_the_answer_is_used_for
      shell = interactive_cli(answer: false)
      out, = capture_io { with_stdin(tty: true) { shell.send(:remote_access_policy) } }

      assert_includes out, 'remote (cloud) access'
      assert_includes out, 'audit'
    end

    # --- json -------------------------------------------------------------------

    # One flag, spelled one way, on every command that prints information.
    # The exempt ones change state or print a script, where JSON means nothing.
    def test_every_information_command_takes_the_same_json_flag
      exempt = %w[help login use_device remove_device completions vlan_create vlan_set vlan_delete pin unpin client_set reserve unreserve wlan_set
                  zone_create zone_set zone_delete policy_create policy_set policy_delete port_set port_clear]

      CLI.commands.each do |name, command|
        next if exempt.include?(name)

        json = command.options[:json] || command.options['json']
        assert json, "#{name} has no --json option"
        assert_equal ['-j'],   json.aliases, "#{name} spells the --json alias differently"
        assert_equal :boolean, json.type,    "#{name}'s --json is not a switch"
      end
    end

    # --- help and completions ---------------------------------------------------

    NEW_COMMANDS = %w[zones zone-create zone-set zone-delete policy-create policy-set policy-delete
                      port-set port-clear].freeze

    def test_help_lists_the_network_commands_alphabetically_after_the_tiers
      list = (%w[login audit report ports policy] + NEW_COMMANDS).map { |name| ["ui-manage #{name} X", ''] }
      CLI.sort_commands!(list)
      names = list.map { |item| item[0].split[1] }

      assert_equal ['login', nil, 'audit', 'report', nil], names.first(5)
      assert_equal names.drop(5).sort, names.drop(5)
      assert_empty NEW_COMMANDS - names.drop(5)
    end

    def test_completions_cover_the_new_commands_and_their_values
      out, = capture_io { cli.completions('bash') }

      NEW_COMMANDS.each { |name| assert_match(/^ +#{name}\) opts=/, out) }
      assert_match(/--action\)\n.*allow block/, out)
      assert_match(/--protocol\)\n.*icmpv6/, out)
      assert_match(/--tagged\)\n.*all none/, out)
    end

    def test_clients_help_says_the_list_can_lag_behind_a_move
      assert_match(/some minutes/, CLI.commands['clients'].long_description)
    end

    def test_devices_json_lists_devices_without_their_credentials
      Config.new.add_device(name: 'gw', host: '10.0.0.1', encrypted_api_key: 'cipher')
      out, = capture_io { cli(json: true).devices }
      doc  = JSON.parse(out)

      assert_equal 'gw',      doc.first['name']
      assert_equal 'api-key', doc.first['auth']
      assert doc.first['default']
      refute_includes out, 'cipher'
    end

    def test_policy_json_reports_the_stored_answer
      Config.new.add_device(name: 'gw', host: '10.0.0.1', encrypted_api_key: 'c', remote_access_expected: false)
      out, = capture_io { cli(json: true, device: 'gw').policy }

      assert_equal({ 'device' => 'gw', 'remote_access_expected' => false }, JSON.parse(out))
    end

    # --- api key validation ---------------------------------------------------

    def test_an_api_key_with_control_characters_is_rejected
      assert_aborts('control characters') do
        cli.send(:read_api_key, "key\nproxy = http://attacker.test")
      end
    end

    def test_an_ordinary_api_key_passes_through
      assert_equal 'abc123', cli.send(:read_api_key, 'abc123')
    end

    private

    # Thor's `yes?` reaches for a real line editor as soon as stdin looks like a
    # terminal, so the question itself is stubbed and only the gate around it is
    # exercised with a fake stdin.
    def interactive_cli(answer:, **options)
      shell = cli(**options)
      shell.define_singleton_method(:yes?) { |question| @asked = question; answer }
      shell.define_singleton_method(:asked) { @asked }
      shell
    end

    # Only the tty check matters here — it is what decides whether the
    # prompt is offered at all.
    def with_stdin(tty:)
      original = $stdin
      $stdin   = StringIO.new
      $stdin.define_singleton_method(:tty?) { tty }
      yield
    ensure
      $stdin = original
    end
  end
end
