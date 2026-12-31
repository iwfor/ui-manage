require 'tmpdir'
require 'fileutils'

# Point the config directory at a throwaway location *before* loading the
# library — CONFIG_DIR, CONFIG_FILE, and KEY_FILE are constants resolved at
# require time, and a test run must never touch the real ~/.config/ui-manage.
TEST_CONFIG_DIR = Dir.mktmpdir('ui-manage-test')
ENV['UI_MANAGE_CONFIG_DIR'] = TEST_CONFIG_DIR

require 'minitest/autorun'
Minitest.after_run { FileUtils.remove_entry(TEST_CONFIG_DIR, true) }

$LOAD_PATH.unshift File.expand_path('../lib', __dir__)
require 'ui_manage'

require_relative 'support/fake_transport'

module UiManage
  class TestCase < Minitest::Test
    def setup
      FileUtils.rm_f(Config::CONFIG_FILE)
    end

    # Builds a Client wired to a FakeTransport. Defaults to API-key auth so a
    # test does not have to service a login round-trip it isn't interested in.
    def build_client(transport, host: 'unifi.test', site: 'default', **args)
      args = { api_key: 'test-key' } if args.empty?
      Client.new(host: host, site: site, transport: transport, **args)
    end

    # Answers each request from +routes+, keyed by a fragment of the endpoint
    # path. A value that is an Integer is served as that HTTP status, which is
    # how a test makes an endpoint unavailable; a callable is given the
    # request and its result served the same way, which is how a test answers
    # a write differently from a read; a ready-made FakeTransport response is
    # served as it is; anything else is served as a successful payload, in the
    # shape its API uses: bare JSON for v2 paths, the {meta, data} envelope for
    # the rest. Unlisted paths answer with an empty list.
    def stub_transport(routes = {})
      FakeTransport.new do |req|
        key = routes.keys.find { |k| req.path.include?(k.to_s) }
        value = key ? routes[key] : []
        value = zone_write_error(req) || (value.respond_to?(:call) ? value.call(req) : value)
        case value
        when Integer                 then FakeTransport.status(value)
        when CurlTransport::Response then value
        else req.path.start_with?(Client::V2_PREFIX) ? FakeTransport.bare(value) : FakeTransport.ok(value)
        end
      end
    end

    ZONE_FIELDS = %w[_id name network_ids].freeze

    # What Network 10.6 answers to a zone it does not like: a field it does
    # not expect, one of its own included, or an update without the id.
    def zone_write_error(req)
      return unless %i[post put].include?(req.method) && req.path.include?(Client::V2_ENDPOINTS[:firewall_zones])

      unknown = req.json_body.keys - ZONE_FIELDS
      if unknown.any?
        message = "JSON parse error: Unrecognized field \"#{unknown.first}\", not marked as ignorable"
        return FakeTransport.bare({ 'message' => message }, status: 400)
      end
      500 if req.method == :put && !req.json_body.key?('_id')
    end

    # The requests that changed something. A refusal must leave this empty.
    def writes(requests) = requests.reject { |r| r.method == :get }

    # A braceless trailing hash is captured as keywords under Ruby 3, and
    # keywords may have String keys — so `render(:wlans, 'wlanconf' => [...])` would
    # otherwise arrive as an option rather than a route, or as an "unknown
    # keyword" error. Endpoint routes are the String-keyed entries; flags and
    # settings are the Symbol-keyed ones.
    def split_routes(routes, options)
      [routes.merge(options.select { |k, _| k.is_a?(String) }),
       options.reject { |k, _| k.is_a?(String) }]
    end

    # Builds a CLI instance wired to a stubbed controller.
    def cli_for(command, routes, options)
      device    = options.delete(:device_config) || {}
      transport = stub_transport(routes)
      client    = Client.new(host: 'unifi.test', api_key: 'test-key', transport: transport)
      shell     = CLI.new([], Thor::CoreExt::HashWithIndifferentAccess.new(
        option_defaults(command).merge(options)
      ))
      shell.define_singleton_method(:resolve_client) { client }
      # Views that reach the audit need the device entry too, for its policy.
      shell.define_singleton_method(:resolve_device) { device }
      # Tests of commands that write need to see what was sent.
      shell.define_singleton_method(:transport) { transport }
      shell
    end

    # Runs a command that writes to the controller and returns what it
    # printed (stdout and stderr together, since a refusal is an abort), the
    # requests it made, and its exit status (0 when it did not exit).
    def perform(command, routes = {}, args: [], **options)
      routes, options = split_routes(routes, options)
      shell = cli_for(command, routes, options)
      out, err, status = run_capturing(shell, command, args)
      [out + err, shell.transport.requests, status]
    end

    def run_capturing(shell, command, args)
      status = 0
      out, err = capture_io do
        begin
          shell.public_send(command, *args)
        rescue SystemExit => e
          status = e.status
        end
      end
      [out, err, status]
    end

    # Thor applies option defaults while parsing argv. Constructing a command
    # directly skips that, so a test would see nil where a real invocation sees
    # the declared default — applied here so the two behave the same.
    def option_defaults(command)
      declared = CLI.commands[command.to_s]&.options || {}
      declared.merge(CLI.class_options)
              .filter_map { |name, option| [name, option.default] unless option.default.nil? }
              .to_h
    end

    # Invokes a command without capturing its output, so a caller can wrap it
    # in its own capture — assert_aborts does, and nesting captures would
    # swallow the message it is looking for.
    def invoke(command, routes = {}, args: [], **options)
      routes, options = split_routes(routes, options)
      cli_for(command, routes, options).public_send(command, *args)
    end

    # Runs a CLI command against a stubbed controller and returns what it
    # printed. Options are the command's own flags; `args:` are its positional
    # arguments.
    def render(command, routes = {}, args: [], **options)
      routes, options = split_routes(routes, options)
      shell = cli_for(command, routes, options)
      out, = capture_io { shell.public_send(command, *args) }
      out
    end

    # Like #render, for commands that exit. Returns [output, exit status].
    def render_with_status(command, routes = {}, args: [], **options)
      routes, options = split_routes(routes, options)
      out, _err, status = run_capturing(cli_for(command, routes, options), command, args)
      [out, status]
    end

    # Runs one audit check against a stubbed controller and returns its Report.
    # `device:` supplies the audit policy, `settings:` the thresholds.
    def audit_report(id, routes = {}, **options)
      routes, options = split_routes(routes, options)
      client  = Client.new(host: 'unifi.test', api_key: 'k', transport: stub_transport(routes))
      context = Audit::Context.new(
        client:   client,
        device:   options.fetch(:device, {}),
        settings: options[:settings] || Audit::Settings.new(path: nil)
      )
      check = Audit::Registry.find(id) or raise "No such check: #{id}"
      Audit::Runner.new(context: context, checks: [check]).run
    end

    def assert_aborts(message_fragment)
      err = capture_io { assert_raises(SystemExit) { yield } }
      assert_includes err.join, message_fragment
    end
  end
end
