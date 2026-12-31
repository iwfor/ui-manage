require 'thor'
require 'io/console'
require 'stringio'

module UiManage
  class CLI < Thor
    include AuditViews
    include ManageActions
    include FirewallActions
    include PortActions

    # Appended to an address the controller has reserved for the client.
    RESERVED_MARK = ' *'.freeze

    def self.exit_on_failure? = true

    def self.start(args = ARGV, config = {})
      if (args & %w[--help -h]).any?
        cmd = args.find { |a| !a.start_with?('-') }
        return super(['help', cmd], config) if cmd && cmd != 'help'
      end
      super
    end

    def self.handle_argument_error(command, error, args, arity)
      name = [command.ancestor_name, command.name].compact.join(' ')
      abort "ERROR: '#{basename} #{name}' received the wrong number of arguments " \
            "(expected #{arity}, got #{args.length}).\n" \
            "Run '#{basename} #{name} --help' for usage."
    end

    # Groups commands into three tiers, separated by blank lines: control
    # commands (`help`, `login`, `use-device`, `remove-device`), then the
    # whole-network commands (`audit`, `report`), then every other command
    # alphabetically, so the ones that change something (`zone-create`) sit
    # beside the one that shows it (`zones`).
    def self.sort_commands!(list)
      control = %w[help login use-device remove-device]
      report  = %w[audit report]

      list.sort_by! do |item|
        name = item[0].to_s.split(/\s+/)[1].to_s
        if (idx = control.index(name))
          [0, idx]
        elsif (idx = report.index(name))
          [1, idx]
        else
          [2, name]
        end
      end

      control_idx = list.rindex { |item| control.include?(item[0].to_s.split(/\s+/)[1]) }
      list.insert(control_idx + 1, ['', '']) if control_idx

      report_idx = list.rindex { |item| report.include?(item[0].to_s.split(/\s+/)[1]) }
      list.insert(report_idx + 1, ['', '']) if report_idx
    end

    remove_command :tree, undefine: true

    class_option :verbose, aliases: '-v', type: :boolean, default: false,
                            desc: 'Print the curl commands being executed (API keys, tokens, and request bodies are redacted)'
    class_option :timeout, type: :numeric, default: CurlTransport::DEFAULT_TIMEOUT,
                            desc: 'Seconds to wait for each controller request. An audit reads many endpoints, so the worst case is this times the number of them'

    # Declares the option trio shared by the information commands: --device,
    # --json, and — when a description is given — --anon/--anonymous.
    # The one --json flag every command that prints information declares, so
    # the flag reads the same everywhere.
    def self.json_option
      option :json, aliases: '-j', type: :boolean, desc: 'Output raw JSON', default: false
    end

    def self.output_options(anon: nil)
      option :device, aliases: '-d', type: :string,  desc: 'Device name (uses default if omitted)'
      json_option
      option :anon,   aliases: ['--anonymous'], type: :boolean, default: false, desc: anon if anon
    end

    # Declares the options shared by commands reading a time-bounded endpoint.
    def self.window_options(default: 24, limit: nil)
      option :within, aliases: '-w', type: :numeric, default: default,
                      desc: 'How many hours back to look'
      option :limit,  aliases: '-l', type: :numeric, default: limit,
                      desc: 'Maximum number of records to request' if limit
    end

    # -------------------------------------------------------------------------
    # Device management
    # -------------------------------------------------------------------------

    desc 'login HOST', 'Add and authenticate a UniFi device'
    long_desc <<~DESC
      Connects to a UniFi controller and saves its credentials for future commands.

      HOST is the IP address or hostname of the machine running the UniFi Network
      application — typically your UDM Pro (e.g. 192.168.1.1) or a self-hosted
      controller. This is a network address, not a UniFi concept.

      --site is a separate concept: a single controller can manage multiple logical
      sites (e.g. "home", "office"). The site name is the internal identifier shown
      in UniFi Network under Settings > Site. Most single-location setups never
      change it from the factory value, which is literally the string "default".

      --api-key switches to API key authentication instead of username/password.
      API keys are supported on UniFi Network Application 8.x and later and can be
      generated under Settings → Control Plane → API. Pass the key as the option
      value — username and password are not used. The key is stored encrypted using
      the same secret.key as passwords.

        ui-manage login --api-key $(pass show udm-pro/api-key) 192.168.1.1

      Pass "-" as the key to read it from a hidden prompt (or from stdin when
      piped), keeping it out of shell history and the process list:

        ui-manage login --api-key - 192.168.1.1

        pass show udm-pro/api-key | ui-manage login --api-key - 192.168.1.1

      --verify-ssl turns on TLS certificate verification for this device (off by
      default, since UniFi controllers ship with self-signed certificates). Use it
      when your controller has a certificate your system trusts — without it,
      connections are vulnerable to man-in-the-middle interception. The setting is
      saved with the device and applies to every later command.

      --remote-access / --no-remote-access records whether this network is
      supposed to be reachable through UniFi remote (cloud) access. The audit
      compares the controller against this answer, so it is a policy decision
      the tool cannot infer. When neither flag is given and the terminal is
      interactive, login asks; otherwise the setting is left unset and can be
      filled in later with `ui-manage policy`.
    DESC
    option :name,    aliases: '-n', type: :string,  desc: 'Alias for this device (default: hostname/IP)'
    option :site,    aliases: '-s', type: :string,  desc: 'UniFi site name — the internal identifier shown in Network > Settings > Site (most installs use "default")', default: 'default'
    option :username, aliases: '-u', type: :string,  desc: 'Username for local account auth (will prompt if omitted and --api-key not set)'
    option :api_key, aliases: '-k', type: :string,  desc: 'API key for authentication (Network App 8.x+). Pass the key, or "-" to read it from a hidden prompt/stdin'
    option :verify_ssl, type: :boolean, default: false, desc: 'Verify the controller TLS certificate (off by default — UniFi ships self-signed certs). Saved with the device'
    option :remote_access, type: :boolean, desc: 'Whether UniFi remote (cloud) access is expected on this network — recorded for the audit. Prompts when omitted on an interactive terminal'
    def login(host)
      name        = options[:name] || host
      config      = Config.new
      client_args = { host: host, site: options[:site], verify_ssl: options[:verify_ssl],
                      verbose: options[:verbose], timeout: options[:timeout] }

      creds =
        if options[:api_key]
          api_key = read_api_key(options[:api_key])
          say "Connecting to #{host} with API key..."
          Client.new(**client_args, api_key: api_key).sysinfo # verify key works

          { encrypted_api_key: Encryption.encrypt(api_key) }
        else
          username = options[:username] || ask('Username: ')
          password = IO.console.getpass('Password: ')
          say "Connecting to #{host} as #{username}..."
          Client.new(**client_args, username: username, password: password).login

          { username: username, encrypted_password: Encryption.encrypt(password) }
        end

      config.add_device(name: name, host: host, site: options[:site],
                        verify_ssl: options[:verify_ssl],
                        remote_access_expected: remote_access_policy, **creds)

      say "Device '#{name}' (#{host}) saved successfully."
      say 'Set as default device.' if config.devices.length == 1
    rescue Client::AuthError => e
      abort "Authentication error: #{e.message}"
    rescue Client::ApiError => e
      abort "Connection error: #{e.message}"
    rescue ArgumentError => e
      abort "Error: #{e.message}"
    end

    desc 'devices', 'List configured devices'
    json_option
    option :sort, aliases: '-s', type: :string, desc: 'Sort by column name (or a unique fragment of one)'
    def devices
      config  = Config.new
      default = config.default_device_name
      devs    = config.devices.map { |d| device_summary(d, default: d['name'] == default) }

      return Formatter.json(devs) if options[:json]

      if devs.empty?
        say 'No devices configured. Run `ui-manage login HOST` to add one.'
        return
      end

      rows = devs.map do |d|
        marker  = d['default'] ? '*' : ' '
        auth    = d['auth'] == 'api-key' ? 'api-key' : "password (#{d['username']})"
        tls     = d['verify_ssl'] ? 'verified' : 'no verify'
        [marker, d['name'], d['host'], d['site'], auth, tls, policy_label(d['remote_access_expected'])]
      end

      Formatter.table(
        ['', 'Name', 'Host', 'Site', 'Auth', 'TLS', 'Remote Access'],
        rows,
        title: 'Configured Devices (* = default)',
        sort:  options[:sort]
      )
    end

    desc 'policy', "Show or set a device's audit policy"
    long_desc <<~DESC
      Audit policy records what this network is *supposed* to look like, so the
      audit can tell a deliberate configuration apart from a finding. It is
      stored per device, alongside that device's connection settings.

      With no options, prints the current policy. Otherwise sets what you pass:

        ui-manage policy --remote-access      # remote access is intended here

        ui-manage policy --no-remote-access   # remote access should be off

        ui-manage policy --unset              # back to "not configured"

      --remote-access covers UniFi remote (cloud) access to the controller.
      Leaving it unset means the audit reports the controller's actual setting
      without judging it.
    DESC
    option :device,        aliases: '-d', type: :string,  desc: 'Device name (uses default if omitted)'
    json_option
    option :remote_access, type: :boolean, desc: 'Whether UniFi remote (cloud) access is expected on this network'
    option :unset,         type: :boolean, default: false, desc: 'Clear the policy back to "not configured"'
    def policy
      if options[:unset] && !options[:remote_access].nil?
        raise Thor::Error, "ERROR: '--unset' can't be combined with '--remote-access'."
      end

      config = Config.new
      dev    = begin
        config.device(options[:device])
      rescue => e
        abort e.message
      end
      abort 'No devices configured. Run `ui-manage login HOST` to add one.' if dev.nil?

      if options[:unset]
        dev = config.update_device_policy(dev['name'], remote_access_expected: nil)
      elsif !options[:remote_access].nil?
        dev = config.update_device_policy(dev['name'], remote_access_expected: options[:remote_access])
      end

      if options[:json]
        return Formatter.json('device' => dev['name'], 'remote_access_expected' => dev['remote_access_expected'])
      end

      Formatter.kv(
        [['Remote access expected', policy_label(dev['remote_access_expected'])]],
        title: "Audit policy for '#{dev['name']}'"
      )
    rescue ArgumentError => e
      abort e.message
    end

    desc 'use-device NAME', 'Set the default device'
    map 'use-device' => :use_device
    def use_device(name)
      Config.new.set_default(name)
      say "Default device set to '#{name}'."
    rescue => e
      abort e.message
    end

    desc 'remove-device NAME', 'Remove a configured device'
    map 'remove-device' => :remove_device
    def remove_device(name)
      Config.new.remove_device(name)
      say "Device '#{name}' removed."
    end

    desc 'completions [SHELL]', 'Print a shell completion script (bash or zsh)'
    long_desc <<~DESC
      Prints a completion script for command and flag names to stdout. Load
      it by adding one of these to your shell startup file:

        echo 'eval "$(ui-manage completions bash)"' >> ~/.bashrc

        echo 'eval "$(ui-manage completions zsh)"' >> ~/.zshrc

      SHELL defaults to the shell named by the $SHELL environment variable
      when omitted.
    DESC
    def completions(shell = nil)
      shell ||= File.basename(ENV['SHELL'].to_s)
      abort 'Could not determine shell from $SHELL — pass bash or zsh explicitly.' if shell.empty?

      commands = self.class.all_commands.reject { |_, c| c.hidden? }.to_h do |name, command|
        flags = (command.options.values + self.class.class_options.values)
                .flat_map { |o| [o.switch_name, *o.aliases] }
        [name.tr('_', '-'), flags]
      end

      puts Completions.generate(shell, prog: File.basename($PROGRAM_NAME),
                                       commands: commands, values: completion_values)
    rescue ArgumentError => e
      abort e.message
    end

    # -------------------------------------------------------------------------
    # Audit
    # -------------------------------------------------------------------------

    desc 'audit [CATEGORY]', 'Run a health and security audit of the network'
    long_desc <<~DESC
      Runs every audit check against a device and reports what it finds.
      CATEGORY narrows the run to "security" or "health"; omit it for both.

      Each check reports one of four outcomes, and the difference between the
      last two matters:

        pass     the check ran and found nothing

        fail     the check found something, reported as one or more findings

        skipped  the check could not run — the controller or this credential
                 would not provide the data it needs. This is NOT a pass, and
                 is listed separately so it cannot be read as one.

        errored  the check itself failed. The run continues, and the exit
                 status is 2.

      Findings are ranked info, low, medium, high, critical. --severity reports
      only at or above a level; --fail-on sets the exit status from one, which
      is what makes this usable from cron or CI:

        0  nothing at or above the threshold
        1  findings at or above it
        2  a check errored, so the run is incomplete

      --format renders as a table (default), json, markdown, or a self-contained
      html page. --output writes to a file instead of stdout.

      --check and --skip take check ids or globs:

        ui-manage audit --check 'wlan_*'

        ui-manage audit --skip firewall_unused_group port_duplex

      --baseline compares against a saved run and reports only what is new,
      along with anything that has since been fixed. This is what makes the
      audit worth running on a schedule:

        ui-manage audit --save-baseline ~/net-baseline.json

        ui-manage audit --baseline ~/net-baseline.json --fail-on high

      --list-checks prints the catalogue and --explain describes one check;
      neither needs a controller connection.

      Thresholds and suppressions live in ~/.config/ui-manage/audit.toml.
    DESC
    output_options anon: 'Replace IP addresses, MAC addresses, SSIDs, and identifiers with friendly placeholders'
    option :severity,      type: :string,  desc: 'Only report findings at or above this severity (info, low, medium, high, critical)'
    option :fail_on,       type: :string,  desc: 'Exit 1 when findings at or above this severity are present'
    option :format,        aliases: '-f', type: :string, default: 'table', desc: 'Output format: table, json, markdown, or html'
    option :check,         type: :array,   desc: 'Only run these checks (ids or globs)'
    option :skip,          type: :array,   desc: 'Do not run these checks (ids or globs)'
    option :list_checks,   type: :boolean, default: false, desc: 'List every available check and exit'
    option :explain,       type: :string,  desc: 'Describe one check by id and exit'
    option :summary,       type: :boolean, default: false, desc: 'Print counts only, without individual findings'
    option :all,           type: :boolean, default: false, desc: 'Include checks that passed'
    option :remediate,     type: :boolean, default: false, desc: 'Include how to fix each finding'
    option :output,        aliases: '-o', type: :string, desc: 'Write to this file instead of stdout'
    option :baseline,      type: :string,  desc: 'Compare against a saved baseline and report only what is new'
    option :save_baseline, type: :string,  desc: 'Write the current findings to a baseline file'
    option :sort,          aliases: '-s', type: :string, desc: 'Ignored; findings are always ordered by severity'
    def audit(category = nil)
      return list_checks if options[:list_checks]
      return explain_check(options[:explain]) if options[:explain]

      category = validated_category(category)
      format   = validated_format
      minimum  = validated_severity(options[:severity], '--severity')
      fail_on  = validated_severity(options[:fail_on], '--fail-on')

      settings = audit_settings
      checks   = Audit::Registry.select(only: options[:check], skip: options[:skip],
                                        category: category, settings: settings)
      abort 'No checks match those filters. Run `ui-manage audit --list-checks` to see the ids.' if checks.empty?

      client, anon = view_context.values_at(:client, :anon)
      report   = run_audit(checks, settings, client: client)
      resolved = []

      if (path = options[:baseline])
        baseline = load_baseline(path)
        resolved = baseline.resolved(report.findings)
        report   = report.only { |finding| !baseline.keys.include?(finding.key) }
      end

      save_baseline(report) if options[:save_baseline]

      emit(Audit::Renderer.render(
        report,
        format:       format,
        min_severity: minimum,
        show_passing: options[:all],
        summary_only: options[:summary],
        remediate:    options[:remediate],
        anon:         anon,
        colour:       format == 'table' && options[:output].nil? && $stdout.tty?,
        resolved:     resolved
      ))

      exit(report.exit_status(fail_on: fail_on))
    end

    # -------------------------------------------------------------------------
    # Wireless
    # -------------------------------------------------------------------------

    desc 'wlans', 'Show wireless networks and their security settings'
    long_desc <<~DESC
      Lists every configured SSID with the settings an audit cares about:
      security mode and cipher, protected management frames, WPS, whether it is
      a guest network, whether the SSID is hidden, which band it runs on, and
      which network/VLAN it lands on.

      --insecure-only narrows the list to SSIDs that are open, WEP, WPA1, using
      TKIP, or have WPS enabled — the ones worth acting on first.

      Passphrases are never printed. The Passphrase column reports only whether
      one is set and how long it is, and --anon drops the length too.
    DESC
    output_options anon: 'Replace SSIDs and identifiers with friendly placeholders'
    option :insecure_only, type: :boolean, default: false, desc: 'Only show SSIDs with a weak or broken configuration'
    option :sort, aliases: '-s', type: :string, desc: 'Sort by column name (or a unique fragment of one)'
    def wlans
      show_wlans(**view_context)
    end

    desc 'wifi-experience', 'Show per-client wireless signal quality'
    map 'wifi-experience' => :wifi_experience
    long_desc <<~DESC
      Signal, noise, signal-to-noise margin, transmit retry rate, the
      controller's own satisfaction score, and negotiated rates for every
      wireless client. Sorted weakest signal first.

      --signal-below narrows to clients weaker than a given dBm figure (signal
      is negative, so --signal-below -70 shows everything worse than -70 dBm).
    DESC
    output_options anon: 'Replace client names, SSIDs, and identifiers with friendly placeholders'
    option :signal_below, type: :numeric, desc: 'Only show clients whose signal is below this many dBm (e.g. -70)'
    option :sort, aliases: '-s', type: :string, desc: 'Sort by column name (or a unique fragment of one)'
    def wifi_experience
      show_wifi_experience(**view_context)
    end

    desc 'rogue-aps', 'Show neighbouring access points this site does not manage'
    map 'rogue-aps' => :rogue_aps
    long_desc <<~DESC
      Access points seen nearby that are not part of this site. The "Ours?"
      column flags any that broadcast one of your own SSIDs — an unmanaged AP
      advertising your network name is the evil-twin case worth investigating.
      It reads "?" when the WLAN list could not be read to compare against.

      --min-signal filters to APs at or above a signal strength, which is a
      rough proxy for proximity (e.g. --min-signal -70).
    DESC
    output_options anon: 'Replace SSIDs, BSSIDs, and identifiers with friendly placeholders'
    window_options
    option :min_signal, type: :numeric, desc: 'Only show APs at or above this signal strength in dBm (e.g. -70)'
    option :sort, aliases: '-s', type: :string, desc: 'Sort by column name (or a unique fragment of one)'
    def rogue_aps
      show_rogue_aps(**view_context)
    end

    # -------------------------------------------------------------------------
    # Networks
    # -------------------------------------------------------------------------

    desc 'vlans', 'Show networks and VLANs with their segmentation settings'
    long_desc <<~DESC
      Every configured network: VLAN tag, subnet, purpose, whether DHCP is
      served, whether it is isolated from other networks, and whether it has
      internet access. WAN networks are excluded unless --all is given.
    DESC
    output_options anon: 'Replace subnets and identifiers with friendly placeholders'
    option :all,  aliases: '-a', type: :boolean, default: false, desc: 'Include WAN networks'
    option :sort, aliases: '-s', type: :string, desc: 'Sort by column name (or a unique fragment of one)'
    def vlans
      show_vlans(**view_context)
    end

    desc 'vpn', 'Show VPN servers and site-to-site tunnels'
    long_desc <<~DESC
      VPN networks configured on this site — remote-user servers, site-to-site
      tunnels, and VPN client connections — with their type, subnet, and how
      they authenticate.

      The Auth column names the method only. Pre-shared keys, WireGuard private
      keys, and RADIUS secrets are never printed.
    DESC
    output_options anon: 'Replace subnets and identifiers with friendly placeholders'
    option :sort, aliases: '-s', type: :string, desc: 'Sort by column name (or a unique fragment of one)'
    def vpn
      show_vpn(**view_context)
    end

    desc 'routes', 'Show static routes and dynamic DNS entries'
    output_options anon: 'Replace networks, hostnames, and identifiers with friendly placeholders'
    option :sort, aliases: '-s', type: :string, desc: 'Sort by column name (or a unique fragment of one)'
    def routes
      show_routes(**view_context)
    end

    # -------------------------------------------------------------------------
    # Devices
    # -------------------------------------------------------------------------

    desc 'firmware', 'Show firmware versions and available updates'
    output_options anon: 'Replace device names and identifiers with friendly placeholders'
    option :outdated, aliases: '-o', type: :boolean, default: false, desc: 'Only show devices with an update available'
    option :sort, aliases: '-s', type: :string, desc: 'Sort by column name (or a unique fragment of one)'
    def firmware
      show_firmware(**view_context)
    end

    desc 'port-errors', 'Show switch ports reporting errors, drops, or a duplex fault'
    map 'port-errors' => :port_errors
    long_desc <<~DESC
      Per-port receive and transmit error and drop counters across every
      switch and gateway. Only ports with a non-zero counter — or a live link
      that negotiated half duplex — are listed; pass --all for every port.

      Counters are cumulative since the device last booted, so a small number
      on a long-running device is not necessarily a fault. What matters is a
      count that grows between runs.
    DESC
    output_options anon: 'Replace device names and identifiers with friendly placeholders'
    option :all,  aliases: '-a', type: :boolean, default: false, desc: 'Show every port, not just those reporting a fault'
    option :sort, aliases: '-s', type: :string, desc: 'Sort by column name (or a unique fragment of one)'
    def port_errors
      show_port_errors(**view_context)
    end

    # -------------------------------------------------------------------------
    # Controller state
    # -------------------------------------------------------------------------

    desc 'health', 'Show controller subsystem health'
    output_options anon: 'Replace IP addresses with friendly placeholders'
    option :sort, aliases: '-s', type: :string, desc: 'Sort by column name (or a unique fragment of one)'
    def health
      show_health(**view_context)
    end

    desc 'settings', 'Show site settings'
    long_desc <<~DESC
      The controller's site settings, flattened to one row per setting.

      --section narrows to sections whose key contains the given text (e.g.
      --section mgmt, --section ips, --section guest).

      Passwords, pre-shared keys, and other credentials are replaced with a
      placeholder in both table and JSON output.
    DESC
    output_options anon: 'Replace IP addresses, MAC addresses, and identifiers with friendly placeholders'
    option :section, aliases: '-S', type: :string, desc: 'Only show sections whose key contains this text'
    option :sort, aliases: '-s', type: :string, desc: 'Sort by column name (or a unique fragment of one)'
    def settings
      show_settings(**view_context)
    end

    desc 'admins', 'Show site administrators'
    long_desc <<~DESC
      Administrator accounts for this site, with role, super-admin status, and
      whether two-factor authentication is configured.

      The 2FA column reads "unknown" when the controller does not report it —
      an audit must not read a missing field as "no 2FA"; current UniFi OS
      releases do not expose it over the API at all. A credential that is not
      allowed to read the administrator list is told so rather than shown an
      empty one.
    DESC
    output_options anon: 'Replace administrator names and email addresses with friendly placeholders'
    option :sort, aliases: '-s', type: :string, desc: 'Sort by column name (or a unique fragment of one)'
    def admins
      show_admins(**view_context)
    end

    desc 'alarms', 'Show outstanding controller alarms'
    long_desc <<~DESC
      What the controller is warning about: system log entries at warning
      severity and above — an internet connection down, devices fighting over
      an IP address, a device that dropped off the network.

      Entries the operator has archived are left out unless --archived is
      given.
    DESC
    output_options anon: 'Replace IP addresses, MAC addresses, and identifiers with friendly placeholders'
    window_options
    option :archived, type: :boolean, default: false, desc: 'Include alarms that have been archived'
    option :sort, aliases: '-s', type: :string, desc: 'Sort by column name (or a unique fragment of one)'
    def alarms
      show_alarms(**view_context)
    end

    desc 'events', 'Show recent controller events'
    long_desc <<~DESC
      The controller's system log over a time window. --type filters to
      entries whose key, title, or message contains the given text (e.g.
      --type admin_access, --type disconnect).
    DESC
    output_options anon: 'Replace IP addresses, MAC addresses, and identifiers with friendly placeholders'
    window_options limit: 500
    option :type, aliases: '-t', type: :string, desc: 'Only show events whose key or message contains this text'
    option :sort, aliases: '-s', type: :string, desc: 'Sort by column name (or a unique fragment of one)'
    def events
      show_events(**view_context)
    end

    desc 'threats', 'Show IDS/IPS detections'
    long_desc <<~DESC
      Intrusion detection and prevention events: the security category of the
      controller's system log, with the signature that fired and what the
      gateway did about it.

      --severity filters to detections at or above low, medium, or high.

      This requires Threat Management to be licensed and enabled; without it
      the controller does not serve the endpoint and the command says so.
    DESC
    output_options anon: 'Replace IP addresses and identifiers with friendly placeholders'
    window_options limit: 500
    option :severity, type: :string, desc: 'Only show detections at or above this severity (low, medium, high)'
    option :sort, aliases: '-s', type: :string, desc: 'Sort by column name (or a unique fragment of one)'
    def threats
      show_threats(**view_context)
    end

    # -------------------------------------------------------------------------
    # Firewall
    # -------------------------------------------------------------------------

    desc 'firewall', 'Show firewall policies (or rules, on an older controller)'
    long_desc <<~DESC
      On a controller with a zone-based firewall (Network 9 and later), shows
      the policies you made: what each does, between which zones, and for
      which address, client, network, and port. An "Other Limits" column
      appears when a policy has a schedule or another limit most do not.
      UniFi's own (predefined) policies are only counted; --all lists them
      too. --json follows the same choice.

      Policies are listed by zone pair, then by index. The gateway tries them
      in index order and the first match decides.

      On an older controller it shows the firewall rules instead. --ruleset
      works only there. If policies cannot be read and the older list is
      empty, the command says so: that is not the same as having no rules.
      With --json the reason goes to stderr, and stdout holds an object in
      place of the list: the reason under "unavailable", and any older rules
      under "older_rules".

      --anon needs the names of your clients, networks, and zones to know what
      to hide. If they cannot be read, no policy or rule is shown.
    DESC
    output_options anon: 'Replace addresses, clients, networks, and your own zone names with friendly placeholders'
    option :all,     aliases: '-a', type: :boolean, default: false, desc: "Include UniFi's own (predefined) policies"
    option :ruleset, aliases: '-r', type: :string,  desc: 'Older controllers only: filter by ruleset (WAN_IN, WAN_OUT, LAN_IN, etc.)'
    option :enabled, aliases: '-e', type: :boolean, desc: 'Show only enabled policies or rules'
    option :sort,    aliases: '-s', type: :string,  desc: 'Sort by column name (or a unique fragment of one)'
    def firewall
      show_firewall(anon: Anonymizer.new(options[:anon]))
    end

    desc 'zones', 'Show firewall zones'
    long_desc <<~DESC
      Every zone of a zone-based firewall (Network 9 and later): whether it is
      built in or your own, the networks in it, and how many of your own
      policies use it. Put a network in a zone with `vlan-set NETWORK --zone
      NAME`.
    DESC
    output_options anon: 'Replace network names and your own zone names with friendly placeholders'
    option :sort, aliases: '-s', type: :string, desc: 'Sort by column name (or a unique fragment of one)'
    def zones
      show_zones(anon: Anonymizer.new(options[:anon]))
    end

    # -------------------------------------------------------------------------
    # Port forwards
    # -------------------------------------------------------------------------

    desc 'port-forwards', 'Show port forwarding rules'
    map 'port-forwards' => :port_forwards
    output_options anon: 'Replace names, addresses, and identifiers with friendly placeholders'
    option :enabled, aliases: '-e', type: :boolean, desc: 'Show only enabled rules'
    option :sort,    aliases: '-s', type: :string,  desc: 'Sort by column name (or a unique fragment of one)'
    def port_forwards
      show_port_forwards(**view_context)
    end

    # -------------------------------------------------------------------------
    # DHCP / Networks
    # -------------------------------------------------------------------------

    desc 'dhcp', 'Show DHCP network configuration, leases, and reservations'
    output_options anon: 'Replace names, addresses, and identifiers with friendly placeholders'
    option :all,    aliases: '-a', type: :boolean, desc: 'Show all networks (not just DHCP)', default: false
    option :leases, aliases: '-l', type: :boolean, desc: 'Show DHCP leases and static reservations instead of network config', default: false
    option :sort,   aliases: '-s', type: :string,  desc: 'Sort by column name (or a unique fragment of one)'
    def dhcp
      show_dhcp(**view_context)
    end

    # -------------------------------------------------------------------------
    # Port power (PoE)
    # -------------------------------------------------------------------------

    desc 'power', 'Show PoE devices/ports and their power state'
    long_desc <<~DESC
      Lists every PoE-capable port across your switches/gateway: current mode,
      status, and power draw.

      Use --on or --off to turn PoE on or off for a specific port instead of
      listing status. Give "DEVICE:PORT", where DEVICE matches a device's full
      name, or a unique substring of one — if the pattern matches more than
      one device, nothing is changed and the ambiguous device names are
      listed so you can be more specific. PORT is the port number shown in
      the Port column.

        ui-manage power --on "Living Room:3"

        ui-manage power --off "Pro Max:12"
    DESC
    output_options anon: 'Replace names, addresses, and identifiers with friendly placeholders'
    option :active, aliases: '-a', type: :boolean, desc: 'Show only active PoE ports', default: false
    option :on,     type: :string, desc: 'Turn PoE on for "DEVICE:PORT"'
    option :off,    type: :string, desc: 'Turn PoE off for "DEVICE:PORT"'
    option :sort,   aliases: '-s', type: :string, desc: 'Sort by column name (or a unique fragment of one)'
    def power
      abort 'Use either --on or --off, not both.' if options[:on] && options[:off]

      if options[:on] || options[:off]
        toggle_port_power(options[:on] || options[:off], enabled: !!options[:on])
      else
        show_power(**view_context)
      end
    end

    # -------------------------------------------------------------------------
    # Ports
    # -------------------------------------------------------------------------

    desc 'ports', 'Show what is connected to each switch/gateway port'
    long_desc <<~DESC
      Every port: its state, the network it is on, its speed and PoE, and what
      is connected.

      Network is the port's native (untagged) network: the default network
      unless the port sets another. "(no tagged VLANs)" marks a port that
      blocks every other VLAN. Change it with `port-set`. On a gateway, "WAN"
      marks an internet port, and "-" a port it does not say enough about.
    DESC
    output_options anon: 'Replace MAC addresses and IP addresses with friendly placeholders'
    option :up,   aliases: '-u', type: :boolean, desc: 'Show only ports that are up', default: false
    option :sort, aliases: '-s', type: :string,  desc: 'Sort by column name (or a unique fragment of one)'
    def ports
      show_ports(**view_context)
    end

    # -------------------------------------------------------------------------
    # Storage
    # -------------------------------------------------------------------------

    desc 'storage', 'Show storage information'
    output_options anon: 'Replace names, addresses, and identifiers with friendly placeholders'
    option :sort, aliases: '-s', type: :string, desc: 'Sort by column name (or a unique fragment of one)'
    def storage
      show_storage(**view_context)
    end

    # -------------------------------------------------------------------------
    # Memory
    # -------------------------------------------------------------------------

    desc 'memory', 'Show memory usage'
    output_options anon: 'Replace names, addresses, and identifiers with friendly placeholders'
    def memory
      show_memory(**view_context)
    end

    # -------------------------------------------------------------------------
    # CPU
    # -------------------------------------------------------------------------

    desc 'cpu', 'Show CPU usage and load'
    output_options anon: 'Replace names, addresses, and identifiers with friendly placeholders'
    def cpu
      show_cpu(**view_context)
    end

    # -------------------------------------------------------------------------
    # Identity
    # -------------------------------------------------------------------------

    desc 'identity', 'Show device identity (name, serial, MAC, firmware, and other identifiers)'
    long_desc <<~DESC
      Shows identifying information for the gateway/default device: name, model,
      serial number, MAC address, firmware version, IP address, and internal
      device ID.

      --anon (or --anonymous) replaces the serial number, MAC address, device ID,
      and IP address with realistic-looking placeholder values, so the output can
      be shared (screenshots, support tickets, bug reports) without exposing real
      identifiers. Placeholders use formats reserved for documentation/examples —
      IPs come from the 192.0.2.0/24, 198.51.100.0/24, and 203.0.113.0/24 ranges
      (RFC 5737) and MACs use the locally-administered 02:00:00 prefix — so they
      read as unambiguous placeholders rather than real values.
    DESC
    output_options anon: 'Replace serial number, MAC address, device ID, and IP address with friendly placeholders'
    def identity
      show_identity(**view_context)
    end

    # -------------------------------------------------------------------------
    # Gateway (WAN)
    # -------------------------------------------------------------------------

    desc 'gateway', 'Show internet gateway (WAN) information'
    long_desc <<~DESC
      Shows the device's internet uplink(s) — typically reported as wan1 (and
      wan2 on dual-WAN setups): connection status, type (DHCP/static/PPPoE),
      public IP, ISP gateway IP, netmask, DNS servers, and the WAN interface's
      MAC address.

      --anon (or --anonymous) replaces the public IP, gateway IP, DNS server
      IPs, and WAN MAC address with friendly placeholders.
    DESC
    output_options anon: 'Replace IP addresses and MAC address with friendly placeholders'
    def gateway
      show_gateway(**view_context)
    end

    # -------------------------------------------------------------------------
    # Clients
    # -------------------------------------------------------------------------

    desc 'clients [PATTERN]', 'Show every client connected to the network'
    long_desc <<~DESC
      Lists every wired and wireless client the controller currently knows
      about: name, IP, MAC, connection type, what switch port or access point
      (and SSID) it's connected through, wireless signal, and last-seen time.

      After a client moves to another network, the controller can go on
      showing its old IP and network for some minutes.

      PATTERN, if given, filters to clients whose name, hostname, or IP
      contains it (case-insensitive substring match).

      --wired and --wireless further filter to only clients of that
      connection type; they can't be used together.

      Sorted by name by default; use --ip to sort by IP address instead.
      Clients with no IP address are listed last. --sort overrides both,
      sorting by any column name or a unique fragment of one (e.g. --sort
      mac, --sort "last seen").

      --unknown narrows to clients with no name assigned in UniFi — the ones
      that showed up without anyone claiming them. --guest narrows to clients
      on a guest network, --vlan to a single VLAN (use 0 for untagged), and
      --since to clients first seen within the last N hours, which is the
      quickest way to spot something new on the network.

      --anon (or --anonymous) replaces IP and MAC addresses with friendly
      placeholders.
    DESC
    output_options anon: 'Replace MAC addresses and IP addresses with friendly placeholders'
    option :ip,       aliases: '-i', type: :boolean, default: false, desc: 'Sort by IP address instead of name'
    option :wired,    type: :boolean, default: false, desc: 'Only show wired clients'
    option :wireless, type: :boolean, default: false, desc: 'Only show wireless clients'
    option :sort,     aliases: '-s', type: :string, desc: 'Sort by column name (or a unique fragment of one) — overrides --ip'
    option :unknown,  type: :boolean, default: false, desc: 'Only show clients with no name assigned in UniFi'
    option :guest,    type: :boolean, default: false, desc: 'Only show clients on a guest network'
    option :vlan,     type: :numeric, desc: 'Only show clients on this VLAN (0 for untagged)'
    option :since,    type: :numeric, desc: 'Only show clients first seen within this many hours'
    def clients(pattern = nil)
      raise Thor::Error, "ERROR: '--wired' and '--wireless' can't be used together." if options[:wired] && options[:wireless]

      show_clients(**view_context, pattern: pattern)
    end

    # -------------------------------------------------------------------------
    # Management: networks (VLANs), client pinning and reservations,
    # wireless settings
    # -------------------------------------------------------------------------

    desc 'vlan-create NAME', 'Create a network (VLAN)'
    map 'vlan-create' => :vlan_create
    long_desc <<~DESC
      Creates a LAN network with its own VLAN tag and subnet, served by the
      gateway. --vlan and --subnet are required; everything else has the
      controller's own defaults.

        ui-manage vlan-create IoT --vlan 30 --subnet 192.168.30.1/24

        ui-manage vlan-create Guest --vlan 20 --subnet 192.168.20.0/24 --guest

      --subnet takes the gateway address and prefix (192.168.20.1/24). Given
      the network address instead (192.168.20.0/24), the gateway becomes the
      first usable address. DHCP is on by default, from five addresses above
      the gateway to the last usable one; --dhcp-range START-STOP chooses a
      different pool and --no-dhcp turns it off.

      --guest makes a guest network: on a controller with firewall zones
      (Network 9 and later) that means the Hotspot zone, whose clients reach
      the internet and nothing internal (the controller marks such a network
      with the "guest" purpose itself); on an older controller it is the
      legacy "guest" purpose. Then point a wireless network at it with
      `ui-manage wlan-set SSID --network NAME --guest`.

      --isolate blocks the network from every other network (the "Isolate
      Network" switch), which is the usual choice for IoT. It is for ordinary
      networks only: the controller refuses it on a guest network, which the
      Hotspot zone already keeps from the LAN. --no-internet keeps a network
      off the internet as well. --zone NAME puts it in a named firewall zone
      (Internal, Hotspot, Dmz, or one you created).
    DESC
    option :device,     aliases: '-d', type: :string,  desc: 'Device name (uses default if omitted)'
    option :vlan,       type: :numeric, required: true, desc: 'VLAN tag (1-4094)'
    option :subnet,     type: :string,  required: true, desc: 'Gateway address and prefix, e.g. 192.168.20.1/24'
    option :guest,      type: :boolean, default: false, desc: 'Make it a guest network: Hotspot zone (or the legacy guest purpose)'
    option :isolate,    type: :boolean, desc: 'Block this network from every other network'
    option :internet,   type: :boolean, desc: 'Allow internet access (default on; --no-internet blocks it)'
    option :dhcp,       type: :boolean, desc: 'Serve DHCP (default on; --no-dhcp turns it off)'
    option :dhcp_range, type: :string,  desc: 'DHCP pool as START-STOP (default: gateway+5 to the last address)'
    option :purpose,    type: :string,  desc: "Network purpose: #{NetworkConfig::PURPOSES.join(' or ')} (default corporate)"
    option :zone,       type: :string,  desc: 'Firewall zone by name (Network 9+); default Internal, or Hotspot with --guest'
    def vlan_create(name)
      create_vlan(name)
    end

    desc 'vlan-set NAME', "Change a network's settings"
    map 'vlan-set' => :vlan_set
    long_desc <<~DESC
      Changes one or more settings on an existing network, leaving the rest
      as they are. NAME is the network's full name or a unique part of it;
      WAN networks are never matched.

        ui-manage vlan-set IoT --isolate --no-internet

        ui-manage vlan-set Guest --zone hotspot

        ui-manage vlan-set Lab --subnet 10.0.5.1/24 --dhcp-range 10.0.5.50-10.0.5.99

      A new --subnet without a --dhcp-range moves the DHCP pool into the new
      subnet at the default position. --rename changes the name.
    DESC
    option :device,     aliases: '-d', type: :string,  desc: 'Device name (uses default if omitted)'
    option :rename,     type: :string,  desc: 'New name for the network'
    option :vlan,       type: :numeric, desc: 'New VLAN tag (1-4094)'
    option :subnet,     type: :string,  desc: 'New gateway address and prefix, e.g. 192.168.20.1/24'
    option :isolate,    type: :boolean, desc: 'Block this network from every other network (--no-isolate to allow)'
    option :internet,   type: :boolean, desc: 'Allow internet access (--no-internet blocks it)'
    option :dhcp,       type: :boolean, desc: 'Serve DHCP (--no-dhcp turns it off)'
    option :dhcp_range, type: :string,  desc: 'DHCP pool as START-STOP'
    option :purpose,    type: :string,  desc: "Network purpose: #{NetworkConfig::PURPOSES.join(' or ')}"
    option :zone,       type: :string,  desc: 'Firewall zone by name (Network 9+)'
    def vlan_set(name)
      update_vlan(name)
    end

    desc 'vlan-delete NAME', 'Delete a network (VLAN)'
    map 'vlan-delete' => :vlan_delete
    long_desc <<~DESC
      Deletes a network. Refuses while a wireless network, a pinned client, a
      switch port (itself or through its port profile), or one of your
      firewall policies still uses it, and lists them so they can be moved
      first. Also refuses when the wireless networks, clients, or devices
      cannot be read. If only the policies or port profiles cannot, it says so
      and goes on. Asks for confirmation on an interactive terminal; pass --yes to
      skip that, which is also required when there is no terminal to ask.
    DESC
    option :device, aliases: '-d', type: :string,  desc: 'Device name (uses default if omitted)'
    option :yes,    aliases: '-y', type: :boolean, default: false, desc: 'Delete without asking'
    def vlan_delete(name)
      delete_vlan(name)
    end

    desc 'pins', 'Show clients pinned to a network (VLAN)'
    long_desc <<~DESC
      Every client with a network override — a client the controller puts on
      a chosen network whatever SSID or port it arrives through. Set one with
      `pin`, clear it with `unpin`.
    DESC
    output_options anon: 'Replace client names, MAC addresses, and IP addresses with friendly placeholders'
    option :sort, aliases: '-s', type: :string, desc: 'Sort by column name (or a unique fragment of one)'
    def pins
      show_pins(**view_context)
    end

    desc 'pin CLIENT', 'Pin a client to a network (VLAN)'
    long_desc <<~DESC
      Puts a client on a chosen network whatever SSID or switch port it
      connects through — UniFi's "network override" on the client. CLIENT is
      a name, hostname, MAC address, or IP address; a name may be a unique
      part of one. Give the target as --vlan N or --network NAME.

        ui-manage pin "Living Room TV" --vlan 30

        ui-manage pin aa:bb:cc:dd:ee:ff --network IoT

      The change applies the next time the client connects.

      For a wired client, setting the network of its switch port can be the
      safer choice. On a USW Flex 2.5G 8 PoE a pinned camera became
      unreachable, and setting the port's network fixed it:

        ui-manage port-set "Garage Flex:2" --network Cameras
    DESC
    option :device,  aliases: '-d', type: :string,  desc: 'Device name (uses default if omitted)'
    option :vlan,    type: :numeric, desc: 'VLAN tag of the network to pin to (0 for the untagged network)'
    option :network, type: :string,  desc: 'Name of the network to pin to'
    def pin(client)
      pin_client(client)
    end

    desc 'unpin CLIENT', "Remove a client's network pin"
    long_desc <<~DESC
      Clears the network override on a client, so it lands on whatever
      network its SSID or switch port provides. CLIENT is a name, hostname,
      MAC address, or IP address, as for `pin`.
    DESC
    option :device, aliases: '-d', type: :string, desc: 'Device name (uses default if omitted)'
    def unpin(client)
      unpin_client(client)
    end

    desc 'client-set CLIENT', "Change a client's settings"
    map 'client-set' => :client_set
    long_desc <<~DESC
      Names a client, which is the name every view here shows for it and the
      name the controller shows in its own UI. CLIENT is a name, hostname,
      MAC address, or IP address, as for `pin` — so a client the controller
      has never been told about is named by its MAC or its hostname.

        ui-manage client-set aa:bb:cc:dd:ee:01 --name "Front Door Camera"

        ui-manage client-set unknown-device --name Doorbell

      `--name ""` clears the name, after which the client shows as whatever
      hostname it reports, and `clients --unknown` lists it again.
    DESC
    option :device, aliases: '-d', type: :string, desc: 'Device name (uses default if omitted)'
    option :name,   type: :string, desc: 'Name to show for the client ("" clears it)'
    def client_set(client)
      rename_client(client)
    end

    desc 'reserve CLIENT IP', 'Reserve a static IP address for a client (DHCP)'
    long_desc <<~DESC
      Gives a client the same address every time — UniFi's "Fixed IP" on the
      client, handed out by the gateway's DHCP server, so the client stays on
      DHCP and nothing has to be configured on the client itself. CLIENT is a
      name, hostname, MAC address, or IP address, as for `pin`.

        ui-manage reserve "Office Printer" 192.168.1.20

        ui-manage reserve aa:bb:cc:dd:ee:ff 192.168.30.10

      The address must be inside one of your networks, which is the network
      the reservation is stored against; --network NAME picks it when more
      than one subnet contains the address. An address reserved for another
      client, the gateway's own address, and the network and broadcast
      addresses are all refused before anything is sent.

      The client keeps its current address until its lease expires, so
      reconnect it to take the new one straight away. `ui-manage dhcp
      --leases` lists every reservation.
    DESC
    option :device,  aliases: '-d', type: :string, desc: 'Device name (uses default if omitted)'
    option :network, type: :string, desc: 'Name of the network the reservation belongs to'
    def reserve(client, ip)
      reserve_client(client, ip)
    end

    desc 'unreserve CLIENT', "Release a client's reserved address"
    long_desc <<~DESC
      Clears the fixed IP on a client, so it takes an ordinary address from
      the DHCP pool again from its next lease. CLIENT is a name, hostname,
      MAC address, or IP address, as for `reserve`.
    DESC
    option :device, aliases: '-d', type: :string, desc: 'Device name (uses default if omitted)'
    def unreserve(client)
      unreserve_client(client)
    end

    desc 'wlan-set SSID', "Change a wireless network's settings"
    map 'wlan-set' => :wlan_set
    long_desc <<~DESC
      Changes one or more settings on an existing wireless network, leaving
      the rest as they are. SSID is the network's full name or a unique part
      of it.

      To turn an SSID into a proper guest network, give it a guest network to
      land on (see `vlan-create --guest`), mark it guest, and isolate its
      clients from each other:

        ui-manage wlan-set HomeGuest --network Guest --guest --isolate

      --network is the LAN network (VLAN) the SSID's clients join. --guest
      applies the controller's guest policy (and hotspot portal, if one is
      configured). --isolate stops clients on the SSID from seeing each
      other (client/L2 isolation).

      --security is open, wpa2, wpa3, or wpa2-wpa3 (both, for a mix of old
      and new clients). WPA3 needs protected management frames, so it sets
      --pmf required (wpa2-wpa3 sets optional) unless --pmf is given too.

      --passphrase takes the new passphrase, or "-" to read it from a hidden
      prompt (or stdin when piped) so it stays out of shell history:

        ui-manage wlan-set HomeWiFi --passphrase -

      --band is 2g, 5g, 6g, all, or a comma-separated combination. --hidden
      and --no-hidden control whether the SSID is broadcast; --enabled and
      --no-enabled turn the network on and off; --rename changes the SSID.
    DESC
    option :device,     aliases: '-d', type: :string,  desc: 'Device name (uses default if omitted)'
    option :rename,     type: :string,  desc: 'New SSID'
    option :network,    type: :string,  desc: 'Network (VLAN) the clients join, by name'
    option :guest,      type: :boolean, desc: 'Treat as a guest network (--no-guest to clear)'
    option :isolate,    type: :boolean, desc: 'Isolate clients from each other (--no-isolate to allow)'
    option :security,   type: :string,  desc: "Security: #{WlanConfig::SECURITY.keys.join(', ')}"
    option :passphrase, type: :string,  desc: 'New passphrase, or "-" to read it from a hidden prompt/stdin'
    option :pmf,        type: :string,  desc: "Protected management frames: #{WlanConfig::PMF_MODES.join(', ')}"
    option :band,       type: :string,  desc: 'Band: 2g, 5g, 6g, all, or a comma-separated combination'
    option :hidden,     type: :boolean, desc: 'Hide the SSID (--no-hidden to broadcast it)'
    option :enabled,    type: :boolean, desc: 'Turn the network on (--no-enabled turns it off)'
    def wlan_set(ssid)
      update_wlan(ssid)
    end

    # -------------------------------------------------------------------------
    # Management: firewall zones and policies
    # -------------------------------------------------------------------------

    desc 'zone-create NAME', 'Create a firewall zone'
    map 'zone-create' => :zone_create
    long_desc <<~DESC
      Creates an empty zone. Needs a zone-based firewall (Network 9 and later).

      A new zone starts with these defaults: Internal -> zone is blocked;
      zone -> Gateway and zone -> External are allowed. Change that with
      `policy-create`. Then put a network in the zone:

        ui-manage zone-create Cameras

        ui-manage vlan-set CamNet --zone Cameras
    DESC
    option :device, aliases: '-d', type: :string, desc: 'Device name (uses default if omitted)'
    def zone_create(name)
      create_zone(name)
    end

    desc 'zone-set NAME', 'Rename a firewall zone'
    map 'zone-set' => :zone_set
    long_desc <<~DESC
      Renames one of your own zones. NAME is its full name or a unique part of
      it. Built-in zones cannot be changed.

        ui-manage zone-set Cameras --rename Security
    DESC
    option :device, aliases: '-d', type: :string, desc: 'Device name (uses default if omitted)'
    option :rename, type: :string, desc: 'New name for the zone'
    def zone_set(name)
      rename_zone(name)
    end

    desc 'zone-delete NAME', 'Delete a firewall zone'
    map 'zone-delete' => :zone_delete
    long_desc <<~DESC
      Deletes one of your own zones. Refuses while a network is in it or one
      of your policies uses it, and lists them, or when the networks or
      policies cannot be read. Built-in zones cannot be deleted. Asks first;
      --yes skips that, and is required when there is no terminal to ask on.
    DESC
    option :device, aliases: '-d', type: :string,  desc: 'Device name (uses default if omitted)'
    option :yes,    aliases: '-y', type: :boolean, default: false, desc: 'Delete without asking'
    def zone_delete(name)
      delete_zone(name)
    end

    # The settings policy-create and policy-set share.
    def self.policy_options(required: false)
      option :device,         aliases: '-d', type: :string, desc: 'Device name (uses default if omitted)'
      option :action,         type: :string, required: required, desc: "What to do: #{FirewallPolicy::ACTIONS.join(' or ')}"
      option :from,           type: :string, required: required, desc: 'Zone the traffic comes from'
      option :to,             type: :string, required: required, desc: 'Zone the traffic goes to'
      option :from_ip,        type: :string, desc: 'Source IPv4 address or CIDR range (comma-separated for several)'
      option :to_ip,          type: :string, desc: 'Destination IPv4 address or CIDR range (comma-separated for several)'
      option :from_client,    type: :string, desc: 'Source client by name, hostname, MAC, or IP'
      option :from_port,      type: :string, desc: 'Source ports, e.g. 443, 8000-8010, or 80,443'
      option :to_port,        type: :string, desc: 'Destination ports, e.g. 443, 8000-8010, or 80,443'
      option :protocol,       type: :string, desc: "Protocol: #{FirewallPolicy::PROTOCOLS.join(', ')}"
      option :log,            type: :boolean, desc: 'Log matching traffic (--no-log to stop)'
      option :states,         type: :string,
                              desc: 'Connection states: all, or any of new, established, related, invalid (comma-separated)'
      option :return_traffic, type: :boolean, desc: 'Allow only: let replies back (--no-return-traffic to not)'
    end

    desc 'policy-create NAME', 'Create a firewall policy between two zones'
    map 'policy-create' => :policy_create
    long_desc <<~DESC
      Allows or blocks traffic from one zone to another. Needs a zone-based
      firewall (Network 9 and later). `zones` lists the zones.

        ui-manage policy-create "Cameras block LAN" --action block --from Cameras --to Internal --log

        ui-manage policy-create "Cameras to NAS" --action allow --from Cameras --to Internal --to-ip 192.168.1.9 --to-port 445 --protocol tcp

      Without an address, client, or port, a policy covers the whole zone.
      Ports need --protocol tcp, udp, or tcp_udp; the default protocol is all.

      An allow covers every connection state, and the controller adds a
      "(Return)" policy so replies can come back; --no-return-traffic leaves
      that out.

      A block covers new and invalid connections only. Your policies come
      before UniFi's own return-traffic policies, so a block on every state
      would also drop the replies to connections you allow. --states all does
      that anyway, with a warning.

      Order matters: the first matching policy decides, and a new one goes
      last among your own for its two zones. The command warns when an earlier
      policy already decides everything the new one covers. To reorder them,
      use the UniFi UI.
    DESC
    policy_options required: true
    option :disabled, type: :boolean, default: false, desc: 'Create it turned off'
    def policy_create(name)
      create_policy(name)
    end

    desc 'policy-set NAME', "Change a firewall policy's settings"
    map 'policy-set' => :policy_set
    long_desc <<~DESC
      Changes one or more settings of a policy you made, leaving the rest as
      they are. NAME is its full name or a unique part of it. UniFi's own
      (predefined) policies cannot be changed. When two policies share a name,
      the command lists them with their ids: give the id instead.

        ui-manage policy-set "Cameras to NAS" --to-ip 192.168.1.10

        ui-manage policy-set "Cameras block LAN" --no-enabled

      The settings are those of `policy-create`. Give "any" to lift a limit:
      --to-ip any, --from-client any, --to-port any.

      A new --action brings that action's own defaults for --states and
      --return-traffic, unless you give them too.
    DESC
    policy_options
    option :rename,  type: :string,  desc: 'New name for the policy'
    option :enabled, type: :boolean, desc: 'Turn the policy on (--no-enabled turns it off)'
    def policy_set(name)
      update_policy(name)
    end

    desc 'policy-delete NAME', 'Delete a firewall policy'
    map 'policy-delete' => :policy_delete
    long_desc <<~DESC
      Deletes a policy you made. UniFi's own (predefined) policies cannot be
      deleted. Asks first; --yes skips that, and is required when there is no
      terminal to ask on. To stop a policy without losing it, use
      `policy-set NAME --no-enabled`.
    DESC
    option :device, aliases: '-d', type: :string,  desc: 'Device name (uses default if omitted)'
    option :yes,    aliases: '-y', type: :boolean, default: false, desc: 'Delete without asking'
    def policy_delete(name)
      delete_policy(name)
    end

    # -------------------------------------------------------------------------
    # Management: switch ports
    # -------------------------------------------------------------------------

    desc 'port-set DEVICE:PORT', 'Put a switch port on a network (VLAN)'
    map 'port-set' => :port_set
    long_desc <<~DESC
      Sets the native network of a switch port: the network that whatever is
      plugged in lands on. DEVICE is a device's full name or a unique part of
      it; PORT is the number `ports` shows.

        ui-manage port-set "Garage Flex:2" --network Cameras --tagged none

      --tagged says what happens to every other VLAN on the port: "all" lets
      them through tagged, "none" blocks them, which suits a port with one
      ordinary device on it. Without it the port keeps what it has, and the
      command says what that is. When that is a list of VLANs it cannot read,
      or one that excludes the new network, it asks for --tagged instead.

      Refuses an uplink port, a gateway's internet port (or one it does not
      say is a LAN port), and a port with another UniFi device on it, because
      the wrong network there cuts off everything behind it. Also refuses a
      port that is turned off, which this would turn on. --force goes ahead
      anyway.
    DESC
    option :device,  aliases: '-d', type: :string,  desc: 'Controller to use (uses default if omitted)'
    option :network, type: :string, required: true, desc: 'Native network, by name'
    option :tagged,  type: :string,  desc: 'Other VLANs on the port: all or none (default: keep what the port has)'
    option :name,    type: :string,  desc: 'Name for the port'
    option :force,   type: :boolean, default: false, desc: 'Change an uplink, a port with a UniFi device on it, or one turned off'
    def port_set(port)
      assign_port(port)
    end

    desc 'port-clear DEVICE:PORT', "Remove all of a switch port's own settings"
    map 'port-clear' => :port_clear
    long_desc <<~DESC
      Removes everything set on one port — network, name, PoE mode, and any
      other setting — so it goes back to the defaults, checks that the
      controller did it, and prints what was removed. Other ports are left
      alone.

      Refuses an uplink port, a gateway's internet port (or one it does not
      say is a LAN port), a port with another UniFi device on it, and a port
      that is turned off (clearing it would turn it on), unless --force is
      given. Asks first; --yes skips that, and is required when there is no
      terminal to ask on.
    DESC
    option :device, aliases: '-d', type: :string,  desc: 'Controller to use (uses default if omitted)'
    option :yes,    aliases: '-y', type: :boolean, default: false, desc: 'Clear without asking'
    option :force,  type: :boolean, default: false, desc: 'Clear an uplink, a port with a UniFi device on it, or one turned off'
    def port_clear(port)
      clear_port(port)
    end

    # -------------------------------------------------------------------------
    # Report
    # -------------------------------------------------------------------------

    desc 'report', 'Generate a full report combining all information commands'
    long_desc <<~DESC
      Runs every information command against a single device and prints them
      together as one report: identity, health, cpu, memory, storage, firmware,
      gateway, clients, wireless experience, wlans, vlans, vpn, firewall,
      port-forwards, routes, dhcp, power, ports, port errors, admins, settings,
      alarms, and threats.

      `events` is left out: it is a raw log rather than a statement of
      configuration, and alarms and threats already carry what is actionable.
      Windowed sections cover the last 24 hours.

      The report opens with an audit summary. Run `ui-manage audit` for the
      findings themselves, and `ui-manage audit --list-checks` for what it
      looks at.

      Sections backed by an endpoint this controller or credential cannot
      read say so and the report continues.

      --anon (or --anonymous) replaces MAC addresses and IP addresses throughout
      the report with realistic-looking placeholders (and, in the identity
      section, the serial number and device ID too) — useful for sharing the
      report without exposing real network details. The same real value always
      maps to the same placeholder within one report run, so entries stay
      cross-referenceable across sections.

      --json prints the whole report as one JSON document with a key per
      section; a section the controller would not serve carries the reason
      under "unavailable" instead of its data.
    DESC
    output_options anon: 'Replace MAC addresses, IP addresses, serial number, and device ID with friendly placeholders'
    def report
      client, anon = view_context.values_at(:client, :anon)

      if options[:json]
        sections = REPORT_SECTIONS.to_h do |_, key, view|
          [key, report_section_json { send(view, client: client, anon: anon) }]
        end
        return Formatter.json(sections)
      end

      REPORT_SECTIONS.each do |label, _, view|
        report_header(label)
        send(view, client: client, anon: anon)
      end
    end

    # Each section of `report`, in order: heading, JSON key, and the view
    # that renders it.
    REPORT_SECTIONS = [
      ['Audit Summary',              'audit_summary',   :show_audit_summary],
      ['Identity',                   'identity',        :show_identity],
      ['Health',                     'health',          :show_health],
      ['CPU',                        'cpu',             :show_cpu],
      ['Memory',                     'memory',          :show_memory],
      ['Storage',                    'storage',         :show_storage],
      ['Firmware',                   'firmware',        :show_firmware],
      ['Gateway (WAN)',              'gateway',         :show_gateway],
      ['Clients',                    'clients',         :show_clients],
      ['Wireless Experience',        'wifi_experience', :show_wifi_experience],
      ['WLANs',                      'wlans',           :show_wlans],
      ['Neighbouring Access Points', 'rogue_aps',       :show_rogue_aps],
      ['Networks / VLANs',           'vlans',           :show_vlans],
      ['VPN',                        'vpn',             :show_vpn],
      ['Firewall Rules',             'firewall',        :show_firewall],
      ['Port Forwards',              'port_forwards',   :show_port_forwards],
      ['Routes & Dynamic DNS',       'routes',          :show_routes],
      ['DHCP Networks',              'dhcp',            :show_dhcp],
      ['DHCP Leases & Reservations', 'dhcp_leases',     :show_dhcp_leases],
      ['Power (PoE)',                'power',           :show_power],
      ['Ports',                      'ports',           :show_ports],
      ['Port Errors',                'port_errors',     :show_port_errors],
      ['Administrators',             'admins',          :show_admins],
      ['Site Settings',              'settings',        :show_settings],
      ['Alarms',                     'alarms',          :show_alarms],
      ['IDS/IPS Detections',         'threats',         :show_threats]
    ].freeze

    # -------------------------------------------------------------------------
    # Helpers
    # -------------------------------------------------------------------------

    private

    # The client and the anonymizer a view works with. With --anon the names
    # in use on the site are read first, so that each can be replaced.
    def view_context
      client = resolve_client
      { client: client, anon: with_client(client) { |c| SiteNames.teach(Anonymizer.new(options[:anon]), c) } }
    end

    # Resolves an --api-key value: "-" reads the key from a hidden prompt (or
    # stdin when piped) so it never appears in shell history or `ps` output.
    def read_api_key(value)
      validated_api_key(read_secret(value, prompt: 'API key: '))
    end

    # A control character in the key would be rejected by the transport anyway;
    # catching it here says so while the user is still at the prompt.
    def validated_api_key(key)
      abort 'API key must not contain control characters.' if key.match?(/[[:cntrl:]]/)
      key
    end

    # Flags whose values come from a known set. Read from the registry and the
    # renderer rather than listed here, so adding a check or a format updates
    # the completions with it.
    def completion_values
      {
        '--check'    => Audit::Registry.all.map(&:id),
        '--skip'     => Audit::Registry.all.map(&:id),
        '--severity' => Audit::Severity::ORDER,
        '--fail-on'  => Audit::Severity::ORDER,
        '--explain'  => Audit::Registry.all.map(&:id),
        '--format'   => Audit::Renderer::FORMATS,
        '--security' => WlanConfig::SECURITY.keys,
        '--pmf'      => WlanConfig::PMF_MODES,
        '--band'     => WlanConfig::BANDS + ['all'],
        '--purpose'  => NetworkConfig::PURPOSES,
        '--action'   => FirewallPolicy::ACTIONS,
        '--protocol' => FirewallPolicy::PROTOCOLS,
        '--states'   => ['all'] + FirewallPolicy::STATES.map(&:downcase),
        '--tagged'   => PortConfig::TAGGED.keys
      }
    end

    # How an unset/true/false policy value reads in output. Unset is a real
    # third state: the audit reports the controller's setting but does not
    # call it right or wrong.
    def policy_label(value)
      case value
      when true  then 'expected'
      when false then 'not expected'
      else 'unset'
      end
    end

    # Whether this network is supposed to have controller remote/cloud access
    # enabled. The audit only reports the controller's actual setting as a
    # finding when it disagrees with this, so the answer has to come from the
    # operator rather than a built-in assumption.
    def remote_access_policy
      return options[:remote_access] unless options[:remote_access].nil?

      unless $stdin.tty?
        say 'Remote access policy left unset — set it with `ui-manage policy --remote-access` ' \
            'or `--no-remote-access`.'
        return nil
      end

      say ''
      say 'Audit policy: should this controller be reachable through UniFi remote (cloud) access?'
      say 'Answer no unless you deliberately manage this network from outside it — the audit'
      say 'reports a finding whenever the controller disagrees with your answer.'
      yes?('Remote access expected? [y/N]')
    end

    # The configured device entry. The audit needs it as well as the client,
    # since the recorded policy lives here, so it is resolved once and shared.
    # The audit's headline figures, at the top of a report. The findings
    # themselves belong to `ui-manage audit`, which can rank, filter, and
    # format them; repeating them here would just make the report longer.
    def show_audit_summary(client: nil, anon: Anonymizer.new(false))
      report = run_audit(Audit::Registry.select(settings: audit_settings), audit_settings,
                         client: client)

      counts  = report.counts
      summary = {
        'checks_run'    => report.results.size,
        'passed'        => report.passed.size,
        'with_findings' => report.failed.size,
        'not_checked'   => report.skipped.size,
        'errored'       => report.errored.size
      }

      return Formatter.json(summary.merge('findings' => counts)) if options[:json]

      Formatter.kv(
        summary.map { |key, value| [key.tr('_', ' ').capitalize, value] } <<
          ['Findings', counts.empty? ? 'none' : counts.map { |s, n| "#{n} #{s}" }.join(', ')]
      )
      say ''
      say 'Run `ui-manage audit` for the findings themselves.'
    end

    # Runs the selected checks. The client is shared with the rest of the CLI,
    # so a report that already fetched an endpoint does not fetch it again.
    def run_audit(checks, settings, client: nil)
      context = Audit::Context.new(
        client:   client || resolve_client,
        device:   resolve_device,
        settings: settings
      )
      Audit::Runner.new(context: context, checks: checks).run
    rescue Client::AuthError => e
      abort "Authentication error: #{e.message}"
    rescue Client::ApiError => e
      abort "API error: #{e.message}"
    end

    def audit_settings
      Audit::Settings.new
    rescue ArgumentError => e
      abort e.message
    end

    def load_baseline(path)
      Audit::Baseline.load(path)
    rescue ArgumentError => e
      abort e.message
    end

    def save_baseline(report)
      path = Audit::Baseline.from_report(report).save(options[:save_baseline])
      warn "Baseline written to #{path}"
    rescue SystemCallError => e
      abort "Could not write baseline: #{e.message}"
    end

    def emit(text)
      return puts(text) if options[:output].nil?

      File.write(options[:output], text)
      say "Wrote #{options[:output]}"
    rescue SystemCallError => e
      abort "Could not write #{options[:output]}: #{e.message}"
    end

    def list_checks
      rows = Audit::Registry.all.map do |check|
        [check.id, check.category, check.severity, check.requires.join(', '), check.title]
      end

      Formatter.table(
        %w[Check Category Severity Requires Title],
        rows,
        title: "Audit checks (#{rows.size})",
        sort:  options[:sort]
      )
    end

    def explain_check(id)
      check = Audit::Registry.find(id)
      unless check
        abort "No check named #{id.inspect}. Run `ui-manage audit --list-checks` to see the ids."
      end

      Formatter.kv(
        [['Check', check.id], ['Title', check.title], ['Category', check.category],
         ['Severity', check.severity],
         ['Needs', check.requires.empty? ? 'nothing' : check.requires.join(', ')],
         ['Fix', check.remediation || '—']],
        title: "#{check.id}\n"
      )
      return if check.requires.empty?

      say ''
      say 'If the controller or this credential will not provide what it needs,'
      say 'this check is reported as not-checked rather than as a pass.'
    end

    def validated_category(category)
      return nil if category.nil?

      known = Audit::Registry.categories.map(&:to_s)
      return category if known.include?(category)

      raise Thor::Error, "ERROR: unknown category #{category.inspect} — use #{known.join(' or ')}."
    end

    def validated_format
      format = options[:json] ? 'json' : options[:format].to_s
      return format if Audit::Renderer::FORMATS.include?(format)

      raise Thor::Error, "ERROR: unknown format #{format.inspect} — use #{Audit::Renderer::FORMATS.join(', ')}."
    end

    def validated_severity(value, flag)
      return nil if value.nil?
      return Audit::Severity.normalize(value) if Audit::Severity.valid?(value)

      raise Thor::Error, "ERROR: unknown severity #{value.inspect} for #{flag} — " \
                         "use #{Audit::Severity::ORDER.join(', ')}."
    end

    def resolve_device
      return @resolved_device if defined?(@resolved_device)

      dev = begin
        Config.new.device(options[:device])
      rescue => e
        abort e.message
      end

      abort 'No devices configured. Run `ui-manage login HOST` to add one.' if dev.nil?

      @resolved_device = dev
    end

    def resolve_client
      dev = resolve_device

      creds =
        if dev['encrypted_api_key']
          { api_key: Encryption.decrypt(dev['encrypted_api_key']) }
        else
          { username: dev['username'], password: Encryption.decrypt(dev['encrypted_password']) }
        end

      Client.new(
        host:       dev['host'],
        site:       dev['site'] || 'default',
        verify_ssl: !!dev['verify_ssl'],
        verbose:    options[:verbose],
        timeout:    options[:timeout],
        **creds
      )
    rescue ArgumentError, OpenSSL::OpenSSLError => e
      abort "Could not decrypt stored credentials for '#{dev['name']}' (#{e.message}). " \
            'Re-run `ui-manage login` for this device.'
    end

    def with_client(client = nil)
      client ||= resolve_client
      yield client
    rescue Client::AuthError => e
      abort "Authentication error: #{e.message}"
    rescue Client::ApiError => e
      abort "API error: #{e.message}"
    end

    def report_header(label)
      puts
      puts '=' * 70
      puts label
      puts '=' * 70
    end

    # Runs one report section under --json and returns what it produced as
    # data. A view prints either one JSON document or one line saying why its
    # endpoint was unavailable; capturing either keeps the whole report a
    # single document rather than a stream of them.
    def report_section_json
      captured = StringIO.new
      original = $stdout
      $stdout  = captured
      yield
      JSON.parse(captured.string)
    rescue JSON::ParserError
      { 'unavailable' => captured.string.strip.sub(/\A[^:]*: unavailable — /, '') }
    ensure
      $stdout = original
    end

    # A configured device without its credentials — what `devices` shows.
    def device_summary(dev, default:)
      {
        'name'                   => dev['name'],
        'host'                   => dev['host'],
        'site'                   => dev['site'],
        'auth'                   => dev['encrypted_api_key'] ? 'api-key' : 'password',
        'username'               => dev['username'],
        'verify_ssl'             => !!dev['verify_ssl'],
        'remote_access_expected' => dev['remote_access_expected'],
        'default'                => default
      }
    end

    def show_port_forwards(client: nil, anon: Anonymizer.new(false))
      rules = with_client(client) { |c| c.port_forwards }
      rules = rules.select { |r| r['enabled'] } if options[:enabled]

      return Formatter.json(anon.deep_scrub(rules)) if options[:json]

      if rules.empty?
        say 'No port forwarding rules found.'
        return
      end

      rows = rules.map do |r|
        [
          anon.label(r['name']),
          Formatter.enabled_badge(r['enabled']),
          r['proto'] || 'tcp/udp',
          anon.scrub(r['src']),
          r['dst_port'],
          anon.scrub(r['fwd']),
          r['fwd_port'],
          r['log'] ? 'yes' : 'no'
        ]
      end

      Formatter.table(
        %w[Name Enabled Protocol Source Ext.Port Forward.IP Int.Port Log],
        rows,
        title: 'Port Forwarding Rules',
        sort:  options[:sort]
      )
    end

    def show_dhcp(client: nil, anon: Anonymizer.new(false))
      return show_dhcp_leases(client: client, anon: anon) if options[:leases]

      nets = with_client(client) { |c| c.networks }
      nets = nets.select { |n| n['dhcpd_enabled'] } unless options[:all]

      return Formatter.json(anon.deep_scrub(nets)) if options[:json]

      if nets.empty?
        say 'No DHCP-enabled networks found. Use --all to show all networks.'
        return
      end

      rows = nets.map do |n|
        [
          anon.label(n['name']),
          anon.scrub(n['ip_subnet'] || n['subnet']),
          anon.scrub(n['dhcpd_start']),
          anon.scrub(n['dhcpd_stop']),
          n['dhcpd_leasetime'] ? "#{n['dhcpd_leasetime']}s" : 'N/A',
          n.dig('dhcpd_dns') ? Array(n['dhcpd_dns']).map { |d| anon.scrub(d) }.join(', ') : 'default',
          n['vlan'] || n['vlan_enabled'] ? (n['vlan'] || 'yes') : 'no',
          n['purpose'] || 'corporate'
        ]
      end

      Formatter.table(
        ['Network', 'Subnet', 'DHCP Start', 'DHCP Stop', 'Lease', 'DNS', 'VLAN', 'Purpose'],
        rows,
        title: options[:all] ? 'Networks' : 'DHCP Networks',
        sort:  options[:sort]
      )
    end

    def show_dhcp_leases(client: nil, anon: Anonymizer.new(false))
      clients = with_client(client) { |c| c.dhcp_leases }

      return Formatter.json(anon.deep_scrub(clients)) if options[:json]

      reservations = clients.select { |c| c['use_fixedip'] }
      leases       = clients.select { |c| !c['use_fixedip'] && c['ip'] }
                            .sort_by { |c| ip_sort_key(c['ip']) }

      lease_table(reservations, anon, title: 'Static Reservations', ip_header: 'Reserved IP', ip_key: 'fixed_ip')
      lease_table(leases,       anon, title: 'Dynamic Leases',      ip_header: 'IP',          ip_key: 'ip')

      say 'No leases or reservations found.' if reservations.empty? && leases.empty?
    end

    def lease_table(clients, anon, title:, ip_header:, ip_key:)
      return if clients.empty?

      rows = clients.map do |c|
        [
          anon.device_name(c['name'] || c['hostname']) || '—',
          anon.mac(c['mac']),
          anon.ip(c[ip_key]),
          c['oui'] || '—',
          format_last_seen(c['last_seen'])
        ]
      end
      Formatter.table(['Name', 'MAC', ip_header, 'Vendor', 'Last Seen'], rows, title: title, sort: options[:sort])
    end

    def show_power(client: nil, anon: Anonymizer.new(false))
      devs = with_client(client) { |c| c.devices }

      return Formatter.json(anon.deep_scrub(devs)) if options[:json]

      rows = []
      devs.each do |dev|
        dev_name = anon.device_name(dev['name']) || dev['model'] || anon.mac(dev['mac'])
        ports = dev['port_table'] || []
        ports.each do |port|
          next unless port['poe_caps'] && port['poe_caps'].to_i > 0
          next if options[:active] && port['poe_power'].to_f == 0

          rows << [
            dev_name,
            port['port_idx'] || anon.port_name(port['name']),
            anon.port_name(port['name']),
            port['poe_mode'] || 'off',
            port['poe_good'] ? 'OK' : (port['poe_mode'] == 'off' ? '-' : 'FAULT'),
            port['poe_power']  ? "#{port['poe_power']}W"   : '-',
            port['poe_voltage'] ? "#{port['poe_voltage']}V" : '-',
            port['poe_current'] ? "#{port['poe_current']}A" : '-'
          ]
        end
      end

      if rows.empty?
        say 'No PoE ports found.'
        return
      end

      Formatter.table(
        %w[Device Port Name Mode Status Power Voltage Current],
        rows,
        title: 'PoE Port Power',
        sort:  options[:sort]
      )
    end

    def show_ports(client: nil, anon: Anonymizer.new(false))
      client      ||= resolve_client
      devs, clients = with_client(client) { |c| [c.devices, c.clients] }

      return Formatter.json(anon.deep_scrub(devs)) if options[:json]

      nets, unnamed = port_networks(client)
      network_names = nets&.to_h { |n| [n['_id'], anon.label(n['name'])] }
      default_name  = nets && anon.label(NetworkConfig.default_network(nets)&.fetch('name'))

      rows = []
      devs.each do |dev|
        dev_name   = anon.device_name(dev['name']) || dev['model'] || anon.mac(dev['mac'])
        port_table = dev['port_table'] || []

        port_table.each do |port|
          next if options[:up] && !port['up']

          connected = clients.select do |cl|
            cl['sw_mac'] == dev['mac'] && cl['sw_port'] == port['port_idx']
          end
          connected_names = connected.map { |cl| anon.device_name(cl['name'] || cl['hostname']) || anon.mac(cl['mac']) }

          # The switch's own MAC table (mac_table_count) is often more complete
          # than the controller's per-client port resolution — e.g. devices behind
          # an unmanaged switch are frequently seen at the hardware level but never
          # get assigned a sw_port in /stat/sta, so they're invisible to the
          # client-correlation above. Surface the gap instead of hiding it.
          unresolved = port['mac_table_count'].to_i - connected_names.size

          connected_label =
            if connected_names.any?
              lines = connected_names.dup
              lines << "+ #{unresolved} more (unresolved by controller)" if unresolved > 0
              # One device per line so multi-device ports (e.g. behind a dumb
              # switch) don't get lost in an overflowing comma-joined cell.
              lines.join("\n")
            elsif port['is_uplink']
              'Uplink'
            elsif unresolved > 0
              "#{unresolved} device(s) (unresolved by controller)"
            elsif port['up']
              'Unknown device'
            else
              '-'
            end

          rows << [
            dev_name,
            port['port_idx'],
            anon.port_name(port['name']),
            port['up'] ? 'up' : 'down',
            port_network_label(dev, port, network_names, default_name),
            format_speed(port['speed']),
            port_poe_label(port),
            connected_label
          ]
        end
      end

      if rows.empty?
        say 'No ports found.'
        return
      end

      Formatter.table(
        %w[Device Port Name Status Network Speed PoE Connected],
        rows,
        title: 'Ports',
        sort:  options[:sort]
      )
      Formatter.unavailable('Network names', anon.reason(unnamed)) if unnamed
    end

    # The networks, or nil and why they could not be read: they fill one
    # column, and the rest is worth showing without it.
    def port_networks(client)
      with_client(client) do |c|
        [c.networks, nil]
      rescue Client::ApiError => e
        [nil, e.message]
      end
    end

    def show_storage(client: nil, anon: Anonymizer.new(false))
      gw = with_client(client) { |c| c.gateway_device }

      return Formatter.json(anon.deep_scrub(gw&.dig('storage') || gw)) if options[:json]

      storage = gw&.dig('storage')

      if storage.nil? || storage.empty?
        say 'Storage information not available from this device.'
        say 'This endpoint requires UDM Pro with firmware 1.9+.'
        return
      end

      rows = storage.map do |disk|
        used  = disk['used'].to_i
        size  = disk['size'].to_i
        avail = size - used
        [
          disk['name'] || disk['mount_point'],
          disk['type'] || 'unknown',
          Formatter.bytes_human(size),
          Formatter.bytes_human(used),
          Formatter.bytes_human(avail),
          Formatter.percent(used, size),
          disk['mount_point'] || '-'
        ]
      end

      Formatter.table(
        %w[Name Type Size Used Available Use% Mount],
        rows,
        title: 'Storage',
        sort:  options[:sort]
      )
    end

    def show_memory(client: nil, anon: Anonymizer.new(false))
      gw = with_client(client) { |c| c.gateway_device }

      return Formatter.json(anon.deep_scrub(gw)) if options[:json]

      stats = gw&.dig('sys_stats') || {}
      name  = anon.device_name(gw&.dig('name')) || gw&.dig('model') || 'Gateway'

      total  = stats['mem_total'].to_i
      used   = stats['mem_used'].to_i
      buffer = stats['mem_buffer'].to_i
      free   = total - used

      if total == 0
        say "Memory information not available for #{name}."
        return
      end

      Formatter.section("Memory — #{name}")
      Formatter.kv([
        ['Total',    Formatter.bytes_human(total)],
        ['Used',     Formatter.bytes_human(used)],
        ['Buffers',  Formatter.bytes_human(buffer)],
        ['Free',     Formatter.bytes_human(free)],
        ['Usage',    Formatter.percent(used, total)]
      ])

      # Per-subsystem breakdown if available
      subsystems = gw['system-stats']
      return unless subsystems&.key?('mem')

      Formatter.section('Controller Reported')
      Formatter.kv([['Memory', "#{subsystems['mem']}%"]])
    end

    def show_cpu(client: nil, anon: Anonymizer.new(false))
      gw = with_client(client) { |c| c.gateway_device }

      return Formatter.json(anon.deep_scrub(gw)) if options[:json]

      stats = gw&.dig('sys_stats') || {}
      name  = anon.device_name(gw&.dig('name')) || gw&.dig('model') || 'Gateway'

      l1  = stats['loadavg_1']
      l5  = stats['loadavg_5']
      l15 = stats['loadavg_15']

      if l1.nil? && l5.nil? && l15.nil?
        say "CPU information not available for #{name}."
        return
      end

      Formatter.section("CPU — #{name}")
      pairs = [
        ['Load (1m)',   l1  || 'N/A'],
        ['Load (5m)',   l5  || 'N/A'],
        ['Load (15m)',  l15 || 'N/A']
      ]

      # Some firmwares report CPU % directly
      if (sys = gw['system-stats']) && sys['cpu']
        pairs << ['CPU Usage', "#{sys['cpu']}%"]
      end

      if (temps = gw['temperatures']) && temps.any?
        temps.each { |t| pairs << ["Temp (#{t['name']})", "#{t['value']}°C"] }
      end

      Formatter.kv(pairs)
    end

    def show_identity(client: nil, anon: Anonymizer.new(false))
      gw = with_client(client) { |c| c.gateway_device }

      if options[:json]
        data = anon.deep_scrub(gw)
        # These two are replaced whatever they look like.
        if anon.enabled? && data
          %w[_id device_id].each { |key| data[key] = anon.device_id(gw[key]) if data.key?(key) }
        end
        return Formatter.json(data)
      end

      if gw.nil?
        say 'No gateway device found.'
        return
      end

      name = anon.device_name(gw['name']) || gw['model'] || 'Gateway'

      Formatter.section("Identity — #{name}")
      Formatter.kv([
        ['Name',          anon.device_name(gw['name']) || 'N/A'],
        ['Model',         gw['model'] || 'N/A'],
        ['Type',          gw['type'] || 'N/A'],
        ['Serial',        anon.serial(gw['serial']) || 'N/A'],
        ['MAC Address',   anon.mac(gw['mac']) || 'N/A'],
        ['Firmware',      gw['version'] || 'N/A'],
        ['IP Address',    anon.ip(gw['ip']) || 'N/A'],
        ['Device ID',     anon.device_id(gw['_id'] || gw['device_id']) || 'N/A'],
        ['Adopted',       gw.key?('adopted') ? Formatter.enabled_badge(gw['adopted']) : 'N/A'],
        ['Uptime',        gw['uptime'] ? format_uptime(gw['uptime']) : 'N/A']
      ])
    end

    def show_gateway(client: nil, anon: Anonymizer.new(false))
      gw = with_client(client) { |c| c.gateway_device }

      return Formatter.json(anon.deep_scrub(gw)) if options[:json]

      if gw.nil?
        say 'No gateway device found.'
        return
      end

      wans = [['WAN1', gw['wan1']], ['WAN2', gw['wan2']]].select { |_, wan| wan && !wan.empty? }

      if wans.empty?
        say "No WAN/internet information available for #{anon.device_name(gw['name']) || gw['model'] || 'Gateway'}."
        return
      end

      wans.each do |label, wan|
        wan_label = anon.scrub(wan['name']) || label
        dns       = wan['dns'] ? Array(wan['dns']).map { |d| anon.ip(d) }.join(', ') : 'N/A'

        Formatter.section("Gateway — #{wan_label}")
        Formatter.kv([
          ['Status',      wan['up'] ? 'up' : 'down'],
          ['Enabled',     wan.key?('enable') ? Formatter.enabled_badge(wan['enable']) : 'N/A'],
          ['Type',        wan['type'] || 'N/A'],
          ['Public IP',   anon.ip(wan['ip']) || 'N/A'],
          ['Gateway IP',  anon.ip(wan['gateway'] || wan['gw']) || 'N/A'],
          ['Netmask',     wan['netmask'] || 'N/A'],
          ['DNS',         dns],
          ['MAC Address', anon.mac(wan['mac']) || 'N/A'],
          ['Interface',   wan['ifname'] || 'N/A'],
          ['Speed',       format_speed(wan['speed'], 'N/A')],
          ['Max Speed',   format_speed(wan['max_speed'], 'N/A')]
        ])
      end
    end

    def show_clients(client: nil, anon: Anonymizer.new(false), pattern: nil)
      client ||= resolve_client
      devs, sta = with_client(client) { |c| [c.devices, c.clients] }

      if pattern
        needle = pattern.downcase
        sta = sta.select { |c| [c['name'], c['hostname'], c['ip']].any? { |v| v.to_s.downcase.include?(needle) } }
      end

      sta = sta.select { |c| c['is_wired'] }         if options[:wired]
      sta = sta.reject { |c| c['is_wired'] }         if options[:wireless]
      sta = sta.select { |c| c['name'].to_s.empty? } if options[:unknown]
      sta = sta.select { |c| c['is_guest'] }         if options[:guest]
      sta = select_recent(sta, options[:since])
      sta = select_vlan(sta, options[:vlan], client)

      return Formatter.json(anon.deep_scrub(sta)) if options[:json]

      if sta.empty?
        say pattern ? "No clients match #{pattern.inspect}." : 'No clients found.'
        return
      end

      dev_by_mac = devs.each_with_object({}) { |d, h| h[d['mac']] = anon.device_name(d['name']) || d['model'] }
      vlan_by_id = with_client(client) { |c| c.networks }.to_h { |n| [n['_id'], n['vlan'] || 'untagged'] }

      sorted = if options[:ip]
        sta.sort_by { |c| ip_sort_key(c['ip']) }
      else
        sta.sort_by { |c| (c['name'] || c['hostname'] || '').downcase }
      end

      rows = sorted.map do |c|
        wired = c['is_wired']
        via =
          if wired
            sw = dev_by_mac[c['sw_mac']] || anon.mac(c['sw_mac']) || '—'
            c['sw_port'] ? "#{sw} port #{c['sw_port']}" : sw
          else
            ap = dev_by_mac[c['ap_mac']] || anon.mac(c['ap_mac']) || '—'
            c['essid'] ? "#{ap} (#{anon.ssid(c['essid'])})" : ap
          end

        [
          anon.device_name(c['name'] || c['hostname']) || '—',
          client_address(c, anon),
          anon.mac(c['mac']),
          wired ? 'wired' : 'wireless',
          # A network with no tag is untagged; a client the controller
          # reports on no network of its own is the one that reads '-'.
          vlan_by_id[c['network_id']] || '-',
          via,
          wired ? '-' : (c['signal'] ? "#{c['signal']} dBm" : '-'),
          format_last_seen(c['last_seen'])
        ]
      end

      Formatter.table(
        ['Name', 'IP', 'MAC', 'Type', 'VLAN', 'Connected Via', 'Signal', 'Last Seen'],
        rows,
        title: "Clients (#{rows.size})",
        sort:  options[:sort]
      )
      say "#{RESERVED_MARK.strip} reserved (static DHCP)" if rows.any? { |row| row[1].to_s.end_with?(RESERVED_MARK) }
    end

    # Marks an address the client is reserved at, so a static address shows
    # where you read the address rather than only in `dhcp --leases`. A
    # client away from its reservation is not marked: the mark says "this
    # address is fixed", not "this client has a reservation somewhere".
    def client_address(client, anon)
      address = anon.ip(client['ip']) || '—'
      return address unless client['use_fixedip'] && client['fixed_ip'] == client['ip']

      "#{address}#{RESERVED_MARK}"
    end

    # Clients first seen within the last +hours+. `first_seen` is when the
    # controller met the device, not when it last connected, so this
    # answers "what is new here" rather than "what is online".
    def select_recent(clients, hours)
      return clients if hours.nil?

      cutoff = Time.now.to_i - (hours.to_i * 3600)
      clients.select { |c| c['first_seen'].to_i >= cutoff }
    end

    # Clients on a given VLAN. Networks without a tag report no vlan at
    # all, so they answer to 0.
    def select_vlan(clients, vlan, client)
      return clients if vlan.nil?

      ids = with_client(client) { |c| c.networks }
            .select { |n| n['vlan'].to_i == vlan.to_i }
            .map { |n| n['_id'] }
      clients.select { |c| ids.include?(c['network_id']) }
    end

    # Sorts dotted-quad IPs numerically per octet; missing/invalid IPs sort last.
    def ip_sort_key(ip)
      return [256, 256, 256, 256] if ip.nil? || ip.to_s.empty?

      ip.to_s.split('.').map(&:to_i)
    rescue
      [256, 256, 256, 256]
    end

    def format_last_seen(ts)
      return '—' unless ts
      t = Time.at(ts.to_i)
      ago = (Time.now - t).to_i
      case ago
      when 0..59      then "#{ago}s ago"
      when 60..3599   then "#{ago / 60}m ago"
      when 3600..86399 then "#{ago / 3600}h ago"
      else t.strftime('%Y-%m-%d')
      end
    end

    # Formats a speed given in Mbps, switching to Gbps at 1000+ (e.g. 2500 ->
    # "2.5 Gbps", 1000 -> "1 Gbps", 100 -> "100 Mbps").
    def format_speed(mbps, none = '-')
      n = mbps.to_i
      return none if n <= 0
      return "#{n} Mbps" if n < 1000

      gbps = n / 1000.0
      gbps_str = gbps == gbps.to_i ? gbps.to_i.to_s : format('%.1f', gbps)
      "#{gbps_str} Gbps"
    end

    # The network a port is natively on. A gateway's internet port is on none
    # of them, and a port it says nothing about may be one. +names+ is nil
    # when the networks could not be read.
    def port_network_label(dev, port, names, default_name)
      return 'disabled' if PortConfig.disabled?({}, port)
      side = PortConfig.gateway_side(dev, port)
      return 'WAN' if side == :wan
      return '-' if side == :unknown || (side && port['is_uplink'])
      return '?' if names.nil?

      id   = port['native_networkconf_id'].to_s
      name = id.empty? ? (default_name || '-') : (names[id] || "unknown (#{id})")
      PortConfig.tagged_mode({}, port) == 'block_all' ? "#{name} (no tagged VLANs)" : name
    end

    def port_poe_label(port)
      return '-' unless port['poe_caps'].to_i > 0 || port['port_poe']
      return 'off' unless port['poe_enable']

      port['poe_power'].to_f > 0 ? "#{port['poe_power']}W" : 'on'
    end

    def format_uptime(seconds)
      seconds = seconds.to_i
      days, rem = seconds.divmod(86400)
      hours, rem = rem.divmod(3600)
      minutes, _ = rem.divmod(60)

      parts = []
      parts << "#{days}d" if days > 0
      parts << "#{hours}h" if hours > 0 || days > 0
      parts << "#{minutes}m"
      parts.join(' ')
    end
  end
end
