# Health & security audit — roadmap

Turning `ui-manage` from a set of read commands into a tool that can run a
full health and security audit of a UniFi-managed network.

Status key: `[x]` done · `[~]` in progress · `[ ]` not started

---

## Phase 1 — API layer  ✅ done (commit 79b3189)

- [x] Declare site-scoped endpoints as data (`NETWORK_ENDPOINTS`) and define
      the readers from it
- [x] `wlans` → `/rest/wlanconf`
- [x] `settings` → `/get/setting`
- [x] `health` → `/stat/health`
- [x] `alarms` → `/stat/alarm`, `events` → `/stat/event` (with `within`)
- [x] `ips_events` → `/stat/ips/event`
- [x] `admins` → `POST /cmd/sitemgr {cmd: get-admins}`
- [x] `rogue_aps` → `/stat/rogueap`
- [x] `routes` → `/rest/routing`, `dynamic_dns` → `/rest/dynamicdns`
- [x] `radius_profiles` → `/rest/radiusprofile`, `radius_accounts` → `/rest/account`
- [x] `port_profiles` → `/rest/portconf`
- [x] `user_groups` → `/rest/usergroup`, `dpi_apps` → `/rest/dpiapp`
- [x] `site_stats` → `POST /stat/report/daily.site`
- [x] UniFi OS endpoints (`os_system`, `os_users`) — bare JSON, no envelope
- [x] Query-param support on `network_get`; `network_post`
- [x] Per-run response cache, invalidated on write
- [x] `EndpointUnavailable` + `Client#optional` + `#degradations` — degraded
      checks when a credential or controller version won't serve an endpoint
- [x] Extract `CurlTransport` so `Client` is testable without a network
- [x] Per-device audit policy in config: `remote_access_expected`, prompted
      during `login`, viewable/changeable via `policy`
- [x] Test suite (minitest + rake), 91 tests, fake transport, temp config dir

**Verify against a real controller before Phase 4 depends on them:** the
paths for `/cmd/sitemgr`, `/rest/dpiapp`, and `/stat/ips/event` vary by
Network application version. All three are optional, so a wrong guess
degrades rather than breaks.

---

## Phase 2 — New read commands  ✅ done

Each follows the existing pattern: `desc` + `output_options` + `--sort`, with
a `show_*` helper reused by `report`. All of them read optional endpoints, so
all of them degrade with a printed reason rather than aborting.

- [x] `Redactor` — strip `x_`-prefixed and plainly-named secrets at the render
      boundary; wired into `Formatter.json` so no caller can forget
- [x] `wlans` — SSID, band, security, cipher, PMF, WPS, guest, hidden, VLAN;
      `--insecure-only`
- [x] `settings` — flattened site settings; `--section NAME`
- [x] `health` — subsystem status
- [x] `alarms` — `--within HOURS`, `--archived`
- [x] `events` — `--within HOURS`, `--type PATTERN`, `--limit N`
- [x] `threats` — IDS/IPS detections; `--within HOURS`, `--severity`
- [x] `admins` — accounts, role, super, 2FA
- [x] `rogue-aps` — `--within HOURS`, `--min-signal`, flags SSIDs matching ours
- [x] `vpn` — VPN servers/peers derived from `networkconf`
- [x] `vlans` — subnet, VLAN ID, purpose, isolation, DHCP; `--all`
- [x] `routes` — static routes + dynamic DNS
- [x] `firmware` — current vs available version per device; `--outdated`
- [x] `wifi-experience` — RSSI, SNR, retries, satisfaction; `--signal-below`
- [x] `port-errors` — RX/TX errors, drops, duplex faults; `--all`
- [x] Extend `clients` with `--unknown`, `--guest`, `--vlan N`, `--since HOURS`
- [x] Fold the new sections into `report` (events excluded — raw log)
- [x] Tests for every new view, plus report integration tests
- [x] README

Decisions taken along the way:
- `port-errors` is its own command rather than a `--errors` flag on `ports`,
  to avoid two code paths over the same port table.
- `--unknown` on `clients` means "no user-assigned name" — `/rest/user` lists
  every client ever seen, so absence from it is almost never the signal.
- Alarms have no severity field on the controller, so `alarms --severity` was
  dropped; `threats --severity` uses `inner_alert_severity` (Suricata numbers
  1 as most severe, so the rank is inverted for filtering).
- Views live in `lib/ui_manage/audit_views.rb` rather than growing `cli.rb`;
  `cli.rb` keeps only the Thor command definitions.
- `window_hours` / `record_limit` exist because `report` runs the views
  outside their own commands, where `options[:within]` is not in scope.
- Secret redaction sits in `Formatter.json` rather than each caller, so a
  new command cannot forget it. `--anon` was extended to SSIDs, device
  names, and admin identities.
- Impersonation detection on `rogue-aps` reports `?` rather than `no` when
  the WLAN list cannot be read — "unanswerable" must not read as "checked".

Still worth doing before Phase 4 leans on this data:
- [ ] Verify `/cmd/sitemgr`, `/rest/dpiapp`, `/stat/ips/event`, and the 2FA
      field name against the real controller
- [ ] `settings` output is long; a `--section` default or a summary view may
      be wanted once the audit consumes it

## Phase 3 — Check engine  ✅ done

- [x] `Audit::Check` — declarative id/title/category/severity/requires/
      remediation, `#run`, `finding(...)`, `skip!(reason)`
- [x] `Audit::Finding` — check id, severity, subject, message, evidence,
      remediation; `key` for suppression
- [x] `Audit::Context` — fetches each endpoint once per run, shared across
      checks; carries degradation reasons, thresholds, and device policy
- [x] `Audit::Registry` — subclasses self-register, filterable by id (glob),
      category, severity, and suppression
- [x] `Audit::Runner` + `Audit::Report` — runs checks, applies suppression,
      summarises, and computes an exit status
- [x] `Audit::Settings` — thresholds and suppressions from
      `~/.config/ui-manage/audit.toml`, with built-in defaults
- [x] `Audit::Severity` — info/low/medium/high/critical with ordering
- [x] Four result states, not three: pass / fail / **skip** / **error**
- [x] Five reference checks proving the mechanics end to end
- [x] Shared `WlanSecurity` and `DeviceState` modules so checks and views
      cannot disagree
- [x] 71 new tests

Decisions taken along the way:
- Four result states rather than three. A skip (data unavailable, expected)
  and an error (the check has a bug) are different facts, and conflating
  either with a pass would let "not checked" read as "fine". A check that
  raises is caught, recorded, and the run continues.
- `requires` on a check is what connects Phase 1's degradation tracking to
  the engine: the runner skips the check with the recorded reason, so no
  check body ever handles a nil endpoint.
- `skip!` exists for the other case — the endpoint answered, but the data
  does not say enough to judge (a setting the controller does not report).
- An errored check forces exit status 2 regardless of `--fail-on`: a run
  that could not complete must not report success.
- Suppression is by `check_id` or `check_id:subject`, so one accepted
  finding can be silenced without disabling the whole check.

Reference checks shipped (the rest come in Phases 4 and 5):
`wlan_encryption`, `wlan_passphrase`, `remote_access`, `device_offline`,
`device_cpu`.

**Not yet reachable from the CLI** — the `audit` command is Phase 6. The
engine is exercised through tests until then.

## Phase 4 — Security checks  ✅ done

21 security checks ship. Each is one file under `lib/ui_manage/audit/checks/`.

**Wireless**
- [x] `wlan_encryption` — open / WEP / WPA1 / TKIP / WPS, one finding per
      weakness, severity per weakness
- [x] `wlan_passphrase` — shorter than `min_passphrase_chars`
- [x] `wlan_pmf` — protected management frames disabled
- [x] `wlan_guest_network` — guest SSID mapped to a non-guest network
- [x] `rogue_ap_impersonation` — unmanaged AP broadcasting one of our SSIDs

**Perimeter**
- [x] `port_forward_sensitive` — forwards covering `sensitive_ports`
- [x] `port_forward_open_source` — forward accepting any source
- [x] `upnp_enabled`
- [x] `remote_access` — controller vs. `ui-manage policy` (Phase 3)
- [x] `controller_tls` — this tool connecting without certificate verification

**Firewall**
- [x] `firewall_permissive_rule` — any-to-any accept, critical from the WAN
- [x] `firewall_rule_logging` — blocking rules without logging (one finding
      for the set, not one per rule)
- [x] `firewall_unused_group`

**Access control**
- [x] `admin_two_factor` — critical for super admins; skips entirely when the
      controller reports no 2FA state; reports the gap at info when it
      reports for some accounts and not others
- [x] `admin_super_count` — above `max_super_admins`
- [x] `device_ssh` — enabled; password-only outranks key-based
- [x] `snmp_insecure` — v1/v2c enabled, default community string

**Threat posture**
- [x] `ips_disabled` — off, or detect-only
- [x] `ips_recent_detections` — grouped by signature
- [x] `auto_firmware_updates`
- [x] `device_unadopted` — pending adoption or failed adoption

Supporting work:
- [x] `Check#setting_value` — reads a settings field, skipping when the
      controller does not report it. Several field names may be given, since
      they drift across versions.
- [x] Shared `PortSpec` (port ranges/lists), `AdminAccount` (2FA state),
      `WlanSecurity.ssid_names`/`impersonates?`
- [x] 50 new tests

Decisions taken along the way:
- Settings-backed checks all route through `setting_value`, because the
  dangerous failure is silent: a field the controller never sent reads as
  nil, nil looks falsy, and the check would report "SSH is disabled" about a
  controller that never mentioned SSH. They skip instead.
- `firewall_rule_logging` emits one finding for the whole set. A site that
  never enabled logging would otherwise bury every other finding.
- Credentials never reach a Finding: `wlan_passphrase` reports length,
  `snmp_insecure` reports "is a default" rather than the community string.

Deferred, with reasons — worth revisiting:
- [ ] Inter-VLAN restriction between IoT/guest and trusted networks. Needs
      rules cross-referenced against networks; the most valuable check still
      missing.
- [ ] WAN-facing management (SSH/HTTPS reachable from the internet). Needs
      `WAN_LOCAL` rule analysis.
- [ ] Weak/default RADIUS shared secret. Did not want to guess the field
      name without a real controller to check against.
- [ ] Firmware with a known advisory. Needs a bundled advisory list and a
      refresh mechanism — a project of its own.
- [ ] IPS signature set staleness. No signature-date field confirmed.
- [ ] Unknown client on a trusted VLAN; IoT-OUI client on the default VLAN.
      Both are noisy without tuning, and the second needs an OUI database.
- [ ] Untrusted switch port without 802.1X or isolation.

Dropped deliberately:
- `WAN_IN` default-accept — `/rest/firewallrule` does not expose the
  per-ruleset default action.
- Disabled security-relevant rules — no way to tell "disabled by mistake"
  from "disabled deliberately"; it would be pure noise.
- SSID on the management VLAN — no reliable way to identify which network is
  the management one from the API.
- DDNS credentials in cleartext — the controller must store a usable
  credential for DDNS to work, so this is not actionable.
- Admin idle >90 days — the admin payload carries no reliable last-login
  time.

## Phase 5 — Health checks  ✅ done

18 health checks ship, bringing the registry to 39.

**Devices**
- [x] `device_offline` (Phase 3)
- [x] `device_cpu` (Phase 3)
- [x] `device_memory` — from a reported percentage or raw totals
- [x] `device_temperature` — named sensor arrays or a single field
- [x] `device_storage`
- [x] `device_recent_reboot`
- [x] `firmware_update_available`

**Uplink**
- [x] `wan_status` — down, and running on failover while the primary is up
- [x] `wan_latency` — latency and loss

**Ports**
- [x] `port_errors` — judged as a rate, not a count
- [x] `port_duplex`
- [x] `poe_budget`

**Addressing**
- [x] `dhcp_pool_exhaustion`
- [x] `subnet_overlap`
- [x] `dhcp_reservation` — duplicates and out-of-range

**Wireless**
- [x] `wifi_client_quality` — RSSI floor and retry rate
- [x] `radio_channel_overlap` — same and adjacent channels on 2.4 GHz
- [x] `radio_utilization`

Supporting work:
- [x] New thresholds: `poe_budget_percent`, `port_error_rate_percent`
- [x] `Client.gateway_of` extracted so `Context#gateway` picks the same
      device the client does
- [x] 47 new tests

Decisions taken along the way:
- `port_errors` judges an error *rate* against packets, not a raw count.
  The counters are cumulative since boot, so a raw threshold would either
  miss a failing port on a freshly rebooted device or flag every healthy
  port on one that has been up a year.
- Checks that measure something not every device reports — temperature, PoE
  budget, radio utilization — skip when *nothing* reports it, rather than
  passing. Passing would claim the fleet is cool, or under budget, when
  nothing was measured.
- A missing WAN loss figure is left alone rather than read as zero loss.
- `wifi_client_quality` groups into one finding per problem rather than one
  per client: on a busy network the individual clients change constantly and
  the actionable fact is how many there are.
- `radio_channel_overlap` treats 2.4 GHz separately, where channels are
  20 MHz wide but 5 MHz apart, so neighbours interfere even on different
  numbers. 5 and 6 GHz only overlap on an exact match.

Deferred, with reasons:
- [ ] NTP synchronisation. The settings carry the configured servers but not
      whether the clock is actually in sync.
- [ ] Site backup age. No endpoint for listing backups confirmed.
- [ ] Alarm count against a 7-day baseline. Belongs with the `--baseline`
      work in Phase 6, which is where trend comparison lives.
- [ ] Port speed below what the port and cable can carry. `speed_caps` is a
      bitmask that needs decoding against each model.

## Phase 6 — `audit` command  ✅ done

- [x] `audit [CATEGORY]` — all / `security` / `health`
- [x] `--severity LEVEL`
- [x] `--fail-on LEVEL` — exit 0 clean / 1 findings / 2 errored
- [x] `--format table|json|markdown|html`
- [x] `--check` / `--skip`, glob-friendly
- [x] `--list-checks`, `--explain ID`, `--summary`, `--all`, `--remediate`
- [x] `--anon` throughout
- [x] `--output FILE`
- [x] `--baseline FILE` / `--save-baseline FILE`, reporting what is new and
      what has been resolved
- [x] `audit` sits with `report` in its own tier in `sort_commands!`
- [x] Audit summary folded into `report`
- [x] Renderers (moved forward from Phase 7): table with severity colour,
      json, markdown, self-contained html
- [x] 44 new tests

Decisions taken along the way:
- Every renderer has a distinct "Not checked" section, and the markdown and
  html ones say in words that these are not passes. The distinction only
  matters if it survives into the output someone actually reads.
- `--baseline` reports resolved findings as well as new ones. A scheduled
  audit that only ever reports new problems never tells you anything got
  better.
- Baseline files carry a format version and are refused rather than
  misread if it does not match.
- The JSON renderer routes through `Redactor`, like every other JSON path.
- `report` gets the audit *summary* only. The findings belong to `audit`,
  which can rank and filter them.
- The test harness now applies Thor's option defaults when constructing a
  command directly, which it previously did not — tests were seeing nil
  where a real invocation sees the declared default.

## Phase 7 — Supporting work  ✅ done

- [x] Renderers — done early, in Phase 6; the `audit` command could not
      render without them
- [x] `Anonymizer` named values: `ssid`, `device_name`, `person`, `email`,
      `label`, plus replacement of any registered name wherever it appears in
      free text
- [x] Completion values for `--check`, `--skip`, `--explain`, `--severity`,
      `--fail-on`, `--format`, read from the registry
- [x] README: audit section, exit codes, `audit.toml` schema, and a check
      catalogue generated by `rake catalog` with a test that fails if it
      drifts
- [x] `--timeout` class option, threaded through to curl

Decisions taken along the way:
- The named-value work turned out to be a correctness fix, not a nicety.
  `--anon` was documented as replacing SSIDs and device names and did not:
  `scrub` only recognises the fixed shapes of IPs and MACs, and a name like
  "Guest" or "AP-Garage" has no shape to recognise. Those fields passed
  through in full. Every view that prints a name now runs it through the
  right helper, and registered names are also replaced inside audit finding
  text.
- The README catalogue is generated and guarded by a test rather than
  hand-maintained, because a table of 39 rows goes stale the first time
  someone adds a check.
- Completion values come from `Audit::Registry` and `Renderer::FORMATS`, so
  adding a check or a format updates the completions with it.

Dropped deliberately:
- Recorded JSON fixtures per endpoint. Without a real controller to record
  from, "fixtures" would be the same invented hashes the tests already use,
  with a layer of file indirection in between — no more faithful, and harder
  to read. The mechanism to record real ones now exists instead:
  `ui-manage <command> --json --anon` writes anonymised, secret-free output,
  which is exactly what a fixture should be. Worth doing against the real
  UDM Pro when convenient.

---

## Phase 8 — Management commands  ✅ done (2026-09-05)

The first writes beyond `power --on/--off`: networks (VLANs), the clients
pinned to them, and wireless network settings.

- [x] `Client` write layer: `create_network`, `update_network`,
      `delete_network`, `update_wlan`, `update_known_client`, all through one
      `network_write` that drops the response cache afterwards
- [x] `firewall_zones` — `GET /v2/api/site/{site}/firewall/zone`, optional
      (Network 9+ only); `V2_ENDPOINTS` for future v2 reads
- [x] `NetworkConfig` — subnet normalisation, default and explicit DHCP
      pools, VLAN/purpose validation, full record for a create and partial
      attributes for an update
- [x] `WlanConfig` — security modes mapped onto the same fields
      `WlanSecurity` reads back, bands, PMF, passphrase rules
- [x] `FirewallZone` — shared by the `vlans` view (new Zone column), the
      `wlan_guest_network` check (a Hotspot-zone network is guest treatment),
      and the management commands
- [x] `vlan-create`, `vlan-set`, `vlan-delete`
- [x] `pin`, `unpin`, `pins` — the per-client network override
- [x] `wlan-set`
- [x] 55 new tests, plus `perform` in the test harness for asserting on what
      a write sent (and that a refusal sent nothing)
- [x] README: "Managing the network"

Decisions taken along the way:
- Every refusal happens before the write. Name resolution is exact-or-unique
  and never matches a WAN network; values are validated in `NetworkConfig` /
  `WlanConfig` first; a VLAN tag or name already in use is refused; and
  `vlan-delete` refuses while a WLAN or pinned client still references the
  network (since Phase 11 also a switch port or a custom zone policy). The tests assert that each refusal made no non-GET request.
- Updates send only the fields given. The controller merges a partial PUT,
  and resending the whole record would write stale values back over anything
  changed elsewhere in the meantime.
- `--guest` on `vlan-create` means the Hotspot zone on a zone-based
  controller and the legacy `guest` purpose on an older one, because those
  are the two mechanisms that actually block a guest network from the LAN.
  It does *not* also set "Isolate Network": the UDM Pro answers
  `api.err.NetworkIsolationAppliedOnNonCorporateNetwork` to that, because it
  rewrites the purpose of a Hotspot-zone network to `guest` itself. (An
  earlier draft sent both, and the first live create failed on it.)
- `NetworkConfig.build` treats an unset flag (nil) as the LAN default. The
  first live create came out with DHCP off because the CLI passed the
  unset `--dhcp` flag straight through and it overrode the default.
- `WlanSecurity.generation` now checks transition mode before WPA3-only.
  The controller sets `wpa3_support` alongside `wpa3_transition`, so an
  SSID still admitting WPA2 clients was labelled WPA3-PSK.
- The passphrase is never echoed: `wlan-set` reports "passphrase: updated",
  and `--passphrase -` reads it from a hidden prompt or stdin.

Verified against the UDM Pro (Network 10.6) on 2026-09-05 with a throwaway
VLAN 4001: `POST /rest/networkconf` with `firewall_zone_id` puts the network
in the zone (the zone's `network_ids` follows without a separate zone
update); partial `PUT /rest/networkconf/{id}` merges; `DELETE` removes it.
`PUT /rest/wlanconf/{id}` and `PUT /rest/user/{id}` are the same REST
family and were not separately exercised — the first real `wlan-set` and
`pin` will confirm them.

Deferred:
- [ ] `wlan-create` / `wlan-delete`. A new WLAN needs `ap_group_ids` (from
      `/v2/api/site/{site}/apgroups`) and `usergroup_id`, neither read yet.
- [x] Switch-port VLAN assignment — done in Phase 11 as `port-set`, through
      `native_networkconf_id` rather than a port profile. The untrusted-port
      check deferred in Phase 4 could now read the same data.
- [ ] Whether `is_guest` on a WLAN does anything beyond the hotspot portal
      on a zone-based controller; the README describes it as the
      controller's guest policy, which is what it is documented as.

---

## Phase 9 — DHCP reservations  ✅ done (2026-09-05)

Setting the other half of what `dhcp --leases` and the `dhcp_reservation`
check already read: a client's fixed address.

- [x] `reserve CLIENT IP` / `unreserve CLIENT`, on the same
      `PUT /rest/user/{id}` as `pin` (`use_fixedip`, `fixed_ip`,
      `network_id`)
- [x] The address picks its own network: the LAN whose subnet contains it,
      or `--network NAME` when subnets overlap
- [x] Refusals before the write, as in Phase 8: a non-IPv4 address, an
      address outside every network (or outside the named one), the
      gateway, network, and broadcast addresses, and an address another
      client already reserves
- [x] A client currently holding the address on a dynamic lease is a note,
      not a refusal — the reservation is right, the collision clears when
      that lease expires
- [x] Address validation reuses `NetworkConfig.ipv4`
- [x] 11 new tests; README: "Reserving a static IP address"

Decisions taken along the way:
- `unreserve` sends only `use_fixedip: false` and leaves `fixed_ip` on the
  record, which is what the controller's own UI does; every reader here
  (the `dhcp --leases` view, the `dhcp_reservation` check) requires the
  flag beside the address, so nothing sees a stale reservation.
- `network_id` is sent with the address. The controller stores a
  reservation against a network, and `dhcp_reservation` reads that field
  to tell an out-of-range reservation from a valid one.

Not verified live yet: `PUT /rest/user/{id}` with the fixed-IP fields —
the same request `pin` makes, still unexercised against the UDM Pro.

Read against the UDM Pro on 2026-09-05: every reservation the controller's
own UI made carries no `network_id` at all on `/rest/user`, though
`/stat/sta` reports one. `reserve` writes the field, so re-running it over
an existing reservation is what makes `dhcp_reservation` able to
range-check it — the case the "recording the network it belongs to"
message covers.

---

## Phase 10 — Naming clients  ✅ done (2026-09-05, VLAN column 2026-09-10)

- [x] `client-set CLIENT --name NAME`, named for the `vlan-set` / `wlan-set`
      family rather than a bare `rename`, so per-client settings have a home
      to grow into
- [x] `--name ""` clears it: `name` empty and `noted` false together, which
      is the pair UniFi keeps — `noted` is what marks a client as one
      somebody has named, whatever hostname it reports
- [x] An unchanged name is a no-op with a message, as `unpin` and `reserve`
      are
- [x] `clients` marks a reserved address with ` *` and prints a legend under
      the table when any row carries one; `/stat/sta` already reports
      `use_fixedip` and `fixed_ip`, so no extra request
- [x] `clients` gained a VLAN column, from the same `networks` read the
      `--vlan` filter already made (cached, so no second request when both
      run). A network with no tag reads `untagged`; `-` is for a client on
      a network the controller no longer has
- [x] 8 new tests; README: "Naming a client"

The mark goes on the address, not the client: a client sitting away from
its reservation is left unmarked, because ` *` claims that *this address*
is fixed.

---

## Phase 11 — Firewall zones, policies, and switch ports  ✅ code done, partly run live (2026-12-30)

- [x] `Client` v2 writes: bare objects and empty bodies are read correctly,
      the cache is dropped, and an update re-reads the record and sends all of
      a policy, or the three fields a zone update takes
- [x] One helper for `port_overrides`: re-read the device, change one entry,
      send the list. `power --on/--off` now uses it too
- [x] `FirewallPolicy` and `PortConfig` — the rules, as pure functions
- [x] `zones`, `zone-create`, `zone-set`, `zone-delete`
- [x] `firewall` shows zone policies; `policy-create`, `policy-set`,
      `policy-delete`
- [x] `ports` gained a Network column; `port-set`, `port-clear`
- [x] `firewall_permissive_rule` and `firewall_rule_logging` judge zone
      policies; `firewall_unused_group` skips on a zone controller. All three
      used to pass there, having read only the empty legacy list
- [x] `pin` points wired clients to `port-set`
- [x] Tests; README: "Switch ports" and "Firewall zones and policies"

Decisions taken along the way:
- An empty legacy rule list never reads as "no rules" when the policies could
  not be read. A controller is taken as zone-based when it returns at least
  one policy, since UniFi always adds its own. Where neither the policy nor
  the zone endpoint exists, the legacy rules are the whole firewall and are
  shown and audited as before.
- A block covers NEW and INVALID only. Custom policies (index 10000 and up)
  come before the predefined return-traffic ones (30000), so a block on every
  state would drop replies to allowed connections.
- The warning about an earlier policy compares only what it can be sure of. It
  does not compare a client with an address, or a network with either.
- A new action in `policy-set` resets the states and return traffic to that
  action's defaults. Repeating the action a policy already has does not.
- IPv6 addresses and START-STOP address ranges are refused: no stored policy
  with either has been seen, so their form would be a guess.
- Names shared by two records are refused everywhere (networks, WLANs,
  devices, zones, policies, clients). Before, the first one was taken. The
  refusal lists the ids, and an id is accepted in place of a name; for
  clients it lists MAC addresses. A name typed in the exact letter case wins
  over one that differs in case.
- `port-set` and `port-clear` refuse a port that is turned off
  (`forward: disabled`), because both would turn it on.
- On a gateway, `port-set` and `port-clear` refuse every port whose
  `network_name` is not "lan". A missing one is unknown, so it is refused too.
- Names are read before a write, so a failed read afterwards cannot make a
  command that worked look like one that failed. After a change of zones the
  policy's index is read again; when it cannot be, the order is called
  uncertain.
- Zones with neither policies nor older rules count as "policies not read":
  a zone-based firewall always has some of its own. So do zones with only
  older rules once one of the zones is custom.
- Any error from the policy list means "not read" to the views and the audit,
  which say so and go on. A command that writes stops at it.
- A list endpoint that answers with anything but a list is unavailable, never
  empty. `zone-delete` and `vlan-delete` refuse when what could use the zone
  or network was not read. For `vlan-delete` the policies and port profiles
  are the exception: it says so and goes on.
- `firewall_permissive_rule` also counts an end that covers everything in
  other words: `0.0.0.0/0`, two halves of it, ports 1-65535, or "everything
  except".

Read from the UDM Pro (Network 10.6), 2026-12-30: the fields that say what a
port leads to, `uplink` and `last_uplink` (`uplink_mac`,
`uplink_remote_port`, `port_idx`) and `lldp_table` (`chassis_id`,
`local_port_idx`; confirmed as the raw key). A gateway's own `uplink` has a
`port_idx` and no `uplink_mac`, and its `last_uplink` is null. The
`port_table` rows of a gateway carry `network_name`: "wan" or "wan2" on
an internet port, "lan" on a LAN port. A standby internet port has `is_uplink`
false, so `network_name` is all that tells.

**Verified live** on the same controller, 2026-12-30, with throwaway objects:
- [x] `POST` and `DELETE` on `/firewall/zone`. A new custom zone brings
      predefined policies of its own, which go away with it
- [x] `PUT /firewall/zone/{id}` accepts `_id`, `name`, and `network_ids`,
      and replies with the full bare record. The full record as
      read gets HTTP 400 (`Unrecognized field "attr_no_edit"`); without `_id`
      it is HTTP 500
- [x] `PUT /firewall-policies/{id}` with the full record as read, `hits` and
      `last_hit` included, and also without the server-side keys
- [x] `DELETE /firewall-policies/{id}`
- [x] `POST /firewall-policies` without an `index`: the first policy of a zone
      pair gets 10000
- [x] `port-set`, with `--tagged none` and `--tagged all`, on empty ports
- [x] `PUT /rest/device/{id}` with an empty `port_overrides` list is accepted
      and ignored. An entry with only `port_idx` puts the port back to the
      defaults; the controller then stores the default network and
      `forward: all` in it. `port-clear` sends that and reads the port again

**Not verified live:**
- [ ] `port-set` and `port-clear` with `--force`
- [ ] `zone-set` on a zone that has networks: that they stay in it
- [ ] That a policy `PUT` replaces the whole object
- [ ] That a second new policy goes last among the custom ones for its zones
- [ ] What happens to the "(Return)" policy when its allow is changed, turned
      into a block, or deleted, and whether it is marked predefined
- [ ] Policy fields read or cleared here that no stored policy has shown yet:
      `matching_target` `NETWORK` with `network_ids`,
      `match_opposite_networks`, `ip_group_id`, `port_group_id`; and a POST
      body carrying `predefined: false`
- [ ] Several addresses in `ips`, CIDR ranges, and port lists in `port`
- [ ] That an emptied entry also resets settings other than the name, network,
      and tagged VLANs, and that `forward: disabled` is how a port is turned
      off
- [ ] That a port profile (`portconf_id`) wins over the port's own network,
      and that a profile names its networks with the same keys as a port
- [ ] Whether a gateway LAN port still reports `network_name` "lan" after its
      network is changed. If not, `port-set` and `port-clear` would then ask
      for `--force`, and `ports` would show `-` for it
- [ ] The `mode` values of a policy's `schedule` other than `ALWAYS`, and the
      fields that hold its times, which are not shown
- [ ] That `match_ip_sec: true` means "IPsec traffic only". Another field may
      turn it into "all but IPsec"; none is read here
- [ ] That `excluded_networkconf_ids` is the field in which a port lists the
      VLANs it does not carry
- [ ] Aggregated uplinks: the second port of a pair may not be seen as an
      uplink, and then `port-set` and `port-clear` would not ask for `--force`

Deferred:
- [ ] Reordering policies
- [ ] How a policy refers to a firewall group, which
      `firewall_unused_group` needs before it can judge a zone controller
- [ ] `traffic-flows`
- [x] Older audit checks, such as `dhcp_reservation`, and `dhcp --leases` show
      names or addresses with `--anon`

---

## Still open

Nothing blocking.


- [x] Verified against the UDM Pro (UniFi OS 5.1, Network 10.6), 2026-09-05:
      `/cmd/sitemgr get-admins` answers 400 `api.err.Invalid`, and
      `/stat/alarm`, `/stat/event`, and `/stat/ips/event` answer 404 — all
      four are gone. Administrators now come from `GET /api/stat/admin`
      (controller-wide, narrowed to the site); alarms, events, and threats
      from `POST /v2/api/site/{site}/system-log/all`, which takes
      `categories` and `severities` filters and returns templated messages.
      The legacy endpoints remain as a fallback for older controllers.
      `/api/users` is also gone; console users are at
      `/proxy/users/api/v2/users`. Neither admin endpoint carries a 2FA field,
      so `admin_two_factor` skips on this controller.
- [ ] Verify `/rest/dpiapp` and the `super_cloudaccess` settings key against
      the real controller.
- [ ] Confirm the shape of a system-log SECURITY entry once the controller
      has logged one: `ips_recent_detections` and `threats` read source and
      destination addresses from the legacy field names only.
- [x] `--anon` let names through in many views, tables and `--json` alike.
      `SiteNames` now reads every name in use first, and `deep_scrub` goes by
      field name. `dhcp`, `power`, `storage`, `memory`, `cpu`, and
      `port-forwards` had no `--anon` and silently ignored it. Every command
      is tested against one site full of names (`test/anon_leaks_test.rb`)
- [x] `syslog_key` and `lcm_tracker_seed` were printed by every `--json` view of
      a device
- [ ] Inter-VLAN restriction between IoT/guest and trusted networks — the
      most valuable check still missing (Phase 4 deferral).
- [ ] WAN-facing management exposure, via `WAN_LOCAL` rule analysis.
- [ ] Firmware advisory list, with a refresh mechanism.
- [ ] `--baseline` could grow a `--baseline-age` warning, so a stale
      baseline does not quietly suppress findings forever.
