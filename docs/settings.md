# Configuration reference

Generated from the settings schema (`lib/mail_on_rails/settings.rb`).
Precedence: gem default < environment variable < initializer override < settings table (dynamic only).

- **dynamic** settings accept database overrides from the admin Settings page and apply to running servers without a restart.
- **static** settings are read at boot from ENV or `config.mail_on_rails.setting_overrides`.

## smtp_limits

| Setting | Type | Default | ENV | Scope | Description |
| --- | --- | --- | --- | --- | --- |
| `smtp_max_conn` | integer | 100 | `SMTP_MAX_CONN` | dynamic | Process-wide concurrent SMTP connection cap |
| `smtp_max_conn_per_ip` | integer | 10 | `SMTP_MAX_CONN_PER_IP` | dynamic | Concurrent SMTP connections allowed per peer IP (IPv6: per /64) |
| `smtp_auth_lockout_failures` | integer | 10 | `SMTP_AUTH_LOCKOUT_FAILURES` | dynamic | Failed AUTHs before an IP (IPv6: a /64) is locked out |
| `smtp_auth_lockout_seconds` | integer | 900 | `SMTP_AUTH_LOCKOUT_SECONDS` | dynamic | How long an SMTP auth lockout lasts |
| `smtp_conn_rate` | integer | 60 | `SMTP_CONN_RATE` | dynamic | SMTP connections per IP (IPv6: per /64) per window before tarpitting |
| `smtp_conn_rate_window` | integer | 60 | `SMTP_CONN_RATE_WINDOW` | dynamic | Window for the SMTP connection rate, seconds |
| `smtp_send_quota` | integer | 200 | `SMTP_SEND_QUOTA` | dynamic | Recipients an authenticated account may send per window, across every listener and the web composer (durable when the database is reachable) |
| `smtp_send_quota_window` | integer | 3600 | `SMTP_SEND_QUOTA_WINDOW` | dynamic | Window for the send quota, seconds |
| `smtp_trace` | boolean | false | `SMTP_TRACE` | dynamic | Log full SMTP protocol traces (new connections) |
| `smtp_session_seconds` | integer | 3600 | `SMTP_SESSION_SECONDS` | static | Absolute SMTP session lifetime, seconds (boot-only) |

## imap_limits

| Setting | Type | Default | ENV | Scope | Description |
| --- | --- | --- | --- | --- | --- |
| `imap_max_conn` | integer | 100 | `MAIL_ON_RAILS_IMAP_MAX_CONN` | dynamic | Process-wide concurrent IMAP connection cap |
| `imap_max_conn_per_ip` | integer | 10 | `MAIL_ON_RAILS_IMAP_MAX_CONN_PER_IP` | dynamic | Concurrent IMAP connections allowed per peer IP (IPv6: per /64) |
| `imap_auth_lockout_failures` | integer | 10 | `MAIL_ON_RAILS_IMAP_AUTH_LOCKOUT_FAILURES` | dynamic | Failed logins before an IP (IPv6: a /64) is locked out |
| `imap_auth_lockout_seconds` | integer | 900 | `MAIL_ON_RAILS_IMAP_AUTH_LOCKOUT_SECONDS` | dynamic | How long an IMAP auth lockout lasts |
| `imap_conn_rate` | integer | 60 | `MAIL_ON_RAILS_IMAP_CONN_RATE` | dynamic | IMAP connections per IP (IPv6: per /64) per window before tarpitting |
| `imap_conn_rate_window` | integer | 60 | `MAIL_ON_RAILS_IMAP_CONN_RATE_WINDOW` | dynamic | Window for the IMAP connection rate, seconds |
| `imap_idle_poll` | integer | 30 | `MAIL_ON_RAILS_IMAP_IDLE_POLL` | dynamic | How often an idling IMAP session re-checks the store, seconds |
| `imap_trace` | boolean | false | `MAIL_ON_RAILS_IMAP_TRACE` | dynamic | Log full IMAP protocol traces (new connections) |
| `imap_max_line` | integer | 65536 | `MAIL_ON_RAILS_IMAP_MAX_LINE` | static | Cap on a single IMAP command line, bytes (boot-only) |
| `imap_session_seconds` | integer | 86400 | `MAIL_ON_RAILS_IMAP_SESSION_SECONDS` | static | Absolute IMAP session lifetime, seconds (default 24h - clients reconnect transparently, and a hijacked TCP session must not outlive the process; boot-only) |
| `imap_append_fail_closed` | boolean | true | `MAIL_ON_RAILS_IMAP_APPEND_FAIL_CLOSED` | dynamic | Refuse IMAP APPEND (and the web-UI import that mirrors it) when the virus scanner is unreachable, instead of storing the message flagged unscanned (default on, mirroring the SMTP edge's 451; set 0 to keep mail clients working through a scanner outage) |

## filtering

| Setting | Type | Default | ENV | Scope | Description |
| --- | --- | --- | --- | --- | --- |
| `smtp_sender_auth` | boolean | true | `SMTP_SENDER_AUTH` | dynamic | Verify SPF/DKIM/DMARC on unauthenticated inbound mail |
| `smtp_dmarc_enforce` | boolean | true | `SMTP_DMARC_ENFORCE` | dynamic | Reject at SMTP time when DMARC p=reject fails (default on; set 0 to log-only while soaking) |
| `smtp_sender_auth_fail_closed` | boolean | true | `SMTP_SENDER_AUTH_FAIL_CLOSED` | dynamic | Tempfail (451) unauthenticated inbound mail when DMARC evaluation hits a transient DNS error while enforcement is on, instead of accepting with a temperror stamp - a DNS outage must not become a spoofing window (default on; set 0 to accept-and-stamp through DNS outages) |
| `smtp_rbl_zones` | list | (empty) | `SMTP_RBLS` | dynamic | DNSBL zones checked for unauthenticated senders (empty disables) |
| `smtp_rbl_cache_ttl` | integer | 600 | `SMTP_RBL_CACHE_TTL` | dynamic | DNSBL verdict cache lifetime, seconds |
| `smtp_clamav_addr` | addr |  | `SMTP_CLAMAV_ADDR` | dynamic | clamd address (host:port) for virus scanning (empty disables) |
| `smtp_clamav_timeout` | integer | 10 | `SMTP_CLAMAV_TIMEOUT` | dynamic | clamd scan timeout, seconds |
| `smtp_clamav_optional` | boolean | false | `SMTP_CLAMAV_OPTIONAL` | static | Allow the mail servers to boot in production with no clamd address - an explicit opt-out of virus scanning; without it an empty SMTP_CLAMAV_ADDR fails the production boot (boot-only) |
| `smtp_rspamd_addr` | addr |  | `SMTP_RSPAMD_ADDR` | dynamic | rspamd worker address (host:port) for spam analysis (empty disables) |
| `smtp_rspamd_controller_addr` | addr |  | `SMTP_RSPAMD_CONTROLLER_ADDR` | dynamic | rspamd controller address (host:port, usually port 11334) for Bayes learning when a message is filed into or out of Junk; needs smtp_rspamd_password (empty disables learning) |
| `smtp_rspamd_timeout` | integer | 10 | `SMTP_RSPAMD_TIMEOUT` | dynamic | rspamd HTTP timeout, seconds |
| `smtp_rspamd_password` | string |  | `SMTP_RSPAMD_PASSWORD` | static | rspamd controller password (boot-only) |
| `smtp_rspamd_fail_closed` | boolean | true | `SMTP_RSPAMD_FAIL_CLOSED` | dynamic | Reject authenticated submission when rspamd is unreachable, instead of accepting unscored (inbound always fails open; default on, set 0 to fail open) |
| `mailroom_dmarc_enforce` | string | enforce | `MAILROOM_DMARC_ENFORCE` | dynamic | File DMARC p=reject failures into Junk: log, enforce, or off |
| `mailroom_require_seal` | boolean | true | `MAILROOM_REQUIRE_SEAL` | dynamic | Drop inbound email whose trusted routing/auth headers lack a valid internal seal |
| `mailroom_seal_max_age` | integer | 21600 | `MAILROOM_SEAL_MAX_AGE` | dynamic | How long an ingress seal stays valid, seconds - the replay window for a captured sealed message, and the routing-job backlog the mailroom will still accept (default 6h; raise it during backlog recovery instead of disabling MAILROOM_REQUIRE_SEAL) |

## reporting

| Setting | Type | Default | ENV | Scope | Description |
| --- | --- | --- | --- | --- | --- |
| `report_reporter_allowlist` | list | google.com, microsoft.com, staff@hotmail.com, dmarc.yahoo.com, arf.mail.yahoo.com, corp.mail.ru | `MAIL_ON_RAILS_REPORT_REPORTER_ALLOWLIST` | dynamic | Reporters trusted to trigger fbl@/dmarc@/tls-rpt@ report ingestion. An entry is an exact From: address (`local@domain`) or a domain (which also trusts its subdomains); never list a mailbox provider's consumer domain whole - name the reporter's address. Empty trusts none. The report itself must also pass DMARC. Reports from anyone else are still delivered to the mailbox; only the automated action is skipped. A complaint (fbl@) additionally only suppresses an address this server delivered mail to in the last 30 days. Bounce (VERP-signed) and unsubscribe (token-signed) ingestion are authenticated separately and are not gated by this list |

## outbound

| Setting | Type | Default | ENV | Scope | Description |
| --- | --- | --- | --- | --- | --- |
| `outbound_limit` | integer | 1000 | `MAIL_ON_RAILS_OUTBOUND_LIMIT` | dynamic | Outbound deliveries drained per queue run |
| `smtp_dkim_required` | boolean | true | `SMTP_DKIM_REQUIRED` | dynamic | Defer outbound mail from a hosted domain when DKIM signing fails, instead of sending it unsigned (default on - the queue retries with backoff and bounces on exhaustion; domains with no Domain record are never held to this; set 0 to send unsigned on signing failure) |
| `mta_sts` | boolean | true | `MAIL_ON_RAILS_MTA_STS` | dynamic | Honor recipient MTA-STS policies when delivering |
| `dane` | boolean | true | `MAIL_ON_RAILS_DANE` | dynamic | Honor recipient DANE/TLSA records when delivering |
| `mta_sts_max_age` | integer | (none) | `MAIL_ON_RAILS_MTA_STS_MAX_AGE` | dynamic | Published MTA-STS policy max_age, seconds (blank: mode-based default) |
| `mta_sts_mode` | string | enforce | `MAIL_ON_RAILS_MTA_STS_MODE` | static | Published MTA-STS policy mode (boot-only) |
| `dkim_selector` | string | rail | `MAIL_ON_RAILS_DKIM_SELECTOR` | static | DKIM selector for signing and published DNS (boot-only) |
| `smarthost` | addr | (none) | `MAIL_ON_RAILS_SMARTHOST` | static | Relay all outbound mail through host[:port] instead of direct MX (boot-only) |
| `smarthost_user` | string | (none) | `MAIL_ON_RAILS_SMARTHOST_USER` | static | Smarthost AUTH user (boot-only) |
| `smarthost_password` | string | (none) | `MAIL_ON_RAILS_SMARTHOST_PASSWORD` | static | Smarthost AUTH password (boot-only) |
| `smarthost_tls` | string | opportunistic | `MAIL_ON_RAILS_SMARTHOST_TLS` | static | Smarthost transport security: opportunistic, starttls (required+verified), or smtps (boot-only) |
| `smtp_outbound_require_verified_tls` | boolean | true | `SMTP_OUTBOUND_REQUIRE_VERIFIED_TLS` | dynamic | Require verified STARTTLS for all direct outbound delivery, not just DANE/MTA-STS hosts (default on; set 0 for opportunistic delivery while TLS-RPT soaks) |
| `dns_nameservers` | list | (empty) | `MAIL_ON_RAILS_DNS_NAMESERVERS` | static | Nameservers the mail DNS client queries instead of /etc/resolv.conf. DNSSEC for DANE is validated in-process against the IANA root trust anchor, so no nameserver needs to be trusted - Docker's embedded stub works fine (boot-only) |
| `dns_fallback_nameservers` | list | 8.8.8.8, 1.1.1.1 | `MAIL_ON_RAILS_DNS_FALLBACK_NAMESERVERS` | static | Public resolvers tried for DNSSEC queries only after every dns_nameservers upstream fails - some local stubs cannot serve large answers like the root DNSKEY RRset. Validation stays in-process, so these need no trust; set empty to never query third parties (boot-only) |

## auth_bruteforce

| Setting | Type | Default | ENV | Scope | Description |
| --- | --- | --- | --- | --- | --- |
| `auth_window` | integer | 900 | `MAIL_ON_RAILS_AUTH_WINDOW` | dynamic | Failure-counting window for the auth throttle, seconds |
| `auth_max_ip_failures` | integer | 20 | `MAIL_ON_RAILS_AUTH_MAX_IP_FAILURES` | dynamic | Failures per IP within the window before blocking |
| `auth_max_account_failures` | integer | 10 | `MAIL_ON_RAILS_AUTH_MAX_ACCOUNT_FAILURES` | dynamic | Failures per account within the window before blocking |
| `auth_ip_block` | integer | 900 | `MAIL_ON_RAILS_AUTH_IP_BLOCK` | dynamic | IP block duration, seconds |
| `auth_account_block` | integer | 300 | `MAIL_ON_RAILS_AUTH_ACCOUNT_BLOCK` | dynamic | Account block duration, seconds |
| `auth_auto_ban` | boolean | false | `MAIL_ON_RAILS_AUTH_AUTO_BAN` | dynamic | Permanently ban the source IP of a failed SMTP/IMAP login (a banned-IP row like a manual ban: every listener and the web login refuse it until it is removed on the auth attempts page). No exceptions - your own devices included, so a stale password on your phone bans your own address (default off; the temporary throttle applies either way) |
| `auth_auto_ban_failures` | integer | 1 | `MAIL_ON_RAILS_AUTH_AUTO_BAN_FAILURES` | dynamic | Failed logins from one IP within the window before auth_auto_ban bans it (1 = the first failure) |
| `auth_log_passwords` | boolean | false | `MAIL_ON_RAILS_AUTH_LOG_PASSWORDS` | dynamic | Keep the password from every failed login, whether or not the address exists here, and show it on the auth attempts page, so a guess can be checked against old or breached passwords. Only plaintext logins carry one (SMTP/IMAP PLAIN and LOGIN, the web sign-in); SCRAM never reveals it, and noise past the per-IP cap keeps none. Encrypted at rest and pruned with the row. Most failures on real addresses are people mistyping, so this stores working credentials for these mailboxes (default off) |
| `login_allowed_countries` | list | (empty) | `MAIL_ON_RAILS_LOGIN_ALLOWED_COUNTRIES` | dynamic | Two-letter country codes (CA, US, ...) whose addresses may log in over SMTP submission and IMAP. A login from anywhere else fails as if the password were wrong, whatever the password. It still counts as a failed login: it is throttled, shown on the auth attempts page as "outside allowlist" ("right password" when it would have worked - that password is known to someone else), and with auth_auto_ban on its address is banned. Incoming mail on port 25 and the web UI's sign-in are not restricted, but a banned address is refused there too: if you lock yourself out abroad, change this from another network. A country is where the address block is registered with the internet registries (refreshed weekly), not always where its user sits: a VPN, a satellite link or a foreign-registered provider can put you outside your own country - add such networks to login_allowed_networks. Loopback (login_allowlist_exempt_networks) and canary accounts are exempt; private and container addresses are not. Empty = no country restriction (default). Until the listed countries' ranges have been downloaded the country part is not in force: with no login_allowed_networks nothing is refused; with some, only those networks can log in, and a login from anywhere else fails without being banned (it may well be from a listed country). An import that would drop a country's ranges to none, or by more than a tenth, is refused and the previous ranges stay |
| `login_allowed_networks` | list | (empty) | `MAIL_ON_RAILS_LOGIN_ALLOWED_NETWORKS` | dynamic | Addresses or CIDR ranges that may always log in over SMTP and IMAP, on top of login_allowed_countries: servers of yours that read a mailbox over IMAP or send through submission, an office or VPN address. Set on its own (no countries), these are the only addresses whose logins can succeed. Private addresses count like any other: a container or a tunnel endpoint that logs in must be listed |
| `login_allowlist_exempt_networks` | list | 127.0.0.0/8, ::1 | `MAIL_ON_RAILS_LOGIN_ALLOWLIST_EXEMPT_NETWORKS` | dynamic | Source addresses or CIDR ranges the login allowlist (login_allowed_countries / login_allowed_networks) never refuses: loopback by default. Private and container-network addresses are NOT exempt - anything that shares a private network with the mail server would otherwise count as inside. If the listeners sit behind a proxy or NAT that hides client addresses (every client arrives as one private address), the allowlist cannot tell clients apart: list that address here, which lets everyone behind it in, or leave the allowlist off. A value set here replaces the default, so keep loopback in it if something on the host logs in. Automatic bans still never cover a local/private address |
| `conn_reserve_percent` | integer | 20 | `MAIL_ON_RAILS_CONN_RESERVE_PERCENT` | dynamic | Share of each listener's connection cap (smtp_max_conn, imap_max_conn), in percent, kept for sources that logged in successfully within honeypot_collateral_days, are inside login_allowed_networks, or are local/private addresses. Every other source can only fill the rest, so strangers holding connections open cannot shut the owner's mail clients out. A source that only delivered mail in that time counts with the strangers here (0 keeps nothing back; at most 90) |
| `max_conn_per_unknown_ip` | integer | 3 | `MAIL_ON_RAILS_MAX_CONN_PER_UNKNOWN_IP` | dynamic | Concurrent connections, per protocol, from one address (IPv6: one /64) that has neither logged in nor delivered mail within honeypot_collateral_days; a source that has gets smtp_max_conn_per_ip / imap_max_conn_per_ip (which also caps this). A mail client on a network it has not used before is held to this until its first login lands, a few seconds |

## retention

| Setting | Type | Default | ENV | Scope | Description |
| --- | --- | --- | --- | --- | --- |
| `trash_retention_days` | integer | 30 | - | dynamic | Days a message sits in Trash before permanent deletion |
| `conn_log_retention_days` | integer | 90 | `MAIL_ON_RAILS_CONN_LOG_RETENTION_DAYS` | dynamic | Days closed-connection history is kept |
| `conn_log_max_rows_per_ip` | integer | 50 | `MAIL_ON_RAILS_CONN_LOG_MAX_ROWS_PER_IP` | dynamic | Closed-connection rows kept per IP (IPv6: per /64) per rollup window before further ones are only counted. 0 keeps counters only for connections that neither logged in nor delivered mail: no individual rows and no captured transcripts for them (idle counting is unaffected) |
| `conn_log_rollup_window` | integer | 3600 | `MAIL_ON_RAILS_CONN_LOG_ROLLUP_WINDOW` | dynamic | Rollup window for connection-log pruning, seconds |
| `auth_log_retention_days` | integer | 30 | `MAIL_ON_RAILS_AUTH_LOG_RETENTION_DAYS` | dynamic | Days auth-attempt history is kept (at least 1) |
| `auth_log_max_rows_per_ip` | integer | 50 | `MAIL_ON_RAILS_AUTH_LOG_MAX_ROWS_PER_IP` | dynamic | Auth-attempt rows kept per IP (IPv6: per /64) per rollup window before further attempts are only counted; checked guesses at addresses that exist get four times this allowance (at least 1) |
| `auth_log_rollup_window` | integer | 3600 | `MAIL_ON_RAILS_AUTH_LOG_ROLLUP_WINDOW` | dynamic | Rollup window for auth-log pruning, seconds |

## honeypot

| Setting | Type | Default | ENV | Scope | Description |
| --- | --- | --- | --- | --- | --- |
| `honeypot_retention_days` | integer | 365 | `MAIL_ON_RAILS_HONEYPOT_RETENTION_DAYS` | dynamic | Days honeypot events are kept (at least 1) |
| `honeypot_block_seconds` | integer | 3600 | `MAIL_ON_RAILS_HONEYPOT_BLOCK_SECONDS` | dynamic | Temporary block duration for a triggered honeypot canary, seconds |
| `honeypot_collateral_days` | integer | 7 | `MAIL_ON_RAILS_HONEYPOT_COLLATERAL_DAYS` | dynamic | Lookback for legitimate traffic before auto-banning a shared IP, days (also how far back idle_auto_ban looks for a login or a delivery; connection history older than conn_log_retention_days is gone either way) |
| `honeypot_allowlist` | list | (empty) | `MAIL_ON_RAILS_HONEYPOT_ALLOWLIST` | dynamic | Addresses or CIDR ranges never auto-banned by the honeypot (the probe ban, the idle ban, a canary's temporary block) and never folded into a wider automatic ban or covered by an imported DROP entry; failed logins from them are still throttled and, with auth_auto_ban, banned. An entry that is not an address or range is refused in every tier, ENV included |
| `protocol_auto_ban` | boolean | false | `MAIL_ON_RAILS_PROTOCOL_AUTO_BAN` | dynamic | Permanently ban the source IP of a session that speaks something other than mail at a listener: an HTTP request, an SSH or SIP handshake, a TLS handshake on a plaintext port, random binary, or an exploit-probe payload (a banned-IP row like a manual ban: every listener and the web login refuse it until it is removed on the auth attempts page). The honeypot allowlist is the only exception - a mail client set to the wrong port or security type bans your own address too (default off; hits are recorded on the honeypot page either way) |
| `idle_auto_ban` | boolean | false | `MAIL_ON_RAILS_IDLE_AUTO_BAN` | dynamic | Permanently ban an address that keeps connecting to the mail ports without ever doing mail work - a banner or certificate grab, EHLO and gone, a login port nobody logs in on, a connection held open in silence. A session that tries to log in, sends MAIL FROM or trips the honeypot is not counted, unless nothing came of the attempt (a login command the server refused unchecked, a MAIL FROM with no accepted recipient) and the peer then held the connection until the server's own timeout closed it. Decided ten minutes after idle_auto_ban_sessions such connections inside idle_auto_ban_window, and never for: a honeypot-allowlisted or local address, one that logged in or delivered mail within honeypot_collateral_days (open sessions included), or one whose confirmed reverse DNS is under idle_auto_ban_exempt_ptr. Put uptime monitors and the deploy host's own addresses on the honeypot allowlist first (default off; the idle counts show on the /smtp and /imap pages either way) |
| `idle_auto_ban_sessions` | integer | 3 | `MAIL_ON_RAILS_IDLE_AUTO_BAN_SESSIONS` | dynamic | Idle connections from one address (SMTP and IMAP, every port, counted together) within the window before idle_auto_ban bans it |
| `idle_auto_ban_window` | integer | 86400 | `MAIL_ON_RAILS_IDLE_AUTO_BAN_WINDOW` | dynamic | Window idle_auto_ban counts idle connections over, seconds |
| `idle_auto_ban_exempt_ptr` | list | google.com, googlemail.com, outlook.com, yahoo.com, yahoodns.net, icloud.com, apple.com, amazonses.com, messagingengine.com, internet.nl, hardenize.com, checktls.com, mxtoolbox.com, ssllabs.com | `MAIL_ON_RAILS_IDLE_AUTO_BAN_EXEMPT_PTR` | dynamic | Reverse-DNS suffixes idle_auto_ban never bans: big senders that open a connection and leave without delivering, and TLS/MTA-STS testers. Matched against forward-confirmed PTR names only, looked up once when a ban is due. A value set here replaces the default list. Never list a hosting cloud's customer space (amazonaws.com, googleusercontent.com) - that is where scanners live |
| `honeypot_banner` | string | (none) | `MAIL_ON_RAILS_HONEYPOT_BANNER` | static | Deceptive product banner in SMTP/IMAP greetings (boot-only; blank: real banner) |

## identity

| Setting | Type | Default | ENV | Scope | Description |
| --- | --- | --- | --- | --- | --- |
| `smtp_helo_hostname` | string | (none) | `SMTP_HELO_HOST` | dynamic | Hostname announced in SMTP banners and outbound HELO |
| `smtp_vrfy_response` | string | 252 | `SMTP_VRFY_RESPONSE` | dynamic | Reply to the VRFY command: 252 (cannot verify, accepts anyway) or 502 (refused as not implemented) |
| `dns_check_nameservers` | list | 1.1.1.1,8.8.8.8 | `MAIL_ON_RAILS_DNS_CHECK_NAMESERVERS` | dynamic | Resolvers used for domain DNS verification |

## network

| Setting | Type | Default | ENV | Scope | Description |
| --- | --- | --- | --- | --- | --- |
| `smtp_host` | string | 0.0.0.0 | `SMTP_HOST` | static | SMTP bind address (`::` listens dual-stack, IPv6 and IPv4; falls back to 0.0.0.0 where the host has no IPv6) |
| `smtp_port` | integer | 1025 | `SMTP_PORT` | static | SMTP MX listener port (STARTTLS) |
| `smtp_submission_port` | integer | 1587 | `SMTP_SUBMISSION_PORT` | static | SMTP submission port (STARTTLS) |
| `smtps_port` | integer | 1465 | `SMTPS_PORT` | static | SMTP submission port (implicit TLS) |
| `imap_host` | string | 0.0.0.0 | `MAIL_ON_RAILS_HOST` | static | IMAP bind address (`::` listens dual-stack, IPv6 and IPv4; falls back to 0.0.0.0 where the host has no IPv6) |
| `imap_port` | integer | 1143 | `MAIL_ON_RAILS_IMAP_PORT` | static | IMAP listener port (STARTTLS) |
| `imaps_port` | integer | 1993 | `MAIL_ON_RAILS_IMAPS_PORT` | static | IMAP listener port (implicit TLS) |

## tls

| Setting | Type | Default | ENV | Scope | Description |
| --- | --- | --- | --- | --- | --- |
| `smtp_tls_cert` | string | (none) | `SMTP_TLS_CERT` | static | SMTP TLS certificate path (PEM) |
| `smtp_tls_key` | string | (none) | `SMTP_TLS_KEY` | static | SMTP TLS private key path (PEM) |
| `smtp_tls_dir` | string | storage/tls | `SMTP_TLS_DIR` | static | Directory for the self-signed development cert (SMTP) |
| `smtp_tls_hosts` | list | localhost | `SMTP_TLS_HOSTS` | static | SANs on the self-signed development cert (SMTP) |
| `imap_tls_cert` | string | (none) | `MAIL_ON_RAILS_TLS_CERT` | static | IMAP TLS certificate path (PEM) |
| `imap_tls_key` | string | (none) | `MAIL_ON_RAILS_TLS_KEY` | static | IMAP TLS private key path (PEM) |
| `imap_tls_dir` | string | storage/tls | `MAIL_ON_RAILS_TLS_DIR` | static | Directory for the self-signed development cert (IMAP) |
| `imap_tls_hosts` | list | localhost | `MAIL_ON_RAILS_TLS_HOSTS` | static | SANs on the self-signed development cert (IMAP) |
