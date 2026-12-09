# Security findings — 21 Aug 2026

Open items from a static review of this gem plus
[`mail_on_rails_admin`](https://github.com/InfiniteLoopEnjoyer/mail_on_rails_admin),
[`mail_on_rails_smtp`](https://github.com/InfiniteLoopEnjoyer/mail_on_rails_smtp), and
[`mail_on_rails_imap`](https://github.com/InfiniteLoopEnjoyer/mail_on_rails_imap).

No Critical findings. No RCE, origin XSS, auth bypass, or open relay. Prior High
items (ingress header trust, DANE AD-bit, session-kept password rotation,
CA:TRUE certs) are already fixed. Check a box when the item ships with a
regression test.

Suggested order: **H1 → M1 → M9/M10/M11 → M4/M6 → M2/M3**.

Repo prefixes: **core** (this gem), **admin**, **smtp**, **imap**.

---

## High

### [ ] H1 — Fake FBL reports can globally suppress outbound recipients

**Repo:** core · `app/jobs/mail_on_rails/ingest_fbl_report_job.rb:17`

`IngestFblReportJob` treats `sender_verified?` as proof of a real feedback-loop
provider. That is true for local AUTH **or any DMARC pass**, including the
attacker's own domain with aligned SPF/DKIM. A well-formed ARF naming up to 10
`Original-Rcpt-To` addresses creates sender-NULL `SuppressedRecipient` rows,
which block **all** future outbound to those addresses. Hosted local addresses
are skipped; remote ones are not.

Anyone who can deliver mail into `fbl@` from a DMARC-passing domain can stop
this server mailing chosen remote recipients. rspamd may junk obvious fakes,
but inbound spam classification fails open when rspamd is down, and a clean ARF
from a warm domain lands in INBOX and is ingested.

**Fix:** Allowlist known FBL reporter domains (Microsoft, Yahoo, Google, …), or
require provider-specific signatures. Do not treat generic DMARC pass as
provider identity.

---

## Medium

### [x] M1 — Send quota is per-process memory, not shared

**Repo:** core · `lib/mail_on_rails/send_quota.rb:31`

`SendQuota.shared` is an in-process hash. Production runs web (composer +
vacation + Solid Queue) and SMTP (authenticated submission) in separate
containers, each with its own counter. `smtp_send_quota` of `0` disables it;
`Settings::Check` only warns.

A stolen mailbox password can send the configured limit via SMTP and again via
webmail. Restarting a container resets the window. Durable `AuthThrottle`
already showed why in-memory caps fail across workers; this quota did not get
the same treatment.

**Fix:** Persist slots like `AuthThrottle` (DB row lock), or share via Redis.
Refuse `0` in production. Document that today's cap is per listener process.

### [ ] M2 — Password reset does not demand the second factor

**Repo:** admin · `app/controllers/passwords_controller.rb:29`

The emailed reset token regenerates the web password, destroys every session,
and displays the new secret. Login still requires 2FA when enrolled, so this is
not silent takeover under the default mandate.

Anyone who can read `User.email_address` (including a compromised hosted
mailbox pointed at that address) can lock the operator out. If
`MAIL_ON_RAILS_REQUIRE_2FA=0`, it is full account takeover.

**Fix:** After reset, require an enrolled factor before the new password is
usable, or refuse self-service reset for 2FA users and recover via console.

### [ ] M3 — Password-reset mailer is not production-wired

**Repo:** admin · `app/mailers/application_mailer.rb:2`

`ApplicationMailer` still sends from `from@example.com`. `production.rb` has no
`action_mailer.smtp_settings` (commented localhost:25). Rails will try the
unauthenticated MX listener, which will not DKIM-sign as a hosted domain and
may refuse the message.

Operators may never receive reset mail, or a spoofable From may fail
SPF/DMARC. Combined with M2, the recovery path is both weak and possibly
undeliverable.

**Fix:** Set a real From on a hosted domain and deliver through authenticated
submission or `ComposedEmail`, not a placeholder SMTP hop.

### [x] M4 — Outbound MX connects to whatever DNS returns

**Repo:** core · `app/models/mail_on_rails/outbound_deliverer.rb:279`

MTA-STS policy fetches pin a public IP and refuse RFC1918 / link-local / CGNAT
/ IPv4-mapped space. Direct MX delivery does not. `mx_hosts` takes the MX/A
name and `Net::SMTP` connects to port 25 with no non-routable filter.

An authenticated sender (or a vacation reply to a hostile return-path domain)
can make the delivery worker open TCP to internal addresses on port 25.
Metadata APIs are usually :80/:443, so this is a blind connect/port-probe, not
a full cloud-metadata grab.

**Fix:** Refuse MX/A targets in the same `NON_ROUTABLE` set `MtaStsPolicy`
already uses, except perhaps an explicit smarthost.

### [ ] M5 — Message bodies are stored in plaintext

**Repo:** core · `app/models/mail_on_rails/email_message.rb:84`

DKIM keys, TOTP secrets, and SCRAM verifiers use Active Record encryption.
`EmailMessage#raw`, Action Mailbox blobs, and the live Postgres volume do not.
Nightly dumps refuse to write unencrypted in production — that protects
backups only.

A volume snapshot, stolen disk, or leaked live dump is the full mail archive.

**Fix:** Encrypt the volume or the database at rest, and keep
`DB_BACKUP_ENCRYPTION_KEY` escrowed offsite. Application-level encryption of
`raw` is a larger change. (Ops, not a gem patch.)

### [ ] M6 — BIMI fetch is weaker than the MTA-STS fetch

**Repo:** core · `app/models/mail_on_rails/bimi_fetcher.rb:53`

`validated_uri` checks `loopback?` / `private?` / `link_local?` then connects
by hostname with no `ipaddr` pin. CGNAT `100.64.0.0/10` and `0.0.0.0` are not
blocked (`MtaStsPolicy::NON_ROUTABLE` covers both, and pins the resolved
address). The file documents residual DNS rebind.

A BIMI `l=` HTTPS URL on attacker DNS can rebind after the public-IP check, or
point at CGNAT. TLS still verifies the name, so this is a connect primitive
plus a size-capped SVG into the sanitizer, not credential exfil.

**Fix:** Reuse `MtaStsPolicy::NON_ROUTABLE` and `http.ipaddr` pinning. Reject
CGNAT and `0.0.0.0`.

### [x] M7 — Several listener knobs still treat 0 as disable

**Repo:** core · `lib/mail_on_rails/settings.rb:214`

Shared `AuthThrottle` knobs reject `0`. `smtp_max_conn_per_ip`,
`smtp_auth_lockout_failures`, `smtp_conn_rate`, `smtp_send_quota`, and the IMAP
equivalents still treat `0` as off. An admin (step-up gated) can zero them from
the Settings page; `Settings::Check` warns in production.

A typo or soak override left in place uncaps per-IP connections, tarpits,
lockouts, or outbound volume from a stolen mailbox password.

**Fix:** Require `min: 1` on those knobs in production, or refuse `0` from the
settings UI.

### [ ] M8 — Disabled ClamAV delivers to INBOX; nil scan_status is never backfilled

**Repo:** core · `app/mailboxes/mail_on_rails/mailroom_mailbox.rb:44`

When `smtp_clamav_addr` is empty, `scan_verdict` returns `nil` and mailroom
files to INBOX/Junk. Production boots that way only with
`SMTP_CLAMAV_OPTIONAL=1`. Delivered rows get `scan_status` nil.
`RescanUnscannedMessagesJob` only selects `unscanned`, so turning the scanner
on later never catches that mail. Attachment downloads stay gated (nil is not
clean); IMAP FETCH still returns the bytes.

**Fix:** Store `scan_status: "unscanned"` (or quarantine) when the scanner is
off, and extend the rescan job to `nil` rows on non-owner mailboxes.

### [ ] M9 — SEARCH loads every message in the selected mailbox

**Repo:** imap · `lib/mail_on_rails/imap_server.rb:2136`

`search_hits` always `fetch_messages(@uids, false)` for the full snapshot
before applying criteria. `UID SEARCH UID 1` on a million-message mailbox
still pulls metadata (and a huge SQL `IN` list) proportional to mailbox size.

An authenticated client, or a stolen mailbox password, can repeat SEARCH to
exhaust DB/CPU/memory.

**Fix:** Push UID/flag/date/size keys into the store query; cap work per
command; do not re-fetch the whole snapshot for a narrow UID set.

### [ ] M10 — QRESYNC tombstone fallback allocates `(1...uid_next)`

**Repo:** imap · `lib/mail_on_rails/store/imap_backend.rb:287`

When `since_modseq` is below the tombstone floor, `expunged_since` builds
`(1...mailbox.uid_next).to_a` minus present UIDs. A mailbox with a large
`uid_next` turns one `SELECT (QRESYNC)` into a multi-MB array per connection.

**Fix:** Stream the set difference without materializing the full range, or
refuse QRESYNC and force a full resync past a `uid_next` threshold.

### [ ] M11 — No mailbox name length or hierarchy depth cap

**Repo:** imap · `lib/mail_on_rails/imap_server.rb:1057`

After UTF-7 decode, names can be up to `MAX_LITERAL_BYTES` (30 MiB).
`create_missing_parents` splits on `/` with no depth limit, so
`CREATE a/b/c/...` creates every intermediate mailbox.

**Fix:** Cap name length (255–1024 UTF-8 bytes) and hierarchy depth (e.g. 20)
before store calls.

### [ ] M12 — Message is persisted before the 250 reply

**Repo:** smtp · `lib/mail_on_rails/smtp_server.rb:1227`

`finish_data` calls `smtp_store` then replies `250 Ok: queued`. If the
connection dies after persist and before the client reads 250, a conformant
sender redelivers. The server logs `lost_reply` but has no SMTP-layer
idempotency. Mailroom Message-ID dedupe helps same-id retries, not unique-id
retries.

**Fix:** Dedupe on Message-ID/ENVID at store, or two-phase accept (commit only
after 250 is written).

---

## Low

### [ ] L1 — cid: images skip the data-URI type allowlist

**Repo:** core · `app/models/mail_on_rails/email_message.rb:355`

Remote `data:` URIs must match `image/(png|gif|jpeg|webp|bmp)`. cid: parts only
need `mime_type` to start with `image/`, then `content_type` is interpolated
into the data URI. `image/svg+xml` and odd parameters pass. The result renders
in a script-less, origin-less iframe.

**Fix:** Allowlist the same types as `DATA_IMAGE`; sanitize `content_type` to
type/subtype only.

### [ ] L2 — Web composer echoes the ClamAV signature name

**Repo:** admin · `app/models/composed_email.rb:85`

SMTP 550 replies were genericized to "virus detected". `ComposedEmail` still
adds `Virus detected (#{verdict.virus})` to the form. IMAP APPEND already
returns a generic error.

**Fix:** Return a generic composer error; log the signature server-side only.

### [ ] L3 — Scanner addresses are resolved at write time only

**Repo:** core · `lib/mail_on_rails/settings.rb:163`

Hostnames are checked when an admin saves `smtp_clamav_addr` /
`smtp_rspamd_addr`. Unresolvable names are allowed so accessories can be
configured before DNS exists. There is no connect-time pin. Link-local /
metadata literals are refused. Step-up-gated admin only.

**Fix:** Re-resolve at connect and refuse link-local/metadata then, or
allowlist the Kamal accessory names.

### [ ] L4 — CSP `style-src` includes `unsafe-inline` (accepted)

**Repo:** admin · `config/initializers/content_security_policy.rb:33`

Required because HTML mail is srcdoc-embedded and inherits the page policy.
`script-src` is nonce-only. The iframe sandbox omits `allow-scripts` and
`allow-same-origin`. Residual is CSS-only in an origin-less frame. Tracked in
admin `docs/security_review.md`.

**Fix (deferred):** Serve the mail body from a separate endpoint with its own
CSP.

### [ ] L5 — Generated passwords appear in the initial HTML

**Repo:** admin · `app/views/shared/_generated_password.html.slim`

`secret_controller` strips `data-secret-value` on connect. Until JS runs, the
one-time password is in the attribute.

**Fix:** Fetch the secret over a one-shot JSON endpoint after click-to-reveal.

### [ ] L6 — No backup codes or admin 2FA recovery

**Repo:** admin · `app/controllers/two_factor/totp_controller.rb`

Lost authenticator plus lost passkey locks the operator out of the web UI.
Admins cannot reset another user's second factors from the UI (by design).
Recovery is Rails console against `otp_secret` and `webauthn_credentials`.

**Fix:** Document the console runbook, or issue hashed one-time backup codes at
enrollment.

### [ ] L7 — Un-enrolled users can still change their email

**Repo:** admin · `app/controllers/application_controller.rb:37`

`require_second_factor_enrollment` parks users on TOTP/passkey pages, but
`users#update` is part of the enrollment surface so they can PATCH
`email_address` before enrolling. Role/grants stay admin-only.

**Fix:** Limit the enrollment surface to 2FA controllers and
`sessions#destroy`; freeze profile fields until a factor exists.

### [ ] L8 — BIMI logo endpoint is admin-only; members cannot load it

**Repo:** admin · `app/controllers/bimi_logos_controller.rb:8`

`BimiLogosController` has no `allow_member_access`, but
`email_messages/show` references `bimi_logo_path`. Members get redirected to
root instead of the SVG. No cross-account leak — authorization is overly
strict, not too loose.

**Fix:** Add `allow_member_access` on `show`.

### [ ] L9 — Outbound compose attachments keep browser MIME and filenames

**Repo:** admin · `app/models/composed_email.rb:209`

Inbound downloads allowlist MIME and strip filenames. Outbound compose passes
`original_filename` and `content_type` into the Mail gem. The built message is
ClamAV-scanned before send. Risk is to recipients' clients, not XSS here.

**Fix:** Reuse the inbound `safe_attachment_filename` / `safe_content_type`
helpers on outbound parts.

---

## Already closed (do not re-open)

| Issue | Resolution |
|---|---|
| Ingress header forgery | HMAC `IngressSeal`; Action Mailbox HTTP routes pinned 404 |
| DANE trusting resolver AD | In-process DNSSEC validator; AD bit no longer consulted |
| Self-signed CA:TRUE certs | `CA:FALSE` + `serverAuth` key usage |
| Session-only password rotation | Step-up + destroy every session including current |
| IMAP chained-literal DoS | `MAX_COMMAND_LITERALS` and aggregate octet cap |
| IMAP search stack exhaustion | `MAX_SEARCH_DEPTH` |
| SMTP envelope CR/LF/NUL | `501` at MAIL FROM / RCPT TO |
| IMAP APPEND fail-open default | `imap_append_fail_closed` now defaults true |
| Export / .eml without step-up | `require_recent_reauthentication` on export, download, source, send |
| Quarantine visible over IMAP | Hidden from every by-name IMAP op |
| Outbound SMTP smuggling | `OutboundData.canonicalize` before DKIM and `Net::SMTP` |
| MTA-STS unbounded body | Streamed read with 64 KiB cap and IP pin |

---

## Not security — architecture follow-ups

### [ ] A1 — Standalone mode: run Solid Queue inside `bin/mail_server`

**Repo:** core (`MailOnRails::Cli`, `Runtime`) · smtp/imap READMEs

Today an SMTP-only (or IMAP-only) deployment needs a sibling job process:
the listeners only accept; Action Mailbox routing into mailboxes, outbound
delivery (`DeliverSmtpOutboundJob`, recurring every 15 s), report sending,
DKIM rotation and all the prunes are Active Jobs, and the recurring
schedule lives in the admin app's `config/recurring.yml`, not the gem.

Explore: `bin/mail_server --jobs` (or `MAIL_ON_RAILS_JOBS=1`) starting a
Solid Queue supervisor in the mail process (same shape as
`plugin :solid_queue` in Puma), plus a gem-shipped reference
`recurring.yml` (delivery tick + maintenance set, per mode) installed by
the generator - so one container really is a complete SMTP server.
Watch: the supervisor forks worker processes (Solid Queue's default) vs
the listener threads; run workers in `threads`-only mode or accept the
fork; owner-level DB grants the jobs need; graceful drain ordering on TERM.
