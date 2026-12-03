# Running the lobby

The lobby (decision 0036) is the one public page through which people outside an organisation ask for access, use a
data-protection right, file a partner report, follow a request or withdraw it. One lobby serves one or more homes
(KeyClerk deployments). It holds no records key, no person index and no broker: homes pull sealed requests from it, and
it never connects to a home.

## Where it runs
- **Zones.** The lobby runs in a DMZ; desk, signer, custodian and reconciler stay internal. The only connection between
  them starts inside the home: its signed manifest, fetch, acknowledgement and status calls to the lobby (point 15).
- **Hosts.** The lobby has its own host name, never a path or parent of a broker's: for example `lobby.example.org`
  beside `id.example.org` (point 16). It refuses a broker host that is its own.
- **TLS** is terminated in front of it, by your load balancer, reverse proxy or ingress. The lobby serves plain HTTP on
  its listeners and builds every link from `base_url`, never from the Host header.
- **One active instance** on a persistent volume (point 24). Active-passive on a shared volume comes later; never run
  two at once.

## Keys and files
```
openssl rand -hex 32 > lobby.key        # the lobby's signing key (Ed25519 seed): answers and attestations
openssl rand -hex 32 > routing.key      # keeps organisation and package codes only as keyed hashes
chmod 600 lobby.key routing.key
keyclerk-lobby -config lobby.json -print-key   # the public key and key id: every home pins these
```
The smarthost password is read from `KCL_SMTP_PASSWORD`, never from the file.

## Configuration (`lobby.json`)
| Key | Meaning |
|---|---|
| `public_listen`, `home_listen` | Requester pages and the homes' signed calls; the same address serves both, two addresses separate them. Listen on both address families (`[::]:8080`, or one listener per family): a client that resolves the name to IPv6 first waits seconds for a lobby listening on IPv4 only. |
| `base_url` | `https://host`, no path: the address requesters see. |
| `state_dir` | The persistent volume. The lobby refuses to start unless it holds a file named `.persistent`, which you create on that volume. |
| `ephemeral_ok` | `true` accepts losing pending requests on a restart (tests and demos only). |
| `lobby_key_file`, `routing_key_file` | The two keys above. |
| `homes` | Each registered home: `{"ID": "home-a", "KeyHex": "<the home's lobby key, 64 hex>", "ApprovedLogos": ["<SHA-256 hex>"]}`. A home's entries may carry a logo (PNG or WebP, at most 32 KB) only when you listed its SHA-256 here; the lobby refuses the manifest otherwise and names the hash to approve. |
| `client_header`, `trusted_proxies` | Where a requester's address comes from: empty (the peer, default), `X-Forwarded-For`, `Forwarded` or `PROXY` (protocol v2), each read only from the listed proxy networks. |
| `smarthost`, `smtp_user`, `mail_from`, `envelope_from` | Mail goes only to your relay, on 587 with STARTTLS; the relay signs DKIM for the lobby's subdomain. Bounces go to `envelope_from`, an organisation mailbox. |
| `ca_bundle_file` | Extra PEM roots for the smarthost, for a relay behind TLS interception. |
| `budgets` | `home_per_day` (1000), `entry_per_day` (300), `network_per_hour` (60), `address_per_day` (3). The network budget counts per IPv6 /64 or IPv4 address, and behind a company's NAT everyone shares one, so keep it generous; the address, entry and home budgets are the real guards. |
| `pow_bits` | Proof of work on the start forms, 0 (off, default) to 24. On means a browser without JavaScript cannot send a request. |
| `metrics_listen` | A loopback address for Prometheus metrics; no metric names a home, entry or address. |
| `next_lobby_key_file`, `previous_lobby_key_ids` | Key rollover, below. |
| `theme` | The page's look: `name` per language (`en`, `nl`, `fr`), `accent` and `accent_dark` (#rrggbb, checked for contrast at start; a colour that cannot be read is refused with its ratio), `logo_file` (PNG or WebP, at most 64 KB; never SVG) and `help_contact` (a role mailbox such as help@ or an https page). Without it the page uses KeyClerk's palette. |
| `dev_mail_dir` | Demos and tests: mails become files and nothing is sent. Never in a deployment. |

## Running the image
```
podman run -d --name keyclerk-lobby --read-only --cap-drop=ALL --security-opt=no-new-privileges \
  -v /srv/lobby/config:/config:ro -v /srv/lobby/state:/state \
  -e KCL_SMTP_PASSWORD -p 127.0.0.1:8080:8080 -p 10.0.0.5:8081:8081 \
  ghcr.io/keyclerk/keyclerk-lobby@sha256:<digest>
```
The image (`cmd/keyclerk-lobby/Containerfile`; not yet published by the release workflow) is a static binary on an
empty base with the CA roots and nothing else; it runs as user 10003. Put
`lobby.json` and the key files in the config volume, with `"state_dir": "/state"`.

## Network
`keyclerk-lobby -config lobby.json -print-egress` prints what the lobby needs outbound: DNS, NTP and the smarthost,
nothing else (point 22). Inbound: the public listener from your TLS terminator, the home listener from your homes'
egress. In web application firewalls and proxies in front of it, do not log request bodies on lobby paths: they carry
addresses until sealing.

## A home
A home signs its manifest with its own lobby key (never its records key) and pulls every 30 seconds with jitter
(point 18). From 0.31 the desk runs this itself: give its configuration a `lobby` section
(`keyclerk/schema/config.schema.json` describes every field).
```yaml
lobby:
  url: https://lobby.example.org:8081        # the lobby's home listener, as the desk reaches it
  home: home-a                               # this home's id at the lobby
  lobby_key: <64 hex>                        # the lobby's public key, pinned
  sign_key_file: /etc/keyclerk/lobby-sign.key      # this home's lobby signing key (Ed25519 seed, hex)
  enc_key_files: [/etc/keyclerk/lobby-enc.key]     # X25519 keys, the current one first
  data_protection_group: privacy-office      # who answers data-protection requests (the DPO); the root otherwise
  keep_closed_days: 90                       # then a closed request keeps only its reference, kind, state and dates
  mail:                                      # the home's own mail; without it the home mails nothing
    from: access@example.org                 # its domain is the entries' sends_from (checked at start)
    smarthost: smtp.example.org:587          # STARTTLS required; 465 is implicit TLS
    user: keyclerk
    password_file: /run/secrets/smtp         # never in the configuration
  entries:                                   # what this home offers; the desk publishes them
    - id: private-contractors
      group: partners                        # whose member managers decide its requests; the root otherwise
      public: {titles: {en: Private contractor access}, wait_days: 5, sends_from: example.org, ...}
      routing: {kind: open, values: []}
```
`sends_from` names the domain the home's own mail comes from: the invitation (always, with its link; the code
never goes by mail) and, for a requester who asked for it on the form, a short note on each status change that says
only that there is news and where to read it. The lobby shows it on the entry's
page, in the code mail and on the confirmation ("the organisation writes to you from an address at example.org; the
lobby never sends an invitation itself"), so the home's mail is expected, not taken for phishing. Lower case, and never
the lobby's own host.
The desk keeps each request beside its records (erasable, never in the change log) before it saves the pull's
position or acknowledges it, shows it under Home, "Needs you", to the people who decide it (data-protection requests
first, with their legal due date), and publishes every status at its next poll, again until the lobby takes it. An
accepted access request stays open until a decider marks its access set up. A request no group or contact decides is
flagged and seen by the root only. The calls the desk makes, for a home that runs its own:
```python
from keyclerk.lobby import LobbyHome
home = LobbyHome("home-a", lobby_signing_key, [enc_private], LOBBY_PUBLIC_HEX, "https://lobby.example.org",
                 state_path)
home.publish(entries)            # whenever the entries or the encryption key change
got = home.pull()                # signed fetch; every attestation field checked
home.acknowledge([r.digest for r in got.requests] + got.duplicates, [d for d, _ in got.failed])
home.publish_status(ref, "in_review", "We check your contract.")
```
Requests that fail a check are acknowledged as failed and never acted on; `got.alerts` goes to the home's operators.

## Backups
The state volume is **never** backed up (point 37): destroyed ciphertext stays destroyed, and sequences never roll back.
Losing the volume loses the pending requests of at most a week; requesters ask again. Homes skip duplicates after any
restore.

## Rotating the lobby's key
1. Make the next key and set `next_lobby_key_file`; restart. Every answer now announces it, and homes pin it.
2. When every home has pinned it (its next calls name it), move it to `lobby_key_file`, list the old key id in
   `previous_lobby_key_ids`, and restart. Homes follow the new key and never go back to the old one.
3. After a week, empty `previous_lobby_key_ids`.

A **compromised** lobby key is not rotated this way: make a new key, give its public key to every home out of band, and
have each home replace its pin.

## Changelog
- 2026-11-30 The desk's intake: the `lobby` section of a desk's configuration (0.31).
- 2026-11-28 First version, with the image, the configuration and the key rollover. Budgets explained (the network
  budget raised to 60 for shared NAT) and listening on both address families.
