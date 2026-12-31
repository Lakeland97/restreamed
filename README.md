Restreamed
==========

Community server and tooling for Streamline (Proletariat, 2016), a 16-player arena game
whose official servers shut down in April 2018. This project implements the backend the
client expects and documents the client patches needed to run it locally.

The mock, the tests and the rest of the tooling run on Python 3.9 or newer with only the
standard library. The two optional Frida probes (`tools/frida_mod_banner_watch.py`,
`tools/frida_mod_truth.py`) need the `frida` Python package when run; they import it
inside `main()`, so the rest of the toolset never needs it. The game is Windows-only;
the patchers edit files, so they run on any platform with Python. Keep your own legally
obtained copy of the game: nothing in this repository ships game code or assets. Read
the wiki [Onboarding](https://github.com/Lakeland97/restreamed/wiki/Onboarding) page for
ownership, local-data and third-party rules.

Quickstart (launcher)
---------------------

`tools/launcher.py` is the one-command path from an owned Streamline install to a hosted
or joined match. Run commands from the repository root.

1. Install Python 3.9 or newer. The tooling uses only the standard library, so there is
   no package install step.
2. Point the launcher at your own Streamline copy. On Windows `detect` searches the saved
   configuration and Steam library folders; elsewhere pass `--game-dir PATH`.
3. Run the commands you need:

  python3 tools/launcher.py --help
  python3 tools/launcher.py detect --game-dir "/path/to/Streamline"
  python3 tools/launcher.py prepare
  python3 tools/launcher.py host
  python3 tools/launcher.py join --server 1
  python3 tools/launcher.py join --host 192.168.1.20 --port 7777
  python3 tools/launcher.py servers
  python3 tools/launcher.py stop
  python3 tools/launcher.py --gui
  python3 tools/launcher.py rooms --room-service http://YOUR.PUBLIC.ADDRESS:8098
  python3 tools/launcher.py rooms --json --room-service http://YOUR.PUBLIC.ADDRESS:8098
  python3 tools/launcher.py rooms --watch 5 --room-service http://YOUR.PUBLIC.ADDRESS:8098
  python3 tools/launcher.py queue --room XXXXXX --join --json --room-service http://YOUR.PUBLIC.ADDRESS:8098

`prepare` writes role executables (`Streamline.host.exe` and `Streamline.play.exe`)
beside the untouched `Streamline.exe`, writes `listen.ini`, creates
`gameusersettings.ini` if absent, and redirects the pak backend URL to the local mock
base. The pak URL is replaced in place and padded to the original 30-byte length; the
original URL is kept so `prepare --restore-pak` can undo it. `host` and `join` prepare
automatically, start a local mock service, launch the role executable and stop their own
service when the game exits.

`host --audience` starts the local audience page; `host --mod-pack PATH` selects a JSON
rules pack; `host --no-game` runs the hosting services without a game process; and
`host --no-game --room-service URL --max-joiners N` registers a room/match with a room
service. `join --room CODE --room-service URL` joins through the self-hosted rooms and
relay service, `rooms --room-service URL` lists live rooms with occupancy, queue state and
endpoints (`--json` for one JSON object, `--watch SECONDS` to poll until interrupted), and
`queue --room CODE --join|--status TICKET|--leave TICKET --room-service URL` joins, checks or
leaves a room queue from the launcher (`--json` for one JSON object); `--gui` opens the optional
Tk window when tkinter and a display are available. Room-service commands accept `https://` URLs and
`--room-service-ca CA.pem` (or config `room_service_ca`) for a private or self-signed CA;
`http://` behaviour is unchanged.

For internet play without port forwarding, run
`python3 tools/rooms_relay.py serve --advertise YOUR.PUBLIC.ADDRESS`, then use
`--room-service` on the host and join commands shown under Rooms and relay. For HTTPS, serve
with `--tls-cert CERT.pem --tls-key KEY.pem` and pass `--room-service-ca ca.pem` when the
certificate is self-signed. See the Launcher, Host services, Rooms and relay and environment
reference sections below for all flags and limits.

Status
------

The launcher, host services, rooms and relay, accounts and sessions, local audience and
mod rules packs are implemented alongside the client flow below. The offline suite covers
their CLIs, loopback services and contracts; a real Windows game launch, Steam discovery,
Tk display and real 16-player validation are not run by the tests.

### What works

- Login handshake and session context against the local server, through to the HOME menu.
- A client-hosted listen server on UDP 7777, and a second client joining it by native travel,
  with round phases replicated to both peers, rendering and playing the live match (the `play`
  profile removes the loading screen a native-travel join leaves up).
- Player identity and contestant registration in a match.
- The full round lifecycle on the host, with timed rounds, through MatchOver to the awards UI, then
  back to `WaitingForPlayers` and the next round.
- A finished round records its winner and the score it carries into the match payload.
- Joining from a server-sent join URL: the mock's `processUrl` reply reaches the handler and the client
  joins the returned listen host (`Welcomed`; the host logs `Join succeeded`).
- Practice, challenge and tutorial modes load and run locally. The tutorial is one-shot: after it,
  `FirstMatchData.PlayedTutorial` in `GameUserSettings.ini` stays true and the entry modal does not
  return until that value is set back to false.
- The community registry serves the server list the overlay reads.
- An injected ImGui overlay (`tools/overlay`) for clients you would rather not modify on disk: it patches
  in memory only, arms the map-loaded latch so a native-travel join renders, and hosts the find/host
  panels as triggers into the game's own menus.
- The stream layer's read side: the mock serves a deterministic mod rotation (four slots, one per bingo
  group, each mod timed by its own duration and drawn by its template weight), the channel mod schedule and a
  current-mod route for a client that applies one at a time, and a profile built from the same inputs, alongside
  the poll endpoints the client asks for. A local audience vote page and JSON API (`tools/audience.py`) add
  viewer voting and push the winning mod as a channel override while active. The rotation, poll and audience
  rules come from the selected server-authoritative rules pack (the stock rules by default); `GET stream/profile`
  reports the active pack's id, schema version, game-build pin and canonical hash. These routes answer regardless
  of `GUL_STREAM`; the knob only adds the simulated live channel to the list the home menu renders.
- Server-side accounts, sessions and matchmaking tools: opt-in server-issued signed sessions
  (`GUL_SESSION_AUTH=1`), a local account store (JSON by default, optional SQLite backend) for
  profiles, progression and match history, host moderation primitives with host-scoped bans and
  reports, and a room browser/queue on the rooms service. Stored progression is server-side only:
  the client's home advancement fields
  (`GUL_PLAYER_*`), the inline XP knob `GUL_DSUR_HX_INLINE_XP` and `loadPlayerFromSession` are
  unchanged, and the stream layer still cannot be started from a stock client.
- The local backend and patcher: `mock_appserver.py` speaks the client's haxe.remoting dialect and
  returns the datastore payloads that finish login and seed a session; the patcher verifies every byte
  it replaces and repairs the PE checksum; an offline suite covers the serializer, entity payloads,
  mock replies and patcher tables without the game.

### What does not work

- **Steering which gameplay mod a match uses.** Mod-like changes do appear live in a listen match, and both
  HUD surfaces that show one (the list entry and the one-shot banner) draw a catalogue mod's own name and
  description — yet the three replicated/scripted mod arrays read empty throughout. The most consistent
  reading is that a mod reaches the screen through the apply event without ever entering those arrays, i.e. the
  arrays are a side record, not the storage; a single run that polls the arrays while capturing the screen
  settles it. Either way, applying a *chosen* catalogue mod needs an in-process call: the live layer itself is
  entered through a private-service call this client never makes, so no endpoint can start it. The `host-mod`
  profile does it: the overlay polls the service's current mod and writes it to a shared cell, and a small cave
  applies it through the game's own apply path. Both halves are verified in a match — an external writer
  standing in for the overlay, and the overlay writing that cell — while the single run that watches the two
  together is still owed. With no service running the cave replays the game's own pick. It is experimental and
  one mod at a time. What the layer was and
  what a local replacement has to provide:
  [StreamLayer](https://github.com/Lakeland97/restreamed/wiki/StreamLayer).
- A silent wardrobe selection for every item. With `all-cosmetics-equip` the slot pages open, a pick
  applies the item and it persists. An item the player owns applies with no dialog. An item outside the
  player's starting set applies but the post-apply refresh reports
  `Entity <item> does not exist in collection` in a handled dialog: the inventory holds the 48 starting
  items and the catalogue is larger. The client stays up and keeps the cosmetic.
- The host has no appserver session, so entity lookups miss. The effect is limited to the UI.

### What this changes, and what comes next

The backend is a local stand-in, not the original service. Nothing here talks to Twitch or to the
shut-down PGS: identities, sessions and datastore payloads are synthesized by the mock, and the launcher
identity request is answered locally instead of by Steam or the Twitch launcher.

Patches are applied to your own executable and every byte is verified before writing. They skip the
launcher check, keep a joined client off the loading widget, and make a round wait for a second player
(`wait_two`) — deliberate deviations, each listed on
[PatchIndex](https://github.com/Lakeland97/restreamed/wiki/PatchIndex).

Cosmetics are unlocked locally rather than bought: `all-cosmetics-equip` supplies the full id set and the
equip fixes. There is no commerce path in the service — flash sales, wagers and bets are not implemented,
so nothing is priced or charged.

Matches are hosted by a player's client on UDP 7777 and joined through the mock's `processUrl` reply,
not through the original matchmaking or a dedicated server. The launcher can run the host services
without a game process (`host --no-game`) and the rooms service can record a room-per-match allocation,
but a playable match still needs a game listener on the allocated port.

Next:

- **Steer the mod a match applies.** The game already chooses and applies catalogue mods by itself; the
  served rotation is not fed in, and the client's own stream layer cannot be started from a client build —
  its entry operation lives on a private service the client never calls. Steering the game's own choice
  is the open piece.
- **A host that is not a player**, so a match does not depend on one person's client.
- **The remaining vote legs**: wagers, bets and flash sales.

Design notes, byte patches and open problems: [wiki](https://github.com/Lakeland97/restreamed/wiki).

Troubleshooting and reporting
-----------------------------

Common checks:

- `detect` cannot find the install: pass `--game-dir` or set `RESTREAMED_GAME_DIR`.
  An unsupported build error means the executable size or SHA-256 does not match the
  shipped build.
- `prepare` refuses the pak URL: the replacement must fit the original 30-byte length;
  use a shorter host or port, or restore the original URL with `prepare --restore-pak`.
- A port is in use or a stale session remains: run `stop`. A launcher session is refused
  while another launcher session is live.
- The joiner stays on the loading screen: use the `play` profile (the launcher prepares
  it) and confirm that the join reply points at the host or relay.
- The host does not log in or match UI entries are missing: the host has no appserver
  session; the limit is listed under Status.
- A room code or relay join fails: check that both sides use the same room service URL,
  that the service advertises a reachable address, and that the advertised ports are
  allowed through firewalls.
- The audience page is unreachable: its default bind is loopback; use `--audience-bind`
  with `--audience-advertise` for a LAN address.
- Server-issued sessions fail on a LAN: run auth mode on a trusted network with a
  non-default session secret; the development default is not for untrusted networks.
- A rules pack is rejected: validate it with
  `python3 tools/mod_packs.py validate PATH` before starting a host or audience.

For a bug report, build a local diagnostics report:

  python3 tools/report.py --out report.txt

The helper runs offline and sends nothing. It collects selected environment details,
launcher config and session health, a bounded mock log tail and the last launcher error
(`last_error.txt` under the config directory). Review the file before posting: it
redacts common tokens, cookies, player ids, display names and paths, but verify that no
personal data remains. For a standalone mock log pass `--log PATH`; `--log-lines N`
bounds the tail. Paste the reviewed report into the bug report template and never attach
game files, extracted assets, full dumps, tokens or personal paths. Redaction and local
data rules are summarized on the wiki
[Onboarding](https://github.com/Lakeland97/restreamed/wiki/Onboarding) and
[Tooling](https://github.com/Lakeland97/restreamed/wiki/Tooling#diagnostics-report)
pages; the mock log path is documented in the environment table below.

Releases and running from source
--------------------------------

Run from source by cloning or downloading a source tag and using Python 3.9 or newer
from the repository root. There is no package install step, and the game is Windows-only.
The commands in Quickstart work directly from the checkout.

The release workflow (`.github/workflows/release.yml`) builds a frozen Windows launcher on pushed
`v*` tags and attaches `RestreamedLauncher-windows-x64.zip` plus its SHA-256 checksum to the
GitHub Releases page. A manual workflow run builds and smoke-tests the artifact without publishing
a release, even when run on a tag ref; if no release is listed, run from source.

The zip contains `RestreamedLauncher.exe` (a console executable: CLI commands print to a terminal
and `--gui` opens the Tk window) and its `_internal` files. Extract the whole zip and run
`RestreamedLauncher.exe --help`, `RestreamedLauncher.exe host --no-game`, or the other commands
from the checkout examples below with `RestreamedLauncher.exe` in place of `python3 tools/launcher.py`.

Verify the download against the `.sha256` asset before running:

  Get-FileHash -Algorithm SHA256 RestreamedLauncher-windows-x64.zip
  certutil -hashfile RestreamedLauncher-windows-x64.zip SHA256
  sha256sum -c RestreamedLauncher-windows-x64.zip.sha256

The build is not code-signed and has no installer or auto-update. The workflow smoke test covers
`--help`, the bundled mock-server path and a `host --no-game` run stopped with `stop`; a real
Windows game launch, Steam discovery, the frozen `--gui` window and full `host`/`join` with the
game are not verified.

Launcher
--------

`tools/launcher.py` is the one-command path from an owned Streamline install to a hosted or joined
match. It uses only the standard library (Python 3.9 or newer) and needs no game launch to run its
offline checks.

  python3 tools/launcher.py --help
  python3 tools/launcher.py detect
  python3 tools/launcher.py prepare
  python3 tools/launcher.py host
  python3 tools/launcher.py join --server 1
  python3 tools/launcher.py join --host 192.168.1.20 --port 7777
  python3 tools/launcher.py servers
  python3 tools/launcher.py stop
  python3 tools/launcher.py --gui
  python3 tools/launcher.py host --audience
  python3 tools/launcher.py host --audience --audience-bind 0.0.0.0 --audience-advertise 192.168.1.20
  python3 tools/launcher.py host --mod-pack path/to/pack.json
  python3 tools/launcher.py host --no-game
  python3 tools/launcher.py host --no-game --room-service http://YOUR.PUBLIC.ADDRESS:8098 --max-joiners 16
  python3 tools/launcher.py host --no-game --room-service https://YOUR.PUBLIC.ADDRESS:8098 --room-service-ca ca.pem
  python3 tools/launcher.py rooms --room-service http://YOUR.PUBLIC.ADDRESS:8098
  python3 tools/launcher.py rooms --json --room-service http://YOUR.PUBLIC.ADDRESS:8098
  python3 tools/launcher.py rooms --watch 5 --room-service http://YOUR.PUBLIC.ADDRESS:8098
  python3 tools/launcher.py queue --room XXXXXX --join --player alice --room-service http://YOUR.PUBLIC.ADDRESS:8098
  python3 tools/launcher.py queue --room XXXXXX --join --json --room-service http://YOUR.PUBLIC.ADDRESS:8098

`detect` resolves the install from `--game-dir`, `RESTREAMED_GAME_DIR`, the saved config, or Steam
library folders on Windows, then checks the shipped executable's size and SHA-256 and that the pak is
present. `prepare` writes `Streamline.host.exe` (`host-play`) and `Streamline.play.exe` (`play`)
beside the untouched `Streamline.exe`, writes `listen.ini` next to it, creates the launcher settings
file if absent, and redirects the pak backend URL to the local mock base padded with `/` to the
original 30-byte length. `host` and `join` run that preparation themselves, start a local mock
service on `127.0.0.1:8096` by default, launch the role executable, and stop their own service when
the game exits. `host --audience` also starts the local audience page in-process before the game,
prints `audience: http://HOST:PORT/` (default `127.0.0.1:8100`), and stops it with the session;
`--audience-bind`, `--audience-port`, `--audience-advertise` and `--audience-channel` (default
`GUL_STREAM_CHANNEL` or `local`) configure it. If the audience server cannot start, the host stops
the mock and does not launch the game. `host --mod-pack PATH` selects a JSON rules pack (default
`GUL_MOD_PACK` or the stock rules), validates it before preparing or starting anything, and passes it to
the mock and the in-process audience; an invalid pack exits 1 without starting a service or game. `servers`
reads the registry list (`name|host:port|players|max`) from
`http://127.0.0.1:8099/servers.txt` by default; `join --server N` or `--server NAME` picks one.
`--gui` opens a Tk window with the same actions when tkinter and a display are available.
`host --no-game` runs the hosting side without a game process or game install, and
`host --max-joiners N` sets the per-room capacity (1 to 16) for a room service; both are CLI-only
flags with no config key or GUI control and are described below.

`rooms [--room-service URL] [--limit N] [--json] [--watch SECONDS]` lists live rooms as numbered
lines with code, occupancy/max, state, players, reserved, queue, expiry and relay/game endpoints,
or prints `no rooms listed` when the service has none. `queue --room CODE (--join [--player NAME] |
--status TICKET | --leave TICKET) [--room-service URL] [--json]` joins a room queue (admitted or
queued), prints a ticket's state, position, queue length and occupancy, or leaves/releases a ticket
and prints the updated counts. Both commands resolve the service from `--room-service` over config
`room_service_url`; there is no default service URL. The URL must start with `http://` or
`https://`, include a valid host (DNS name, IPv4 address or bracketed IPv6 literal), and contain
no credentials, query, fragment or invalid port; surrounding whitespace and trailing `/` are
stripped. Tickets are 32-hex capabilities that expire after 60 s, and output never contains the
host token. Errors are bounded `error: ...` lines with exit 1 (argparse usage errors exit 2);
rejected URL values and credentials are never echoed, while connection errors name the validated
service address.

`--json` makes `rooms` and `queue` print one compact, key-sorted, single-line JSON object plus a
trailing newline on stdout with no human-readable lines. `rooms --json` emits
`{"rooms": [...], "count": N, "max_rooms": M}`, where `count == len(rooms)` after `--limit` is
applied (derived by the launcher) and each room object has only `code, ttl, expires_in, players,
reserved, occupancy, max_joiners, queue, state, relay {host, port}, game {host, port}` (never the
host token; service order preserved). An empty service is valid JSON
`{"count":0,"max_rooms":M,"rooms":[]}`. `queue --join`/`--status TICKET --json` emits `{ticket,
code, state, position, queue, occupancy, max_joiners}` (`position` is `null` when admitted);
`queue --leave TICKET --json` emits `{ok, code, ticket, left, queue, occupancy, max_joiners}`.
JSON mode keeps the existing error policy: failures write a bounded `error: ...` line to stderr
with exit 1 (argparse usage errors exit 2) and leave stdout empty, with no JSON error object and no
partial output; successful one-shot commands write no config or home files.

`rooms --watch SECONDS` polls the room service until interrupted: the interval is a finite number of
seconds from 0.1 to 3600 inclusive (invalid values exit 2), the first refresh is immediate, and
`--limit`, `--room-service` and `--room-service-ca` apply to every refresh. Each human refresh
prints a UTC header `--- YYYY-MM-DDTHH:MM:SSZ ---` followed by the normal room lines or `no rooms
listed` as one block, flushed after each refresh; `rooms --watch SECONDS --json` emits one compact
JSON object per line (NDJSON, same schema as one-shot `rooms --json`, no timestamp or header),
flushed per refresh. A fetch or service error stops the watch immediately with exit 1 and a bounded
`error: ...` line on stderr, keeping prior complete snapshots; Ctrl-C exits 130 with `error:
interrupted` and no traceback, threads or session state (a failed or interrupted run records bounded
`last_error.txt` in the config directory). Watch is polling only: there is no TUI, clear-screen or
background daemon, and `--watch` is not accepted on `queue`. These commands are CLI-only: there is
no Tk room-browser/queue control and no match-allocation UI.

Scripting examples:

  python3 tools/launcher.py rooms --json --room-service URL | python3 -c 'import json,sys; data=json.load(sys.stdin); print(data["count"], data["max_rooms"])'
  python3 tools/launcher.py rooms --watch 5 --json --room-service URL | while read -r line; do python3 -c 'import json,sys; data=json.loads(sys.argv[1]); print(data["count"])' "$line"; done

Stop the watch with Ctrl-C.

`host`, `join`, `rooms` and `queue` accept `--room-service-ca PATH` and optional config
`room_service_ca` (flag overrides config; no environment variable or default key). For an
`https://` room service, clients verify the certificate chain and hostname against system
trust by default; a PEM CA bundle selects a self-signed or private CA, and there is no
disable-verification option. An invalid CA file or certificate/handshake failure on an HTTPS
call exits 1 with a bounded `error: ...` message and no key material. CA settings apply only
to HTTPS room-service calls: for `http://` URLs the helper ignores the CA file (the launcher
still rejects a blank or non-string `--room-service-ca` where the option is used) and
`http://` behaviour is unchanged. `host` with no room-service URL (neither `--room-service`
nor config `room_service_url`) and `join --host`/`--server` ignore `--room-service-ca`
entirely; when config `room_service_url` is set, `host` consumes the CA option like
`--room-service`. Config `room_service_ca` is validated whenever present in `launcher.json`.

What it changes on disk:

- Beside the untouched `Streamline.exe`: `Streamline.host.exe`, `Streamline.play.exe` and
  `listen.ini`. The original executable is never modified.
- Under the user config directory (`%APPDATA%\Restreamed` on Windows; `$XDG_CONFIG_HOME/restreamed`
  or `~/.config/restreamed` elsewhere; override with `--config PATH`): `launcher.json`, a session
  state file `session.json`, `gameusersettings.ini` (created only if absent, never overwritten),
  `logs/`, and `last_error.txt` (the latest launcher error, kept for diagnostics). `launcher.json` may also carry `room_service_url`, used by `host --room-service`, `join --room`, `rooms` and `queue` when their flag is omitted, and optionally `room_service_ca`, used when `--room-service-ca` is omitted; successful `rooms` and `queue` calls are read-only and write no config, session or log files, while a failing command still records `last_error.txt` in the config directory.
- The pak backend URL is rewritten in place from the original URL to the local mock base with `/`
  padding to 30 bytes. The original URL and the last target are remembered in `launcher.json`.

Restore the original pak URL at any time:

  python3 tools/launcher.py prepare --restore-pak

or swap the URLs directly with `tools/pak_patch_url.py` using the original
`https://api.playstreamline.com` and the padded target recorded in `launcher.json`.

Limits: the game is Windows-only; the launcher targets the local mock service (direct LAN
addressing, or the room relay above; no STUN/UPnP); the pak URL replacement is limited to 30 bytes;
the service host must be a dialable address
(`0.0.0.0` is rejected; the mock still binds all interfaces via `GUL_BIND=0.0.0.0`). The host and join
commands pass paths as single arguments, but the engine's parsing of `-EngineIni=` paths containing
spaces on Windows is not verified. The audience page defaults to `127.0.0.1:8100`, requires
`--audience-advertise` with a wildcard bind, and has no config key or GUI control; mod pack selection is by
`GUL_MOD_PACK` and `--mod-pack` only (no config key or GUI control). The offline tests
cover the CLI, config, install validation, preparation, service lifecycle, registry parsing, room
lifecycle and relay, audience lifecycle and URL validation, and command construction; a real
Windows game launch, Steam discovery and Tk display are not exercised by them. The `rooms` and
`queue` commands are CLI-only: there is no Tk or browser room-browser/queue UI and no match-allocation
UI; `--json` and `rooms --watch` are CLI-only machine-readable/polling output (no TUI, curses,
clear-screen or background daemon), the output schema follows the loopback-tested browser and queue
API fields, and live watch, frozen and Tk behaviour are not verified; their loopback tests cover
listing, queue admit/queue/leave, JSON schemas and error policy, watch interval validation, UTC
headers, NDJSON and Ctrl-C handling, error mapping, URL validation, HTTPS
`--room-service-ca`/`room_service_ca` precedence and CA-on-HTTP rules, and no-home-state behaviour.
Room-service TLS trust has loopback coverage only: there is no mTLS or
client certificates, no ACME/provisioning/rotation or encrypted-key passphrase support, and live
HTTPS or reverse-proxy TLS deployment is not verified.

To collect a redacted diagnostics report for a failed command:

  python3 tools/report.py --out report.txt

See Troubleshooting and reporting.

Host services (no game process)
--------------------------------

The launcher can run the hosting side without a game player:

  python3 tools/launcher.py host --no-game
  python3 tools/launcher.py host --no-game --room-service http://YOUR.PUBLIC.ADDRESS:8098 --max-joiners 16
  python3 tools/launcher.py host --no-game --room-service https://YOUR.PUBLIC.ADDRESS:8098 --room-service-ca ca.pem

`host --no-game` starts the local mock service (default `http://127.0.0.1:8096`) and, when
requested, the local audience page (`--audience`) and a room/match record on `--room-service`.
It does not require a game install, never runs preparation or patches the pak, and launches no
game process. The session prints the optional room code/relay/join lines and
`match: <id> port <port>`, records a services-only session state (no game entry), and cleans up on
normal exit, Ctrl+C or `launcher.py stop`. Without `--room-service` it starts only the mock and
optional audience and prints `services host: no game process` and `mock service: ...`.

`--max-joiners N` (1 to 16) sets the per-room capacity passed to the room service and requires a
room service; `--game-host`/`--game-port` configure the mock's join reply, and with
`--room-service` an explicit `--game-port` registers that supplied port instead of letting the
coordinator allocate one (a config file's `game_port` does not register a port in this mode).
No `GUL_*` knob is added for these options. `host --no-game --room-service https://... --room-service-ca CA.pem`
uses the same verified room client trust as other room-service commands (config `room_service_ca`
may supply the CA).

This is a services and control-plane host, not a dedicated game server. There is no real
dedicated or skeleton server included, and no game listener exists on the allocated match port
until a separate game or server process runs there. A real 16-player match validation is not
yet performed; the loopback tests cover service lifecycle, capacity bookkeeping and match
metadata.

Rooms and relay (internet play)
-------------------------------

`tools/rooms_relay.py` is a small self-hostable coordination service and UDP relay. Run it on a
machine both players can reach:

  python3 tools/rooms_relay.py serve --advertise YOUR.PUBLIC.ADDRESS

The host then creates a room for its match:

  python3 tools/launcher.py host --room-service http://YOUR.PUBLIC.ADDRESS:8098

It prints `room code: XXXXXX` and `relay: HOST:PORT`. Send the code to the other player, who joins
with:

  python3 tools/launcher.py join --room XXXXXX --room-service http://YOUR.PUBLIC.ADDRESS:8098

The joiner's launcher looks the code up and points the client's join reply (`processUrl`) at the
relay, so the game's UDP traffic goes through it; neither side needs an open port. The room lasts 60
seconds after the launcher's last heartbeat (one is sent every 20 seconds) and is closed when the
host exits. A room code is a capability; the separate host token that refreshes or closes the room
is never returned by a lookup.

For HTTPS, run the service with an operator certificate and key:

  python3 tools/rooms_relay.py serve --advertise YOUR.PUBLIC.ADDRESS --tls-cert CERT.pem --tls-key KEY.pem

`serve --tls-cert CERT.pem --tls-key KEY.pem` serves the HTTP API over HTTPS only (TLS 1.2 or
newer) on the HTTP port and prints an `https://` base URL. Both flags are required together: the
CLI with only one flag is a usage error exiting 2, while both provided but unreadable, malformed or
mismatched certificate/key files exit 1 before binding. Plaintext HTTP sent to the TLS port fails
its handshake without stopping the service, and TLS handshakes have a total 5-second wall-clock
deadline: failed, stalled or slow-trickle clients are closed without stopping the service or
retaining workers. The UDP relay stays plaintext and unencrypted (no DTLS).

For a self-signed or private CA, generate a certificate with a SAN for the host
(`IP:127.0.0.1`/`DNS:localhost` for loopback), run `serve` with both TLS flags, and give clients
the certificate as a CA bundle through launcher `--room-service-ca`/config `room_service_ca`,
helper/class `ca_file=`, or `rooms_relay.py bridge --service-ca`. Clients verify the certificate
chain and hostname by default using system trust and there is no verification-disable switch;
certificate verification or handshake failures raise clean `RelayError`s and exit 1 in the CLIs.
`https://` examples:

  python3 tools/launcher.py host --room-service https://YOUR.PUBLIC.ADDRESS:8098 --room-service-ca ca.pem
  python3 tools/launcher.py join --room XXXXXX --room-service https://YOUR.PUBLIC.ADDRESS:8098 --room-service-ca ca.pem
  python3 tools/rooms_relay.py bridge --service https://YOUR.PUBLIC.ADDRESS:8098 --service-ca ca.pem

The service also serves a token-free room browser and a join queue:

| endpoint | effect |
|---|---|
| `GET /rooms?limit=N` | live rooms sorted by code, limit 1 to max_rooms (default max_rooms); each entry has code, ttl, expires_in, players, reserved, occupancy, max_joiners, queue, state, relay and game, never the host token |
| `POST /rooms/<CODE>/queue` | optional `{"player": id}`; admits while occupancy is below max_joiners, otherwise queues FIFO; 201 ticket with state (admitted or queued) and position; queue max 16 per room, 503 when full |
| `GET /rooms/<CODE>/queue/<TICKET>` | ticket state, queue length and occupancy; a promoted ticket reports admitted |
| `DELETE /rooms/<CODE>/queue/<TICKET>` | leave the queue or release an admitted reservation, promoting the queue head |

Occupancy is UDP joiners plus admitted reservations and never exceeds max_joiners. A reservation
reserves a UDP seat: the UDP joiner cap is max_joiners minus admitted reservations, the oldest joiner
is evicted when a new joiner needs the last seat, and a new joiner is dropped when reservations fill
the room. Tickets expire after 60 s. Existing lookup, create, heartbeat and delete routes and shapes
are unchanged when no reservations are held. The browser and queue API are unauthenticated; tickets
are capabilities.

From the launcher:

  python3 tools/launcher.py rooms --room-service http://YOUR.PUBLIC.ADDRESS:8098
  python3 tools/launcher.py rooms --room-service https://YOUR.PUBLIC.ADDRESS:8098 --room-service-ca ca.pem
  python3 tools/launcher.py queue --room XXXXXX --join --player alice --room-service http://YOUR.PUBLIC.ADDRESS:8098
  python3 tools/launcher.py queue --room XXXXXX --status TICKET --room-service http://YOUR.PUBLIC.ADDRESS:8098
  python3 tools/launcher.py queue --room XXXXXX --leave TICKET --room-service http://YOUR.PUBLIC.ADDRESS:8098

`rooms` prints numbered token-free lines with code, occupancy/max, state, players, reserved, queue,
expiry and relay/game endpoints (or `no rooms listed`). `queue --join` and `--status TICKET` print
the ticket, room, state (admitted or queued), position (`-` when admitted), queue length and
occupancy; `--leave TICKET` prints left, ticket, room, queue and occupancy. `--room-service` takes
precedence over config `room_service_url` and there is no default service; the URL requires
`http://`/`https://`, a valid host (DNS name, IPv4 or bracketed IPv6), and no credentials, query,
fragment or invalid port, with surrounding whitespace and trailing `/` stripped. Tickets are
32-hex capabilities that expire after 60 s;
output never contains the host token. Input and service errors exit 1 with bounded `error: ...`
messages, argparse usage errors exit 2. Both commands accept `--json` for one compact key-sorted
JSON object with no human lines (`rooms`: `{rooms, count, max_rooms}` with `count == len(rooms)`
after `--limit`; `queue`: ticket or leave reply fields, `position: null` when admitted), and
`rooms --watch SECONDS` polls every 0.1 to 3600 seconds with a UTC header per human refresh or one
compact JSON object per line with `--json`, stopping on errors (exit 1) or Ctrl-C (exit 130,
`error: interrupted`); watch is polling only, with no Tk/browser UI, no match-allocation UI, no
TUI/daemon and no retry/backoff.

Room capacity is bounded at 1 to 16 players, matching the game's static match admission capacity.
`--max-joiners N` on `rooms_relay.py serve` (default 16) sets the service ceiling and is validated
on startup (an invalid value or match port range exits 1 with an error). `POST /rooms` accepts an
optional `"max_joiners"` integer from 1 to the service ceiling (default 16); `0`, `17`, non-integers,
booleans and `null` are rejected with 400. The per-room cap drives UDP joiner eviction, queue
admission, browser `max_joiners`/`state`, queue tickets and the join cap; existing create, lookup
and browser response shapes are unchanged. Queue capacity stays 16 per room. The PGS party
payload's `partyMax: 4` is a party-UI field, left unchanged and separate from the 16-player match
admission limit.

Room-per-match records associate a room code with an allocated instance port:

| endpoint | effect |
|---|---|
| `POST /matches` | optional strict JSON object with any of `game_host`, `game_port`, `ttl`, `max_joiners`; allocates the lowest free port in the match range (default 7900 to 7999) when `game_port` is omitted, or registers a supplied port; creates the room and match atomically and returns 201 `{"room": <room create object>, "match": <match view>}`; the host token appears only in `room` |
| `GET /rooms/<CODE>/match` | public match view `{id, room_code, state, max_joiners, instance: {host, port}, relay: {host, port}, ttl, expires_in}`; never returns the token; malformed code 400, valid-format unknown, expired or room-without-match 404 `{"error": "unknown match"}` |
| `DELETE /rooms/<CODE>` | the existing host-token delete (`X-Room-Token`, 403 on wrong/missing token) releases both the room and its match record/port; room heartbeat keeps both alive and TTL expiry also releases the port |
| `rooms_relay.py serve --match-port-min/--match-port-max` | explicit allocation range (default `7900`/`7999`); integers 1 to 65535, min at most max, span at most 1024 ports, and the range must not overlap the relay UDP range |

A duplicate live match port returns 409 `{"error": "match port already in use"}`; exhausting the
allocation range returns 503 `{"error": "no match ports available"}`; reaching `max_rooms` returns
503 `{"error": "service full"}`. A supplied `game_port` may be outside the allocation range.
Existing `POST /rooms` creates are not match records and keep their legacy behavior (including
allowing the same game port in multiple ordinary rooms); only live match records reserve a port.
Port reservation is metadata only: the coordinator does not bind or probe the game port, so an
operator must choose non-overlapping ranges across services and a real game or server process
must listen on the allocated port. Match records live in memory with their room and reset on
restart.

Relay moderation gives the host control over UDP peers at the relay itself:

| endpoint | effect |
|---|---|
| `POST /rooms/<CODE>/kick` | host token (`X-Room-Token`); exactly `{"peer": "ip:port"}`; removes a joined peer from the room, evicts its direct socket or bridge flow and pending datagrams, and frees its seat (promoting a queued ticket); 200 `{"ok": true, "peer", "joiners", "occupancy"}`; unknown peer 404 |
| `POST /rooms/<CODE>/ban` | host token; `{"peer": "ip:port"}`, `{"peer": "a.b.c.d"}` (any port) or `{"peer": "a.b.c.d/8..32"}` (IPv4 CIDR, prefix 8 to 32, network address required, host bits rejected); optional `reason` (string, control characters rejected, trimmed, at most 200 characters), optional `ttl` (number 1 to 3600 seconds, default 300); creates or refreshes a ban and removes every matching joined peer from the room; 201 `{"ok": true, "ban": {"peer", "reason", "ttl", "expires_in"}, "ban_count", "max_bans": 64}` with the canonical target in `peer`; 64 bans per room shared across target forms, 503 `ban list is full` when full |
| `DELETE /rooms/<CODE>/ban/<PEER>` | host token; URL-encoded target (any of the three forms; encode the CIDR `/` as `%2F`); lifts that exact canonical ban; 200 `{"ok": true, "peer", "ban_count", "max_bans"}`; 404 `unknown ban` |
| `GET /rooms/<CODE>/moderation` | host token; token-free state `{"code", "scope": "udp-relay", "joiners", "joiner_count", "bans", "ban_count", "max_bans"}` with sorted joiners and bans (`peer` canonical target, `reason`, `ttl`, `expires_in`) |

A peer is identified by the source IPv4 `ip:port` the relay observes. Kick ends only the current
session and accepts exact `ip:port` only: the peer may reconnect unless banned. Banning accepts three
canonical target forms in the same `peer` field: exact `ip:port` (one source port), an IPv4 address
`a.b.c.d` (any source port from that address), or an IPv4 CIDR `a.b.c.d/8..32` (any source port from
an address in the network, including network and broadcast addresses). The CIDR must be the canonical
network address (host bits are rejected, for example `10.0.0.1/24` is 400), prefixes below 8 or above
32 are rejected, IPv4 only, and a target is at most 21 ASCII characters; the canonical target string is
stored and returned in `peer`. A ban by address or CIDR closes the same-host source-port-change and
NAT-rebinding gap: adding it removes every matching joined peer and tears down their direct sockets,
bridge flows and pending datagrams (game replies on old flows are dropped), and it also blocks every
peer behind the same source public IP (shared NAT/CGNAT), while an exact `ip:port` ban still targets
one source port. Banning ignores future datagrams from matching source addresses on both direct and
bridge ingress; unban of that exact canonical target (another overlapping target still matches) or
TTL expiry restores forwarding. Distinct canonical target forms (address, `/32`, exact `ip:port`,
wider CIDR) are separate entries that share the 64-ban per-room cap and refresh the entry only on an
exact canonical target match. Bans are TTL-pruned and live in memory on the room, so room delete or
expiry clears them and a relay restart loses them. Bans filter joiner/data ingress and existing flows
only: host UDP control frames (`H`/`F`), host bridge flow replies and host-token HTTP moderation keep
working even if the host IP lies inside a banned address or CIDR. IPv6 ban targets are not supported. Moderation
routes require the host token, never echo it in responses, and return 400 for malformed
bodies/codes/peers/targets, 403 for bad or missing tokens, 404 for unknown room or target, 405 with
`Allow` for wrong methods and 413 above the 4096-byte body limit.

Python helpers in `tools/rooms_relay.py` wrap these routes with the room's `X-Room-Token`:
`kick_peer(service_url, code, token, peer, timeout=10.0, ca_file=None)`,
`ban_peer(service_url, code, token, peer, reason="", ttl=DEFAULT_BAN_TTL, timeout=10.0, ca_file=None)`,
`unban_peer(service_url, code, token, peer, timeout=10.0, ca_file=None)` and
`get_moderation(service_url, code, token, timeout=10.0, ca_file=None)`. They normalize the room code and
validate the token (32 lowercase hex characters), peer targets, reason and TTL locally before any HTTP
request, URL-encode the unban target (for example `/` as `%2F` and `:` as `%3A`), send the token only in
`X-Room-Token`, accept `timeout`/`ca_file` with the same HTTPS-only CA rules as the other helpers, and
strictly validate the reply shape (exact keys, nested ban entries, integer counts, no unknown keys or
token) returning the endpoint shapes above. Failures raise bounded `RelayError` subclasses carrying the
server's error text (`BadToken` 403, `UnknownRoom` 404, `BodyTooLarge` 413, `ServiceFull` 503; 400/405/
429 as `RelayError`) and never echo the host token. `HostRoom` adds `kick(peer, timeout=10.0)`,
`ban(peer, reason="", ttl=DEFAULT_BAN_TTL, timeout=10.0)`, `unban(peer, timeout=10.0)` and
`moderation(timeout=10.0)`, which require a started room: before `start()` they raise
`RelayError("the room has not been created")`, while calls after `stop()` return the bounded server 404;
they use the stored room code, token and `ca_file`, and return the same validated token-free results
without printing the token; `HostMatch` has no moderation methods. Python helpers and `HostRoom` methods
only: there is no launcher or browser moderation UI, no launcher moderation CLI, no ban persistence, no
shared list with mock account moderation, and no federation across rooms.

Rate limiting protects both public ingress points with bounded token buckets, on by default. HTTP per-client
keys aggregate IPv6 clients by their `/64` prefix, and an optional global HTTP budget can additionally cap all
HTTP clients:

| surface | behavior |
|---|---|
| HTTP room API | token bucket per client source IP: by default the socket peer (`X-Forwarded-For`, `Forwarded` and `X-Real-IP` are ignored); with trusted proxies configured, only requests whose socket peer is in the trusted list use `X-Forwarded-For` (all header lines combined, walked right-to-left skipping trusted entries to the first untrusted valid IPv4/IPv6 address), and untrusted peers still ignore `X-Forwarded-For`, `Forwarded` and `X-Real-IP`; missing, blank, malformed, overlong or all-trusted chains fall back to the socket peer; only `X-Forwarded-For` is parsed, nothing is echoed or logged, and resolved keys share the same buckets and table cap; IPv4 clients use their exact address, while every valid IPv6 client key (socket peer or trusted-proxy resolved) is normalized to its canonical compressed `/64` network prefix (for example `2001:db8:1:2::/64`), so different addresses in one subscriber `/64` share one bucket and different `/64`s are separate; non-IP or malformed fallback keys are unchanged, and IPv4-mapped IPv6 addresses (`::ffff:a.b.c.d`) are not unwrapped to IPv4 and follow the same `/64` rule (mapping to `::/64`, shared with other `::/64` addresses); default 100 requests/s with burst 256; over-limit requests return HTTP 429 JSON `{"error": "rate limit exceeded"}` with an integer `Retry-After` seconds header before route, body or token handling and change no room state |
| Global HTTP budget | optional and disabled unless both `RoomService(http_global_rate=..., http_global_burst=...)` or `serve --http-global-rate`/`--http-global-burst` are set (both-or-none); uses the same rate/burst validation and bounds as `--http-rate`/`--http-burst` (zero, negative, non-finite and out-of-range values rejected); for these new flags, one-sided flags, numeric-invalid values and malformed non-numeric arguments exit 2 with an error, while the existing `--http-rate`, `--http-burst`, `--udp-*` and `--rate-table-cap` flags keep their existing exit-1 numeric-invalid and exit-2 malformed behavior; one in-memory single-process bucket per service (capacity 1, independent of `--rate-table-cap`), checked atomically with the per-client bucket so neither bucket consumes a token when either denies; applies to all HTTP requests, routes and methods including health; over-limit requests return the same HTTP 429 JSON with `Retry-After` equal to the maximum integer ceiling of the denying buckets; no room state mutation; UDP is unaffected; default off preserves the existing per-client behavior |
| UDP relay ingress | token bucket per observed source IPv4 `ip:port` on each room's relay socket, default 500 datagrams/s with burst 500; excess datagrams are dropped before control, join, flow, pending, reply or forwarding handling; direct per-joiner return sockets are not limited |

Each per-client limiter keeps a bounded table of tracked addresses (default 1024 entries), prunes idle
buckets and evicts least-recently-used entries. `rooms_relay.py serve` flags `--http-rate`, `--http-burst`,
`--udp-rate`, `--udp-burst` and `--rate-table-cap` set the rates, bursts and per-client table cap; values are
validated at startup, and invalid, non-finite, zero, negative or out-of-range values exit 1 with an
error. The optional global HTTP budget is configured with `--http-global-rate`/`--http-global-burst`
(both-or-none); for these two new flags, one-sided flags, numeric-invalid values (zero, negative,
non-finite or out-of-range) and malformed non-numeric arguments exit 2 with an error, while the existing
`--http-rate`, `--http-burst`, `--udp-rate`, `--udp-burst` and `--rate-table-cap` validation and exit
behavior is unchanged. `--rate-table-cap` bounds per-client tables only; the global bucket is a single
entry. No mock, audience or launcher traffic is rate limited.

Trusted reverse proxies: `RoomService(..., trusted_proxies=[...])` and the repeatable
`rooms_relay.py serve --trusted-proxy IP_OR_CIDR` flag (at most 64 entries) list the proxy
addresses or CIDRs whose requests may set the HTTP rate-limit client key from
`X-Forwarded-For`. Each entry is an IPv4 or IPv6 address (stored as `/32` or `/128`) or a CIDR
in canonical network form; host bits, ports, brackets, zone suffixes, quotes, whitespace,
control or non-ASCII characters and entries over 64 characters are rejected, an invalid or
over-limit `--trusted-proxy` exits 2 with an error, and invalid constructor values raise
`RelayError`. Duplicate entries are deduplicated in order. Only `X-Forwarded-For` is read, via
all its header lines combined (at most 1024 characters and 64 comma-separated entries, each at
most 45 characters), and each token must be a bare IPv4/IPv6 address. The resolver walks the
chain right-to-left, skips entries inside the trusted list, and keys the bucket on the first
untrusted address; missing, blank, malformed, overlong or all-trusted chains fall back to the
socket peer. `Forwarded`, `X-Real-IP` and the PROXY protocol are never consulted, UDP relay
keying is unchanged, and there is no proxy authentication or PROXY protocol. The HTTP API can
be served over HTTPS with `--tls-cert`/`--tls-key`; trusted-proxy header trust is unchanged by
TLS. Only enable trusted proxies
for reverse proxies you control, make sure the proxy overwrites or appends the client address
correctly (never trust forwarding headers from the open internet), and never list `0.0.0.0/0`
or `::/0`: trusting every peer lets any client spoof its limiter key. IPv4 and IPv6 families
match directly; IPv4-mapped IPv6 addresses are not unwrapped to IPv4. Rate-limit keys for IPv6
clients, including IPv4-mapped `::ffff:a.b.c.d`, use the canonical `/64` prefix of the resolved
address; mapped addresses are not unwrapped to IPv4 and share `::/64` with other `::/64`
addresses.

Limits: the relay carries UDP only; there are no accounts or passwords beyond the room code, host
token and queue tickets; the UDP relay data plane stays plaintext (no DTLS or encryption) and
there is no STUN, UPnP or ICE; the five-byte prefix `RRS1 ` is reserved for relay
control, so a game payload starting with it is dropped; the advertised relay host is the request's
`Host` header unless `--advertise` is set, so pass `--advertise` when players reach the service by
its public address; a self-hosted service is the only mode (there is no public default service);
IPv4 only for the relay data plane and ban targets; and each room uses one port from the service's UDP range. Relay moderation is per-room in
memory over the host-token HTTP API with Python client helpers and `HostRoom` methods; there is no launcher or browser moderation UI, and no Tk
room-browser/queue or match-allocation UI (launcher CLI `rooms`/`queue` list/join/check/leave only),
no ban persistence across restarts or global/cross-room bans, no IPv6 relay data-plane or ban-target
support, and no shared-NAT/CGNAT
per-user policy or allowlist; IP/CIDR bans affect all peers sharing the same source IP, and live NAT
rebinding/shared-NAT behaviour and live game/client reaction are not verified. Optional TLS
applies to the rooms HTTP API only (operator-provided certificate/key, TLS 1.2 or newer); the UDP
relay data plane stays plaintext (no DTLS), and the mock, audience and registry have no TLS. There
is no mTLS or client certificate authentication, no ACME/certificate provisioning, rotation or
encrypted-key passphrase support, no PROXY protocol or proxy authentication, and no cipher or
TLS-version configuration; certificate verification/handshake failures and the single-port
HTTPS-only listener are loopback-tested, while live HTTPS and reverse-proxy TLS deployment
behaviour are not verified. The relay data plane is
IPv4 only; HTTP trusted-proxy client keys accept IPv4 or IPv6 addresses, matched per family, and
IPv4-mapped IPv6 addresses are not unwrapped; IPv6 HTTP rate-limit keys use the canonical `/64`
prefix. Rate-limiting trusted-proxy handling is static over the
configured peers only: there is no proxy authentication, PROXY protocol, dynamic discovery,
`Forwarded`/`X-Real-IP` parsing or UDP header handling; broad or shared proxy trust affects every client
behind it, malformed headers fall back to the peer, and live reverse-proxy deployment/header behaviour
(overwrite versus append, multi-proxy chains, IPv4-mapped addresses, shared-NAT load) is not verified.
TLS is available on the rooms HTTP API (HTTPS-only HTTP port) but not on the UDP relay, mock,
audience or launcher itself.
Rate limiting covers the rooms service HTTP API and room relay socket only. Per-client HTTP buckets
key on the client source (IPv4 exact address; valid IPv6 addresses aggregated by canonical `/64`
prefix, including IPv4-mapped addresses under `::/64`), and UDP buckets key on the observed source
`ip:port`. Buckets are in memory and per process; there is no distributed or multi-process budget,
no persistence across restarts, and no per-account, per-CIDR (beyond the fixed IPv6 `/64` rule) or
per-route budget. An optional single-process in-memory global HTTP budget can cap all HTTP clients
together; when enabled it is shared by every client and an exhausted global bucket can throttle all
HTTP requests including health (UDP has no global budget). All devices and privacy addresses inside
one IPv6 `/64` share a client bucket, so a shared subscriber prefix can throttle itself, while
cross-`/64` address rotation is bounded only by the global budget when enabled. Source-port rotation
and table eviction can bypass buckets, TCP accept and bandwidth floods are not addressed, and the
loopback-tested defaults are not verified against live game packet rates, shared-NAT load, live
IPv6/mapped-address/global-budget behavior or larger deployments. The service is a single foreground
process (Ctrl+C stops it).

Accounts, sessions and persistence
----------------------------------

In the default stock mode the mock keeps its unsigned client-keyed identity, cookies and
`GUL_IID`/`GUL_NAME`/`GUL_JWT` overrides unchanged. Setting `GUL_SESSION_AUTH=1` switches identity
to signed server-issued sessions. The three new reserved prefixes `/accounts`, `/moderation` and
`/sessions` return 404 `{"error": "session auth disabled"}` when auth mode is off instead of the
old generic `{}` catch-all; all other stock routes and reply bytes are unchanged.

Token format and session behaviour (`GUL_SESSION_AUTH=1`):

- Tokens are three-segment HS256 JWT-shaped strings: `base64url(header).base64url(payload).base64url(HMAC-SHA256)`.
  The header is `{"alg":"HS256","typ":"JWT"}`; the payload carries `user`, `iat`, `exp` and a 32-hex
  `jti`. Base64url padding is kept. The default TTL is 3600 s.
- The development default secret is `restreamed-dev-session-secret` and is not for untrusted
  networks; a non-blank `GUL_SESSION_SECRET` overrides it. Secrets and tokens are never logged; the
  `Authorization` header value is logged as `<redacted>`.
- A bearer is `Authorization: Bearer <token>`. In auth mode, client tracking ids, `hns_session`
  cookies, path player ids, unsigned JWTs and `GUL_IID`/`GUL_NAME`/`GUL_JWT` pins are ignored for
  selection and issuance, and unauthenticated requests cannot fall back to a default identity.
  `startSession` and a bare `GET /auth/check` issue a fresh signed session; `/auth/check` with a
  valid bearer returns that session's records.
- Without a bearer, these stay public in auth mode: `GET /stream/profile`,
  `GET /games/streamline/active_user`, `POST /audience/override` and `/audience/override/clear`,
  `GET /channels/<id>/mods`, `GET /channels/<id>/mods/current`, `GET /channels/<id>/poll`, and the
  pre-login remoting ops `doHandshake`, `checkVersion`, `getConfig`, `getOpenServer`, `getServerIp`,
  `processUrl` and `getCurrentIP` (identity-injecting `GUL_OP_CTX_OPS`/`GUL_CTX_INTO_CONFIG` ops
  require a bearer). Everything else, including `/users/*`, `/parties*`, `/channels`,
  `/remoting-config`, `/accounts/*`, `/moderation/*` and `/sessions/revoke`, requires a valid bearer
  and answers 401 `{"error": "unauthorized"}` otherwise. Auth gates run before route method checks;
  an authenticated wrong method (including PUT, PATCH, DELETE) returns 405 JSON.
- `POST /sessions/revoke` with a bearer revokes the presented token and returns
  `{"ok": true, "revoked": true, "user": <id>}`; other sessions remain valid. Revocation is held in
  memory, bounded at 4096 entries (409 `{"error": "revocation list full"}` when full), and resets on
  restart. `/auth/check` keeps its existing JSON shape.

Account store (`GUL_ACCOUNT_STORE`):

- Backend selection: `GUL_ACCOUNT_STORE_BACKEND` chooses `json` (the default) or `sqlite`; unset,
  blank or whitespace selects `json` and case/spacing is normalized. Any other value is rejected
  cleanly with 500 `{"error": "accounts: backend must be json or sqlite"}` and the log line
  `accounts refused`, creates no store file, and leaves the other routes serving. The direct
  `AccountStore` constructor takes `backend="json"|"sqlite"` and never reads the environment.
  Unset or blank `GUL_ACCOUNT_STORE` keeps the store in memory for the process lifetime for both
  backends (`sqlite` then uses an in-memory SQLite database). No store file is opened or created
  while auth mode is off.
- JSON (default): a document with `schema_version` `1`. Saves write a temporary file in the same
  directory, fsync and atomically replace the store (mode 0600 where supported). The document is
  strictly validated on load; corrupt JSON, invalid UTF-8, wrong schema version, invalid fields,
  non-object documents or files larger than the cap are moved to `<path>.corrupt` (one fixed backup
  name, overwritten on later recovery) and the store starts empty. The mock logs
  `account store recovered` when this happens.
- SQLite (`sqlite`): stdlib `sqlite3` schema version `1` with tables `meta`, `profiles`, `matches`,
  `bans` and `reports` plus two indexes; match and report ids remain derived (`m<seq>`, `rp<seq>`)
  and every operation, validation message, limit, ordering and error class matches the JSON store.
  The file is created lazily on the first write (mode 0600, parent directories as needed), one
  connection is serialized by the store lock, and every mutation is one explicit transaction that
  rolls back on error. It uses `DELETE` journaling and `synchronous=FULL`, so no persistent
  `-wal`/`-shm` sidecars remain. On load the full schema, primary keys, foreign key, index
  definitions, 4096-byte page size, `DELETE` journal mode and row invariants are validated; a
  corrupt, non-SQLite, wrong-schema, non-4096-page, non-DELETE-journal, orphan-row or oversized file
  is moved to `<path>.corrupt` (fixed backup, stale sidecars removed) and the store starts empty.
  Lock/busy, read-only/permission and I/O failures raise a clean store error (503 over HTTP)
  without moving a healthy file. `close()` is idempotent; the next operation after close lazily
  revalidates the file (in-memory state is lost on close). The mock does not migrate or back up
  automatically; use the CLI below.
- Limits: 4 MiB cap, 256 profiles, 50 history entries per profile, 20 default match list, 128 bans
  and 128 reports. For JSON the cap is the serialized document size; every mutation serializes a
  candidate copy first and refuses above 4 MiB with 409, leaving the in-memory state and existing
  file byte-identical. For SQLite the cap applies to the main database file in fixed 4096-byte
  pages (`floor(max_bytes / 4096)` pages, at least 1); the empty schema uses about 45 KiB, so small
  caps refuse the first write with 409 and leave no file, sidecar or created directory behind, while
  the default 4 MiB fits a maximum-shape database (about 750 KiB). Each transaction checks the page
  count before commit and maps a full database to the same limit error, rolling back the mutation.
  One mock process should own one store path; both backends are local and single-process, with no
  credentials, multi-host coordination or TLS. Back up a store with the verified CLI below, or for
  SQLite by stopping the mock (or closing the store) and copying the file. Identities are
  per-process, so persistence follows the login allocation order (`player1`, `player2`, ...):
  starting a new mock and logging in the same order maps to the same stored profiles and bans;
  there is no durable account credential. Body limit for these routes is 8192 bytes (413 above it).
- Migrate and back up (`tools/accounts.py`): explicit `--source`/`--target` paths and
  `--source-backend`/`--target-backend` values (`json` or `sqlite`) are required; the CLI reads no
  environment variables and has no default paths. `migrate` validates and copies a store between
  backends (same-backend rewrites included) with the default limits (4 MiB, 256 profiles, 50
  history entries per profile, 128 bans, 128 reports). `backup` writes a verified copy and a
  `<target>.sha256` sidecar containing `<64 lowercase hex>  <basename>\n` in strict UTF-8;
  `verify --target PATH --checksum-file PATH` checks a backup against its checksum without writing.
  The source is read read-only and validated without quarantine: a corrupt, invalid, wrong-schema
  or over-limit source exits 1 and creates no target, checksum or `.corrupt` file.

  ```
  python3 tools/accounts.py migrate --source accounts.json --source-backend json --target accounts.sqlite --target-backend sqlite
  python3 tools/accounts.py migrate --source accounts.sqlite --source-backend sqlite --target accounts.json --target-backend json
  python3 tools/accounts.py backup --source accounts.sqlite --source-backend sqlite --target backup.sqlite
  python3 tools/accounts.py verify --target backup.sqlite --checksum-file backup.sqlite.sha256
  ```

  Migration maps match `m<N>` and report `rp<N>` IDs to SQLite sequence numbers and back, so
  sequences, gaps, history order, bans, reports, `report_seq` and every profile field are preserved;
  future operations take the same next IDs on both backends. SQLite-derived IDs canonicalize
  leading-zero JSON IDs (`m01`→`m1`, `rp01`→`rp1`); duplicate numeric report sequences and integers
  above SQLite's signed 64-bit range are refused for SQLite targets. JSON-to-JSON preserves ID
  strings and uses a stable ascending numeric report sort (equal numeric IDs keep their input
  order); output JSON is compact and deterministically ordered. Unknown backends, missing flags and
  usage errors exit 2; operational and validation errors print `error:` and exit 1 without
  tracebacks. `--force` replaces an existing target (and for `backup`, its checksum file); without
  it an existing target or checksum file is refused. The source and target must differ (also via
  symlink or hard link), directories are refused, and target parent directories are created as
  needed and removed when empty on failure. Targets are staged in the parent directory, fsynced,
  mode 0600 and published atomically, leaving no partial target, temp or SQLite sidecar; `--force`
  never replaces the source. On a failed `backup --force` publish, any existing target and checksum
  pair is restored byte-identically via same-parent backup files (a single-file `migrate` keeps the
  old target until its atomic replace). SQLite backups use the consistent SQLite backup API and
  work while the mock is open (lock/busy errors exit 1 clean; paths with spaces, `#` or `?` work);
  JSON backups copy the validated exact bytes. The checksum basename must be valid UTF-8 without
  control characters (including CR/LF) or backup refuses before staging and verify rejects the
  sidecar; malformed, oversized, wrong-basename or mismatched checksums exit 1. Restoring a backup
  is a manual file replacement while the mock is stopped or closed, with the matching backend and
  format; there is no automatic migration, restore, scheduling or UI.

| endpoint | request and effect |
|---|---|
| `GET /accounts/profile` | own profile; auto-creates a level 1 / 0 XP profile using the session display name |
| `POST /accounts/profile` | exactly `{"displayName": str}` (1 to 32 characters after trimming, no control characters); returns the updated profile |
| `POST /accounts/matches` | exactly `{"mode": str, "result": "win"\|"loss", "score": int}`; records the result and returns the match and profile; mode matches `^[a-z0-9][a-z0-9_-]{0,31}$`, score is 0 to 1000000 |
| `GET /accounts/matches?limit=N` | N 1 to 50 (default 20); newest-first history, count, requested limit and history_limit 50 |

The profile fields are `player_iid`, `display_name`, `level`, `xp`, `xp_total`,
`xp_for_next_level`, `matches_played`, `wins`, `created_at` and `updated_at`. Progression is
deterministic: a win awards 100 XP, a loss 25 XP, a level needs 100 XP, `level = 1 + xp_total // 100`
and `xp = xp_total % 100`; no endpoint accepts arbitrary XP or level values. Identity is always the
bearer user; a path or body cannot name another user. This stored progression is server-side only:
it is not fed into `loadPlayerFromSession`, the session record or the client's
`AdvancementComponent`. The home progression fields (`GUL_PLAYER_*`), `GUL_DSUR_HX_INLINE_XP` and
the offline-XP/stream-scope decisions are unchanged.

Moderation (`/moderation/*`, auth mode only): the match creator's session is the host; matches are
in memory (maximum 64, capacity 1 to 16, default 4) and reset on restart.

| endpoint | authority and effect |
|---|---|
| `POST /moderation/matches` | any bearer; optional `{"capacity": 1..16}`; creates a match with the caller as host, 201 |
| `GET /moderation/matches/<id>` | member only; match view (id, host, capacity, members, member_count, full) |
| `POST /moderation/matches/<id>/join` | any bearer; joins unless banned (403) or full (409); idempotent for members |
| `POST /moderation/matches/<id>/kick` | host only; exactly `{"player": id}`; removes a member (kicked members may rejoin) |
| `POST /moderation/matches/<id>/ban` | host only; `{"player": id, "reason"?: str}`; missing or blank reason is stored as empty string; present non-string, longer than 200 characters or control characters is 400; bans block future joins to that host's matches |
| `POST /moderation/matches/<id>/close` or `DELETE /moderation/matches/<id>` | host only; closes the match and frees the slot |
| `POST /moderation/matches/<id>/report` | member only; exactly `{"target": id, "reason": 1..200 chars}`; target must be a member and not the caller |
| `GET /moderation/bans` | any valid bearer; self-scoped read of rows whose host is the caller, newest-first, limit 128; another host, member or outsider gets 200 with own rows or an empty list, never 403 |
| `GET /moderation/reports` | any valid bearer; self-scoped read of the caller's host rows, newest-first, `?limit` 1 to 128 (default 128), count and limit; other callers get 200 with own rows or an empty list |

Bans are host-scoped and persistent with a store path (maximum 128 total); reports are host-scoped,
member-created, persisted with a store path (maximum 128 total, shared across hosts) and newest-first
by id. There is no match-scoped listing route and no global/operator ban or report dismiss flow.
Limits: no passwords, no TLS, no live-client verification of auth-mode bearer coverage across every
leg, no durable cross-restart identity mapping, no launcher flags or browser UI for these routes,
and no shared ban list: mock account moderation and the rooms relay's host-token UDP kick/ban
enforcement (including IPv4 address/CIDR targets) are separate. The account store backend (JSON
default or SQLite) is local and single-process; limits, host scoping and route behaviour are the
same on both backends. Run auth mode on a trusted network with a non-default
`GUL_SESSION_SECRET`.

Audience that plays along
-------------------------

`tools/audience.py` serves a small local page and JSON API for voting on the next mod beside the
mock. Start the mock, then the audience tool:

  python3 tools/audience.py
  python3 tools/audience.py --mock http://127.0.0.1:8096 --bind 0.0.0.0 --advertise 192.168.1.20
  python3 tools/audience.py --mod-pack path/to/pack.json

The defaults are mock `http://127.0.0.1:8096`, bind `127.0.0.1`, port `8100`, channel `local`;
`GUL_STREAM_WINDOW`, `GUL_STREAM_AUDIENCE`, `GUL_STREAM_SEED` and `GUL_STREAM_CHANNEL` supply the
tool defaults when set. `--mod-pack PATH` (default `GUL_MOD_PACK`, else the stock rules) selects the rules
pack: it sets the poll options, the poll window when neither `--window` nor `GUL_STREAM_WINDOW` is set, and
the override duration. `GET /api/state` carries the active `pack` object and the page shows
`Rules pack: <id> (<short hash>)`. Open the printed URL to see the current mod, the next mod(s), the offered
options with tallies and remaining time. Vote from the page form or with `POST /api/vote`
(`{"option": "...", "poll_id": "a1"}`); `GET /api/state` returns the same state as JSON. One vote
per viewer cookie per poll is counted, and a viewer may change the choice while the poll is open
(an identical repeat is idempotent). Cookies are identity only, not authentication. A poll with no
votes has no winner; ties go to the lexicographically greatest mod id. The winner replaces the
channel's current mod at poll close for that mod's catalogue duration; when no override is active
the deterministic rotation answers unchanged. The overlay's `stream_channel` should match the
audience channel (default `local`). `viewer.can_vote` is true while the poll is open, independent
of mock reachability; `next` is ordered by `(ends_at, slot)` ascending like `queue` (when `current`
is null, `next` equals `queue` in that order).

The page and API use `POST /audience/override` and `POST /audience/override/clear` on the mock to
set or clear a channel override; the mock's `GET /channels/<id>/mods/current` and
`GET /channels/<id>/mods` return the winning slot with source `audience` while it is active and fall
back to source `rotation` at expiry, when no override is active, or after clear. Every override push
includes `pack_hash`, so a mock running different rules rejects it with HTTP 400 and the mock's JSON
error body appears in `mock.error`. The audience tool
pushes the active override before every state read and clears when none is active; it clears on
expiry, startup and stop, validates every `{"ok": true}` reply, and uses one-second mock timeouts.
If the mock is unreachable the page still renders with an error note and the poll continues in
memory; with an active local override the page still shows that current slot.

Limits: loopback/LAN HTTP only, IPv4, no accounts, authentication, TLS or moderation, and the mock
override route is unauthenticated; state is in memory only (restarting resets polls, votes and poll
ids; a crashed audience leaves at most an override the mock ignores after `ends_at`); polls advance
only when the page or API is requested; there is no Twitch or chat integration; there is no
persistence.

Mod rules packs
---------------

The stream layer's rules are server-authoritative data: a JSON rules pack chooses which catalogue mods
appear and gives each a duration, weight and bingo group, plus the poll window. With no pack selected
the built-in stock pack runs: the 22-mod Tag pool in the transcribed template order, each mod's
template duration, weight and bingo group, and a 25-second poll window.

A pack is one UTF-8 JSON object:

    {
      "schema_version": 1,
      "game_build": "5b548cd1b6b0c803b043db467df8c8a4c03b302a2edece97c07f782396c9a422",
      "id": "my-pack",
      "timing": {"poll_window_seconds": 20},
      "mods": [
        {"id": "game_mod_floor_is_lava", "duration": 30, "weight": 4, "group": 1},
        {"id": "game_mod_pleb", "duration": 15, "weight": 2, "group": 1}
      ]
    }

- `schema_version` is `1`; `game_build` is the exact SHA-256 pin of the supported `Streamline.exe`
  shown above; `id` matches `^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`.
- `mods` is a non-empty list of at most 29 catalogue mod ids, in draw order (order is significant and
  part of the hash). Each entry has exactly `id`, `duration`, `weight` and `group`.
- `duration` (1–3600 s) is the rotation slot length and the winner override duration; `weight`
  (> 0 to 1000) is the draw weight for rotation and polls; `group` (1–4) is the bingo slot.
- `timing.poll_window_seconds` (1–3600 s) is the voting window.

Validation is strict and bounded: files are at most 64 KiB, keys and objects must match the schema
exactly, unknown or missing fields are rejected, JSON duplicate keys, `NaN`/`Infinity`, overflowing
numbers, unknown or duplicate mod ids, a missing or invalid group, and wrong schema version or
game-build pin all fail with a clear `invalid mod pack:` error. The canonical pack hash is the SHA-256
of the sorted-key compact JSON of the validated pack (the `mods` order is kept), so formatting and
key order do not change it while any rule change does.

Select a pack with the environment or a flag:

    GUL_MOD_PACK=path/to/pack.json python3 mock_appserver.py 8096
    python3 tools/launcher.py host --mod-pack path/to/pack.json
    python3 tools/audience.py --mod-pack path/to/pack.json
    python3 tools/mod_packs.py validate path/to/pack.json
    python3 tools/mod_packs.py stock > stock.json

`GUL_MOD_PACK` unset or blank uses the stock rules. `--mod-pack` on the launcher and audience tools wins
over `GUL_MOD_PACK`. `GUL_STREAM_WINDOW` still overrides the pack's poll window when set; the other
`GUL_STREAM_*` knobs and `GUL_ROTATION_SEED` keep their meanings, and `GUL_STREAM_MODE` remains
`tag`-only. Standalone users should give the same pack to the mock and the audience tool (the launcher
does this for both the mock child and the in-process audience).

`/stream/profile` adds a `pack` object (`id`, `schema_version`, `game_build`, `hash`) to the existing
profile fields; audience `/api/state` carries the same object and its page shows the pack id and short
hash. Every audience override push includes `pack_hash`; a mock running different rules answers HTTP
400 with a JSON error and the audience surfaces that error in `mock.error`.

An invalid explicit pack refuses rather than falling back: every rules-consuming stream route returns
HTTP 400 with `{"error": "invalid mod pack: ..."}` (including `/channels` when `GUL_STREAM=1`; `POST /vote/`
returns `{"accepted": false, "error": ...}`), while `/channels` with `GUL_STREAM` unset, the override
clear route and non-stream routes keep serving; the launcher and audience CLI exit 1 before starting
anything. An override for a mod absent from an explicit pack is rejected. With no explicit pack
selected (stock), `/audience/override` keeps accepting any of the 29 catalogue mods with the catalogue
duration and group; with an explicit pack it accepts only the pack's `mods` with the pack's duration
and group.

Limits: packs carry server-authoritative rules only. There is no client mod loader, asset distribution
or manifest service, pack files are validated as data but not signed, and the mock snapshots a pack
when a rotation or poll session starts, so restart the mock after editing a pack file. Rules remain
limited to the 29 catalogue mod templates; `GUL_STREAM_MODE` other than `tag` is still undecoded, and a
pack's `mods` list is the rotation/poll pool in place of the Tag allow-list.

Mock reference
--------------

```
python3 mock_appserver.py 8096
```

No environment is required: the working login configuration (datastore reply, entity template,
session context) is the default. The knobs below exist for A/B-testing an alternative reply.

| variable | default | selects |
|---|---|---|
| `GUL_BASE` | `http://127.0.0.1:8096` | the URL clients are told to use; set it to your LAN address |
| `GUL_BIND` | `0.0.0.0` | the interface the server listens on |
| `GUL_DSUR_B_OPS` | `startSession` | which remoting ops answer with the datastore update reply |
| `GUL_DSUR_HX` | `1` | `1` pushes the entity template alongside the entity; `0` sends the entity alone |
| `GUL_DSUR_HX_TEMPLATE` | `1` | include the template blob with the entity |
| `GUL_DSUR_HX_EMPTY_TEMPLATE` | `0` | send the template blob with no component definitions |
| `GUL_HS_MODE` | `resultdsur` | handshake reply shape; `error` returns a `Result.Error` marker |
| `GUL_USER_POLL_DELAY` | `10` | user-watcher long-poll hold, seconds |
| `GUL_USER_WATCH_HOLD` | the poll delay | explicit hold override for the user watcher |
| `GUL_SERIALIZE` | `0` | `1` restores the handler-wide request lock. Requests run in parallel by default so a held watcher poll does not stall another client's legs |
| `GUL_HEARTBEAT_SEC` | `30` | interval the mock reports on the client-heartbeat leg |
| `GUL_PUBLIC_IP` | `127.0.0.1` | address returned by `getCurrentIP` |
| `GUL_COOLDOWN` | `10` | `hostedAutojoinCooldownSecs` in the handshake config |
| `GUL_SERVER_ENV` | `local` | `serverEnvironment` in the handshake config (`local`, `staging`, `prod`) |
| `GUL_AUTH_ACCOUNTS` | `1` | `0` omits the account records from the auth-check reply |
| `GUL_PGS_ACCOUNTS` | `1` | `0` omits the account records from the party payload |
| `GUL_PGS_PARTY_WINDOW` | `300` | seconds an identity stays in the party member list |
| `GUL_PGS_PARTY_OWNER_RECORD` | unset | `1` serves the party owner as a record instead of a bare id |
| `GUL_ACCOUNT_STREAMOTE` | unset | `1` marks the served account as a Streamote account |
| `GUL_FAKE_PLAYER` | unset | sets `fakePlayerID` in the handshake config, selecting the fake-player login path |
| `GUL_JWT` | dev token | overrides the PGS token every identity is issued |
| `GUL_RCONF` | unset | `1` answers `/remoting-config` with a JSON session context instead of `{}` |
| `GUL_MAX_BODY` | `8388608` | largest declared request body; anything above is refused with 413 before it is read |
| `GUL_REQUEST_TIMEOUT` | `120` | seconds a connection may stay silent before its thread is dropped; keep it above the long-poll hold |
| `GUL_USER_WATCH_STAMP` | `advance` | `echo` returns the requested stamp, so no update is delivered |
| `GUL_NAME_PREFIX` | `Player` | prefix for the auto-assigned display names (`Player1`, `Player2`, …) |
| `GUL_IID` | auto | pin `playerIID` for every session (single-client tests) |
| `GUL_NAME` | auto | pin the display name; pair it with `GUL_IID` |
| `GUL_COOKIES` | `0` | `1` issues the `hns_session` cookie so keyless legs keep the session identity (LAN tests with two clients) |
| `GUL_PGS_PARTY_ID` | `p1` | party id reported by the PGS party legs |
| `GUL_PGS_ROLES` | empty | comma-separated PGS roles on the user record; `broadcaster` makes NEW MATCH skip the stream sign-in and open the map picker |
| `GUL_PLAYER_LEVEL` | `1` | `lastPlayerLevel` on the player record; the client writes these back from its own advancement component, so this is reported state, not a way to grant progress |
| `GUL_PLAYER_XP` | `0` | `lastXpIntoLevel`, reported the same way |
| `GUL_PLAYER_XP_NEXT` | `100` | `lastXpForNextLevel`, the denominator the client displays |
| `GUL_DSUR_HX_INLINE_XP` | unset | serve the local player with an inline `AdvancementComponent` carrying this `xp`, plus an empty level list. The client reads progression from that component, so this is the only server-side way to make the home UI treat the profile as progressed; default-off, and a non-empty level list is untested |
| `GUL_OPEN_SERVER` | unset | `disabled` or `nofree` answer `getOpenServer` with those `OpenServerResponse` variants instead of `OSServer` |
| `GUL_GAME_HOST` | `127.0.0.1` | the host a joining client is told to travel to; set it to the host's LAN address |
| `GUL_SERVER_IP` | unset | answer `getServerIp` with `SIServer{host, port, party, playerSession, gameSession}`; unset answers `SIHostNotConnected`. Endpoint fields come from `GUL_GAME_HOST`, `GUL_GAME_PORT`, `GUL_JOIN_PARTY`, `GUL_JOIN_SESSION`, `GUL_JOIN_GAMESESSION` |
| `GUL_STREAM` | unset | `1` adds the simulated live channel to `/channels` (the home menu's stream entry); the rotation, current-mod, poll and `stream/profile` routes answer regardless |
| `GUL_STREAM_MODE` | `tag` | allow-list the rotation draws from |
| `GUL_STREAM_WINDOW` | `25` | poll window, seconds |
| `GUL_STREAM_AUDIENCE` | `14` | size of the simulated audience |
| `GUL_STREAM_SEED` / `GUL_ROTATION_SEED` | `1` | seed the poll audience and the mod rotation |
| `GUL_STREAM_VIEWERS` | `42` | viewer count the live-channel entry reports |
| `GUL_STREAM_CHANNEL` | the session's identity id | channel id the stream legs answer for |
| `GUL_MOD_PACK` | unset | path to a JSON mod rules pack; unset or blank uses the stock rules |
| `GUL_SESSION_AUTH` | `0` | `1` enables server-issued signed sessions, bearer checks and the account/moderation routes; default keeps the stock unsigned token and identity keys |
| `GUL_SESSION_SECRET` | dev default | HMAC secret for signed session tokens; unset/blank uses the documented development default |
| `GUL_ACCOUNT_STORE` | unset | path to the account store; format selected by `GUL_ACCOUNT_STORE_BACKEND`; unset/blank keeps profiles, bans and reports in memory for the process lifetime (SQLite uses an in-memory database) |
| `GUL_ACCOUNT_STORE_BACKEND` | `json` | account store backend: `json` (JSON document) or `sqlite` (SQLite file at `GUL_ACCOUNT_STORE`, or in-memory SQLite when that path is unset or blank); unset or blank `json`; invalid rejected cleanly |
| `GUL_LOG` | `runtime/mock_appserver.log` | request log path (the log directory is created if missing) |

Each login gets its own display name (`Player1`, `Player2`, ...), so two clients show distinct names.
The module docstring of `mock_appserver.py` lists every knob, including the reply-shape experiments used
while reverse-engineering; the table above is the set a normal run needs.

Patching your client
--------------------

Patch a copy of your own executable; nothing patched is distributed here.

  python3 tools/patch_client.py --profile host-play \
      --in "/path/to/Streamline/hns/Binaries/Win64/Streamline.exe" \
      --out Streamline.host.exe

  python3 tools/patch_client.py --profile host-play --verify Streamline.host.exe
  python3 tools/patch_client.py --detect Streamline.host.exe
  python3 tools/patch_client.py --profile list

Profiles:

  client    answers the launcher identity request, so the stock login flow can reach the
            local server when the game is launched directly rather than through Steam.
  home-model  client plus the cosmetics fix: the HOME player model is dressed.
  play      home-model plus the loading-screen fix: a native-travel join reaches the
            match instead of staying on the LOADING widget.
  all-cosmetics  play plus the full cosmetic id set and the null-id guard: every
            slot page opens and lists its items.
  all-cosmetics-equip  the above plus the selection caves and the item-id fix: an
            out-of-range or unowned pick reports the game's error instead of
            crashing, a listed item applies the entity the UI holds, and an item the
            player owns applies silently. Items the player does not own still report
            the missing container entry (see the limitation above).
  host-play the working host: host plus the launcher identity cave and the
            cosmetic/loading fixes, so it passes the launcher check, reaches the mock
            login and renders a joined match.
  host-mod  host-play plus the mod-apply cave: the id the service currently serves,
            written to a shared cell by the overlay, is applied through the game's own
            apply path; an empty cell leaves the game's own pick alone. Experimental.
  host      the host byte patches and caves without the launcher identity or the
            cosmetic/loading fixes: identity, post-match loop, round timer, the
            login/admission byte patches and the match-data patches. Started directly
            it stops at the launcher check.
  host-min  the same byte patches without any cave: no .rdata mapping, no stubs, for
            bisecting which cave causes a problem.
  list      print every site with its virtual address, file offset and purpose.

`--add NAME` and `--drop NAME` override single sites of a profile.

The patcher holds only the original bytes it checks at each site and the stubs it injects, and it
refuses to write anything unless every original byte still matches: it reports the site that did
not, so a different game build fails loudly instead of producing a half-patched executable. It also
refuses to overwrite its own input.

The caves live in the zero padding at the end of `.rdata` and `.pdata`, so the patch raises each
used section's VirtualSize to its SizeOfRawData and sets MEM_EXECUTE. Every profile then recomputes
the PE optional-header checksum so the binary stays self-consistent. If you edit bytes yourself:

  python3 tools/fix_pe_checksum.py Streamline.host.exe

The pak patch is the other half: it redirects the client's backend URL.

  python3 tools/pak_patch_url.py "/path/to/Streamline/hns/Content/Paks/hns-WindowsNoEditor.pak" \
      'https://api.playstreamline.com' 'http://127.0.0.1:8096/////////'

Then start the game.

Manual host and join (reference)
---------------------------------

1. **Get your own copy of the game.** You need your own legally obtained copy; nothing in this
   repository ships game code or assets.
2. **Redirect the pak, once per copy.** The client's backend URL lives in the pak:
   `python3 tools/pak_patch_url.py "<copy>/hns/Content/Paks/hns-WindowsNoEditor.pak" \
   'https://api.playstreamline.com' 'http://127.0.0.1:8096/////////'`
   The address in the pak is where the client dials, so it must match `GUL_BASE` exactly. The patch
   is same-length: the trailing `/` characters pad the replacement to the original length, so a
   longer host name leaves less room and can run out.
3. **Patch copy A as the host:**
   `python3 tools/patch_client.py --profile host-play --in "<A>/hns/Binaries/Win64/Streamline.exe" --out Streamline.host.exe`
   then put `Streamline.host.exe` back as `Streamline.exe` and write a `listen.ini` next to it:

       [/Script/EngineSettings.GameMapsSettings]
       GameDefaultMap=/Game/Maps/GameCon/GameCon_PersistentLevel
       LocalMapOptions=?game=Tag?listen?IsHost=true?PlayerSessionID=host-1

   Use `host-play`, not `host`: the bare `host` set stops at the launcher identity check, and
   `host-play` adds the DRM cave and the HOME-model and loading-screen fixes. The host does not log
   in to the mock; its listen match starts from the boot URL above. Pass the map file on the command line with
   `-EngineIni=<path>\listen.ini` — a fresh copy may not have the config directory the engine reads,
   and the flag works regardless.

4. **Patch copy B as the joiner:** `--profile play`.
5. **Start the mock** where both copies can reach it:
   `python3 mock_appserver.py 8096`
   The defaults are the working configuration. For a LAN, set the pak address and `GUL_BASE` to the
   mock's address, for example `http://192.168.1.20:8096`, and set `GUL_GAME_HOST` to A's address:
   the join reply carries that host, so leaving it at `127.0.0.1` sends B to itself.
6. **Start A**, for example
   `Streamline.exe -NOSTEAM -EngineIni="<A>\listen.ini" -windowed -resx=1024 -resy=768`.
   It boots GameCon as a listen server on UDP 7777 and waits for a second player.
7. **Start B.** It logs in through the mock; the mock's `processUrl` reply carries the join link,
   and B travels into A's match. If B stays on HOME, launch it with
   `-RunURL=streamline:/join/game/1`.
8. **Expect:** B logs `Welcomed by server (Level: /Game/Maps/GameCon…)`, A logs
   `Join succeeded`, and both render the round intro, HUD and timer.

If a copy is launched directly rather than through Steam, add the `client` profile to it (or use
`--profile play`, which includes it). Steam supplies the launcher identity itself; a direct launch
needs the cave that answers the same request.

Layout
------

  mock_appserver.py          Reference implementation of the client wire protocol.
                             Speaks the game's haxe.remoting dialect, serves the PGS
                             legs (session, resource watchers, channels, polls), and
                             logs every exchange. Each watcher is answered under its
                             own plural key (`users`, `parties`, `channels`, ...).
                             This is the seed of the real server.

  tools/launcher.py         One-command path from an owned Streamline install to a
                             hosted or joined match: detect, prepare, host, join,
                             servers, rooms, queue, stop, host services and optional Tk GUI.

  tools/report.py           Offline redacted diagnostics report: launcher config and
                             session health, mock log tail and last launcher error;
                             never sends data.

  tools/haxe_ser.py          Serializer/deserializer for the game's Haxe wire format,
                             including the datastore update response and entity streams.

  tools/hxinflate.py         Parser for entity type-info streams and inflated entities.

  tools/pak_patch_url.py     Same-length in-place pak patcher. Redirects the game's
                             backend URL in your own copy, with entry-hash refresh and
                             footer re-signing. Fully reversible.

  tools/pakdump.py           UE4 v3 pak reader: index listing and extraction.

  tools/registry_server.py   Community-server registry: serves the list the overlay
                             reads, accepts heartbeats, and TCP-probes entries so dead
                             servers drop out.

  tools/rooms_relay.py       Room coordination service and UDP relay: create, look up,
                             refresh and close rooms over HTTP, optional HTTPS (TLS 1.2+)
                             for the HTTP API with verified clients and a CA option,
                             1-to-16 room capacity, room-per-match allocation and lookup,
                             a token-free room browser and join queue, host-token relay
                             moderation endpoints with Python client helpers and HostRoom
                             methods, and carry the game's UDP between a host bridge and
                             joiners without port forwarding.

  tools/accounts.py          Server-issued HS256 session tokens, a bounded account
                             store (JSON default with schema version 1, atomic saves
                             and corruption quarantine; optional SQLite backend with
                             transactions and a page-capped file) and host-scoped
                             moderation matches, bans and reports, plus a
                             migrate/backup/verify CLI for JSON and SQLite stores.
                             Import-safe and stdlib-only.

  tools/audience.py          Local audience vote page and JSON API: shows current/next
                             mods and poll options, records one vote per cookie per poll,
                             and pushes the winning override to the mock stream routes.

  tools/mod_packs.py         Mod rules pack loader and validator: schema version 1,
                             game-build pin, stock pack, canonical hash, and the
                             `validate` and `stock` CLI.

  tools/verify_server.py     Conformance check for any server implementation: sends the
                             legs the client really sends and asserts the shapes it
                             parses (`--base http://host:port`, exit 0 when all pass).

  tools/patch_client.py      Patch your own Streamline.exe into the working builds:
                             the login/admission byte patches, the identity cave, the
                             post-match loop and the round timer. Verifies every site
                             before writing and recomputes the checksum.

  tools/fix_pe_checksum.py   Recompute the PE optional-header checksum after editing
                             the executable yourself.

  tools/overlay/             Injected ImGui overlay (DLL) that patches only in memory: it
                             arms the map-loaded latch so a native-travel join renders, and
                             hosts the find/host buttons. See its README.

  tools/u16scan.py           UTF-16LE string extractor for binary triage.
  tools/unwind.py            Unwind/exception metadata helpers for the shipped binary.
  tools/stackscan.py         Stack-frame scanning helper.
  tools/throwscan.py         Exception/throw-site scanning helper.
  tools/memdump.py           Read-only process memory dump helper.
  tools/mdread.py            Minidump reader.

  tests/                     Offline contract tests for the serializer, entity payloads,
                             mock replies and patcher tables. No game launch required.

The original server domain
--------------------------

`api.playstreamline.com` is not operated by this project, and is not operated by
Proletariat, Valve, Blizzard Entertainment, Microsoft, or Twitch.

Do not point a client at it. Players who still own Streamline on Steam pass the launcher
check and reach that host directly, with no patch applied, and a server at that address
can send the client arbitrary data. Use the pak patch instead: it redirects the client to
a host you control and is fully reversible.

Roadmap
-------

Two projects follow: a replacement for the stream layer (in-game voting plus a simulated audience
driving the game's own mod system), and a host that is not a player. The server half of the stream layer
exists: polls, a simulated audience, and a vote-free rotation drawn from the game's own mod catalogue,
with the current slot at `GET channels/<channel>/mods/current` and the effective profile at
`GET stream/profile`. These routes answer without any knob; `GUL_STREAM=1` only adds the simulated live
channel to the `/channels` list. Applying a chosen
mod to a live match is the step still open. Both are described in
[StreamLayer](https://github.com/Lakeland97/restreamed/wiki/StreamLayer) and sequenced in the
[roadmap](https://github.com/Lakeland97/restreamed/wiki/Roadmap).

Ownership, local-data and third-party rules are on the wiki [Onboarding](https://github.com/Lakeland97/restreamed/wiki/Onboarding) page.

Contributing
------------

See [CONTRIBUTING.md](CONTRIBUTING.md).

Legal
-----

This repository contains only original tools and code: no game files, no decompiled
code, and no assets. Patchers edit your own copy and nothing is redistributed. The server
is written from protocol analysis and observed client behavior. You need your own legally
obtained copy of the game. Ownership, no-affiliation, local-data and third-party rules are
on the [Onboarding](https://github.com/Lakeland97/restreamed/wiki/Onboarding) page.

License
-------

MIT. See LICENSE.
