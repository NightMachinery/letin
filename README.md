# letin

Let someone you trust reach your Mac over SSH, for a limited time.

```
letin on 2h      # allow it for two hours (default: a day; at most 30 days)
letin status     # until when, and who is connected right now
letin off        # stop at once
```

- **Works from anywhere.** Your Mac connects out to a small relay on a server, so routers and
  shared networks are no obstacle. With two relays, the second takes over when the first is out
  of reach.
- **Needs no administrator password.** It uses the SSH server that ships with macOS, run in your
  own account, one process per connection. Apple's Remote Login stays off, and no port stays open
  for others to find.
- **Off means off.** When the time is up, or you say `letin off`, open connections are cut and
  the program ends. After a restart, access resumes only until its original end.
- **The relay is not trusted.** It passes on encrypted traffic and holds no key to your Mac.
- **You can see it.** A door in the menu bar is open while access is on, with a menu to stop it or
  allow a day. `letin log` lists past visits. Notifications are optional: `letin notify on`.

Requires macOS 14 or later on the Mac that lets others in.

## On the Mac that lets others in

You need an invite, one long line that starts with `letin1-`, from the person you let in.

Copy the install command from the [latest release](https://github.com/NightMachinery/letin/releases/latest).
It downloads one file, checks it, and puts `letin` in `~/.local/bin`. Then, in a new Terminal window:

```
letin setup      # paste the invite
letin on
```

`letin doctor` checks every step and says what is wrong. `letin update` installs a newer release;
nothing updates by itself. `letin uninstall` removes everything.

**What you allow.** While access is on, the person can do in Terminal what you can: read, change and
delete your files, and run programs. They could also extend their own access or edit the log. They do
not learn your password, and actions that need it stay out of reach. macOS may ask you before `letin`
may open Desktop, Documents or Downloads.

Settings are in `~/.config/letin/config.toml`.

## On a server: the relay

Any Linux server with Docker and one open TCP port will do. On your own machine, install letin and
run `letin key`. On the server, with a copy of the `relay` directory:

```
sh setup.sh --admin 'ecdsa-sha2-nistp384 AAAA... laptop' --version v0.1.0 --sha256 HASH
```

It prints the relay's fingerprint. The relay runs in an empty, read-only container without any
privileges. Run the script again to update.

## On the machine that visits

```
letin relay add home relay.example.org:7022 SHA256:...
letin visitor add laptop "$(letin key)"
letin invite her-mac             # prints the invite: works once, for 30 days
letin list                       # which Macs, on or off, until when
letin ssh her-mac                # or: letin ssh her-mac COMMAND
```

`letin ssh-config` shows the one line that makes plain `ssh`, `scp` and `rsync` work.

To visit from a second machine, install letin there too and add its `letin key` with
`letin visitor add` on the first, before you make the invite. Once the Mac is registered, copy it
over: `letin export her-mac | ssh second letin import`. To let a new machine in later,
run `letin allowed add NAME KEY` on the Mac, then `letin visitor add` and `letin grant her-mac` on
your side.

## How it works

```
your ssh ── letin proxy ──▶ relay ◀── letin (background) ── sshd
    └───────────── one SSH connection, encrypted end to end ─────────────┘
```

1. An invite holds the relays' addresses and fingerprints, the visitors' public keys, a single-use
   code and a secret.
2. `letin setup` makes two keys on the Mac: one logs in to the relays, the other is the Mac's SSH
   identity. The code registers the first with each relay, and is then used up there. If two
   machines ever use one invite, at different relays, `letin list` says so and accepts neither.
3. The Mac's user name and SSH identity go back through the relay, sealed with the secret. The relay
   never sees the secret, so it can neither read them nor swap in an identity of its own.
4. While access is on, the Mac keeps one connection to a relay. For each visit the relay asks for a
   channel, and letin starts `/usr/sbin/sshd` for it.
5. Each allowed key carries the end time, so sshd itself refuses it afterwards, whatever happens to
   letin.

**If a relay is broken into,** the attacker can cut connections, see when and how much you
connect, and talk to the Mac's sshd without a key. They cannot log in, read the traffic or pose as the Mac.

**Limits.** letin is no protection from the person you let in: they could leave something behind that
outlives their access. Releases are checked against a checksum, but not signed. A sleeping Mac cannot
be reached.

Keys are ECDSA P-384; the connections to the relay use ML-KEM-768 with X25519 for key exchange.

## Building

```
./test.sh              # needs a Mac: the tests use its real sshd and ssh
./release.sh v0.1.0    # every release file, into dist/release
```

MIT license.
