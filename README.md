<p align="center"><img src="assets/banner.svg" alt="multibird: several NetBird profiles running side by side without subnet collisions" width="100%"></p>

# multibird

Run several [NetBird](https://netbird.io) profiles at the same time. multibird compares the subnets of a
profile with the subnets of the host before it starts the profile. If there is a collision, the profile
does not start and the host network does not change.

**Status: first version, for Linux with systemd.** There is no release yet: build it from source.

## Requirements

- Linux with systemd and systemd-resolved
- NetBird 0.85.2 or later (the `netbird` program in `/usr/bin`)
- [mise](https://mise.jdx.dev), to build

## Build and install

```sh
mise trust && mise install
mise run build
sudo ./bin/multibird install
```

`install` copies the program to `/usr/local/bin` and writes the systemd units. Run it again after an update.

## Quick start

```sh
sudo multibird add work --management-url https://netbird.example.com
sudo multibird add home                 # the NetBird cloud
sudo multibird up work home             # shows a login URL if a login is necessary
multibird status
sudo multibird up work --enable         # also start it at boot
```

Use `--setup-key-file FILE` with `add` to log in with a setup key.

A new profile gets a new key, also if the computer has an old NetBird installation in `/etc/netbird`.

To use a profile of the normal NetBird service again, with no new login:

```sh
sudo netbird profile list --show-id
sudo multibird import office           # --as NAME gives another name
```

The normal service must not use that profile at the same time. `import` refuses this and tells you what to do.

## The check

`up` first connects the profile without a network interface and reads its networks. Then it compares them with the interfaces, routes, gateway and DNS servers of the computer, and with the other profiles. `BLOCK` stops the start. `WARN` does not.

```console
$ sudo multibird up work
work   overlay 100.71.0.0/16, fd9c:c9b0:d2cb:7b63::/64   routes 2
BLOCK  192.168.1.0/24  work route "office-lan" (id office-lan)
       192.168.1.0/24  wlan0, local LAN
Not started. The host network is unchanged.
  Skip the route:      multibird up work --skip-route office-lan
  Accept the overlap:  multibird up work --allow-overlap 192.168.1.0/24
multibird: profile work: network collision
```

Two cases need more care:

- The computer reads some routing tables only after the main table, for example the table of the normal NetBird service. A route of a profile that contains a network of such a table takes its traffic, so it is a `BLOCK`.
- A server of a profile (management, signal, relay) that is inside a route of a running profile is a `BLOCK`, because that route takes the traffic to the server.

Some networks show only after the start: for example two routes with the same ID and different ranges. `up` then stops the profile again, and the computer had these routes for a short time.

While profiles run, the **guard** does the same check every 5 seconds, because a server can add a route and a laptop can move to another network.

- A route that now collides is skipped. The profile stays connected. `status` shows the route and the reason.
- The guard uses the route again when the collision is gone for some seconds. It waits longer for a route that collides again and again.
- It never changes a route that you skipped. To skip a route of the guard permanently: `sudo multibird up work --skip-route ID`.
- Between two profiles, the newer route is skipped.
- A collision of an overlay network is only reported.
- A route that NetBird does not list has no ID, so the guard cannot skip it. The guard reports it: stop the profile with `sudo multibird down NAME`.

## Commands

| Command | Function |
| --- | --- |
| `add NAME` | Register a profile, with a new key. It does not start it. |
| `set NAME` | Change the server (before the first login) or the setup key. |
| `import NETBIRD-PROFILE` | Copy a profile of the normal NetBird service. |
| `up NAME... \| --all` | Check, then start. Flags: `--skip-route`, `--use-route`, `--allow-overlap`, `--strict`, `--enable`. Give one route ID for each flag, and repeat the flag for more. |
| `down NAME... \| --all` | Stop. `--disable` also removes the start at boot. |
| `check [NAME...]` | Do the check only. |
| `list`, `status [NAME]` | Show the state. `--json` is possible. |
| `exec NAME -- ARGS` | Run a `netbird` command against one running profile, for example `exec work -- status -d`. It refuses the commands that act on the computer or on the normal service (`service`, `vnc-agent`, `profile select`, `up --foreground-mode`, `login --log-file`). |
| `remove NAME` | Remove a profile. `--purge` also deletes its private key. |
| `doctor` | Find problems with NetBird, DNS, the firewall and leftovers. |
| `uninstall` | Remove the units. `--stop` stops the profiles, `--purge` deletes all keys. |
| `completion SHELL` | Write the completion script for bash, zsh or fish. |

Commands that change the system run again through `sudo`. Exit codes: 0 success, 1 error, 2 wrong use, 3 collision, 4 login necessary.

## How it works

Each profile has its own unmodified NetBird daemon, as the systemd unit `multibird@NAME`, with its own state, socket, interface `wt-NAME`, port and firewall table. The daemons put their routes in the main routing table, so they do not delete the routes of each other. The normal `netbird` service can run beside them, and multibird does not change it. At boot, each unit compares the last known networks of its profile with the computer, and does not start if there is a collision. The guard is the service `multibird-guard`, which runs only while a profile runs.

## Limits

- No exit node in a multibird profile. Use the normal NetBird service for an exit node.
- Two networks that overlap cannot be used at the same time. Skip one route, or change the network.
- NetBird cannot open your own nftables tables that have a `drop` policy for more than one profile. `sudo multibird doctor` finds this and shows the commands.
- When a NetBird daemon stops, it removes its own firewall rules from the iptables tables of the host. If you added a rule that is identical to one of them, the daemon can remove it too.
- `--strict` applies until the unit starts again. The start at boot does not use it.
- If you deselect a route with `netbird` that the guard skips already, the guard still uses it again later. Use `--skip-route`.
- Linux with systemd only. macOS and Windows are not supported yet.

## Development

```sh
mise run check                    # lint, unit tests, cross compile
mise run fmt
mise run lab:up                   # two NetBird networks in rootless Podman
mise run e2e                      # end-to-end tests
mise run e2e:1 ::: e2e:2          # the same in two parts at once
mise run lab:status
mise run lab:down
```

The end-to-end tests need rootless Podman and the kernel modules `wireguard`, `tun` and `dummy`. They do not change the network of your computer.

multibird is an independent project. It is not made or approved by NetBird.

## License

[BSD 2-Clause](LICENSE)
