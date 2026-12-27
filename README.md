<div align="center">

<img src="img/logo.png" width="150" alt="Nexora logo">

# Nexora Agent

**The small program that connects a Linux host to [Nexora Lab](https://github.com/johnvexcoder/nexora-lab).**

It reports metrics, containers, disks, sensors and logs, and carries out actions where you allow them.<br>
One binary, no runtime to install, no open port.

[![Version](https://img.shields.io/static/v1?style=for-the-badge&label=Version&message=3.0%20RC&color=34D399)](https://github.com/johnvexcoder/nexora-agent/releases)
[![Go](https://img.shields.io/static/v1?style=for-the-badge&label=Go&message=Standard%20library%20only&color=00ADD8&logo=go&logoColor=white)](go.mod)
[![Platform](https://img.shields.io/static/v1?style=for-the-badge&label=Linux&message=deb%20%7C%20rpm%20%7C%20apk%20%7C%20Arch&color=A78BFA&logo=linux&logoColor=white)](#installation)
[![License](https://img.shields.io/static/v1?style=for-the-badge&label=License&message=GPLv3&color=3B82F6&logo=gnu&logoColor=white)](LICENSE)
[![Ko-fi](https://img.shields.io/static/v1?style=for-the-badge&label=Support&message=Ko-fi&color=FF5E5B&logo=kofi&logoColor=white)](https://ko-fi.com/johnvexcoder)

[**Install**](#installation) ·
[**Features**](#features) ·
[**Actions**](#allow-actions) ·
[**Configuration**](#configuration) ·
[**Troubleshooting**](#troubleshooting) ·
[**Support**](#support-the-project)

<br>

<img src="img/host.webp" alt="A host in Nexora Lab with the metrics its agent reports">

</div>

<br>

## Overview

Nexora Lab is the dashboard. Nexora Agent is what runs on each host it watches: a Proxmox node, a Docker host, a Raspberry Pi or any other Linux machine. It finds out by itself what the host has to offer, sends it to your Nexora, and keeps a live connection so that things show up at once.

- **It only makes outgoing connections.** The host opens no port, and nothing on your network can call the agent.
- **It reports without root.** The service runs as its own user in a hardened systemd sandbox.
- **It does nothing on its own account.** Restarting, updating and terminals are off until root on that host allows them.

> [!NOTE]
> Version 3 is new, written in Go, and a release candidate: well tested by its automated tests, but not yet on many real machines. It replaces the [Node.js agent (v2)](#the-nodejs-agent-v2), which keeps working with the same Nexora.

## Contents

- [What's new in version 3](#whats-new-in-version-3)
- [Features](#features)
- [How it works](#how-it-works)
- [Installation](#installation)
- [Allow actions](#allow-actions)
- [Send logs](#send-logs)
- [Configuration](#configuration)
- [Commands](#commands)
- [Security](#security)
- [Upgrading and removing](#upgrading-and-removing)
- [Troubleshooting](#troubleshooting)
- [The Node.js agent (v2)](#the-nodejs-agent-v2)
- [Development](#development)
- [Support the project](#support-the-project)
- [Credits](#credits)
- [License](#license)

## What's new in version 3

| | Version 2 | Version 3 |
| --- | --- | --- |
| **Needs** | Node.js 24 and its modules | Nothing. One static binary of about 9 MB |
| **Installs from** | A clone of this repository | Packages for Debian, Fedora, Alpine, Arch and their relatives |
| **Runs under** | systemd | systemd and OpenRC |
| **Joins with** | An API key you copy | A one-time token |
| **Proves who it is with** | The API key | A certificate that renews itself, with the key as a fallback |
| **Talks to Nexora** | One request at a time | Over a live connection, or HTTP when there is none |
| **Logs** | – | System journal and containers, if you turn it on |
| **Actions** | – | Containers, services, updates, power, guests, scripts and terminals, if you allow them |

It also measures better. Slow collectors no longer hold up the others, network totals don't count a bridge and its port twice, failing disks are reported as failing instead of disappearing, and packet loss is measured. Names and units are the same as before, so your history continues.

## Features

The agent looks at the host when it starts and turns on what fits. Whatever is missing is left out and never reported as zero.

| Part | What it reports | How often |
| --- | --- | --- |
| **Linux** | CPU, memory, swap, file systems, processes, services, pending packages, system details | 1 s |
| **Docker and Podman** | Containers, health, images, Compose projects | 5 s |
| **Network** | Interfaces, throughput, gateway, DNS, latency, packet loss, public IP | 5 s |
| **Sensors** | Temperatures, fans, voltages | 5 s |
| **Proxmox VE** | Node details, hardware, ZFS and Ceph health | 10 s |
| **SMART** | Health and remaining life of disks | 5 min |
| **Logs** | Journal and container logs, off at first | live |

It also tells Nexora right away when something changes for the worse: high temperature or load, a failing disk, a stopped fan, a degraded ZFS pool, an unhealthy container, or an unreachable gateway or DNS server. Events wait on disk while Nexora can't be reached, and are sent afterwards.

## How it works

```mermaid
flowchart TB
  N["<b>Nexora Lab</b>"]
  subgraph host["Your host"]
    A["<b>nexora-agent</b><br/>own user, no root"]
    L["Linux, Docker, sensors,<br/>disks, Proxmox, logs"]
    O["<b>nexora-agent-operator</b><br/>root, only if you allow something"]
  end
  N <== "mutual TLS, opened by the agent" ==> A
  A -- "reads" --> L
  A <-- "sealed requests" --> O
```

Two services share one binary. **nexora-agent** collects and reports. **nexora-agent-operator** carries out actions; it starts only when you allow something, and accepts only requests that the Nexora you enrolled with has signed. The first passes requests on to the second but can neither read nor make them.

Where mutual TLS can't be reached, the agent falls back to its API key. Over plain HTTP it does so only until mutual TLS has worked once; after that, a blocked port can't make it send the key in the clear.

## Installation

**You need** a Linux host with systemd or OpenRC, root access to it, and a running [Nexora Lab](https://github.com/johnvexcoder/nexora-lab#installation).

> [!IMPORTANT]
> The first v3 release isn't on the [releases page](https://github.com/johnvexcoder/nexora-agent/releases) yet, and the command below downloads from there. Until then, [build it yourself](#build-it-yourself).

### 1. Create a token

In Nexora, open **Settings → Agents → Enroll a host**. Choose how long the token lives and how many hosts may use it.

### 2. Run the install command

Nexora shows it with your address filled in. It looks like this:

```bash
curl -fsSL https://github.com/johnvexcoder/nexora-agent/releases/latest/download/get.sh \
  | sudo sh -s -- --dashboard-url https://nexora.lan/api
```

It asks for the token and doesn't show it while you paste it. Then it picks the right package for your system, checks it against the release's checksums, installs it, enrolls the host and starts the service.

### 3. Check it

```bash
sudo nexora-agent diagnose
```

The host shows up in Nexora within seconds, with the badges **mTLS** and **Live**.

### Options

Add these to the end of the install command. On a host that already has the agent, running it again upgrades it and adds what you pass.

| Option | What it does |
| --- | --- |
| `--docker` | Reports containers. Gives the agent access to the Docker socket, which is as good as root |
| `--privileged` | Runs as root, for disk health and all sensors |
| `--logs` | Sends this host's logs, see [Send logs](#send-logs) |
| `--allow-insecure-http` | Allows an address without HTTPS. Only on a network you trust |
| `--version X.Y.Z` | Installs a certain version |
| `--no-start` | Installs and sets up, but doesn't start |
| `--tarball` | Uses the plain binary instead of a package |
| `--token-file FILE` | Reads the token from a file instead of asking, for installs nobody watches |
| `--api-key-file FILE` | Uses an API key instead of a token |
| `--require-signature` | Stops if the release's signature can't be checked |

With [cosign](https://docs.sigstore.dev/) installed, the installer also checks that the release was signed by this repository's release workflow. Without cosign it can only check that the download is complete, so install cosign first if you want to be sure who built it.

<details>
<summary><b>Supported systems</b></summary>

<br>

| Package | For |
| --- | --- |
| `.deb` | Debian, Ubuntu, Proxmox VE, Raspberry Pi OS |
| `.rpm` | Fedora, RHEL, Rocky, Alma, openSUSE |
| `.apk` | Alpine (OpenRC) |
| `.pkg.tar.zst` | Arch Linux and relatives |
| `.tar.gz` | Everything else |

Each one comes for `amd64`, `arm64`, `armv7`, `armv6`, `386` and `riscv64`.

</details>

### Build it yourself

You need Go 1.23 or newer, make and git. This builds a Debian package for a 64-bit PC; use `rpm`, `apk` or `archlinux` for another format, and `arm64` for another processor.

```bash
git clone https://github.com/johnvexcoder/nexora-agent.git
cd nexora-agent
make package ARCHES=amd64 FORMATS=deb
sudo apt install ./build/release/nexora-agent_*_amd64.deb
```

Then join it to Nexora with a token and start it:

```bash
sudo nexora-agent enroll --url https://nexora.lan/api   # asks for the token
sudo systemctl enable --now nexora-agent
```

## Allow actions

A new host only reports. What Nexora may do there is decided on the host, by root:

```bash
sudo nexora-agent operator allow containers updates
sudo nexora-agent operator status
```

| Name | Allows |
| --- | --- |
| `containers` | Start, stop and restart containers and Compose stacks |
| `services` | Start, stop, restart and reload system services |
| `updates` | Look for package updates and install them |
| `power` | Restart or shut down the host |
| `guests` | Start, shut down, stop and restart VMs and LXC guests (Proxmox) |
| `maintenance` | Clean up Docker, trim and rotate logs, scrub ZFS pools |
| `scripts` | Run the scripts in `/etc/nexora-agent/scripts` |
| `terminal` | Open a shell as the user you name with `--terminal-user` |
| `container-terminal` | Open a shell inside a container |

Names narrow it down, `*` is a wildcard and `!` leaves something out:

```bash
sudo nexora-agent operator allow containers='*,!vaultwarden' services='nginx,php*'
```

An exception counts for every name a service has: `!ssh` also covers `sshd`, where that is the same one. A host that joined with an API key instead of a token asks you once to compare the fingerprint of Nexora's certificate authority.

`services` doesn't include units that restart or shut down the host; those need `power` as well.

To take it back, use `deny` with the same names. It works even when Nexora is down, closes open terminals within seconds and stops scripts that are still running. An update that is already being installed is left to finish, because cutting it off would do more harm.

```bash
sudo nexora-agent operator deny all
```

> [!WARNING]
> `updates`, `scripts`, `containers` and `container-terminal` can all lead to root on the host, and so can `terminal` for a user who may use `sudo`. Allow them only if you trust everyone who may use them in Nexora. The command tells you when the terminal user can become root.

## Send logs

Nexora can search the system journal and container logs of all your hosts. It is **off at first**, because logs can contain personal data and secrets that applications print. To turn it on:

```bash
curl -fsSL https://github.com/johnvexcoder/nexora-agent/releases/latest/download/get.sh \
  | sudo sh -s -- --logs
```

Add `--docker` for container logs, unless the agent already has access.

- **Leave something out** with `LOG_EXCLUDE=cron,test-*`, or give a container the label `nexora.logs=false`.
- **When Nexora is down,** the agent waits and then catches up from the host's own logs, up to 24 hours back. It makes no copy of its own.
- **A chatty service** can send 200 lines a second (`LOG_RATE_LIMIT`). The rest is dropped, and a note says how many lines that was.
- **Alpine and other hosts without systemd** have no journal, so only container logs are sent.

## Configuration

Settings are in `/etc/nexora-agent/agent.env`. Restart the agent after a change:

```bash
sudo systemctl restart nexora-agent
```

| Setting | Default | What it does |
| --- | --- | --- |
| `DASHBOARD_URL` | set when you enroll | Address of Nexora, ending in `/api` |
| `API_KEY_FILE` | `/etc/nexora-agent/agent-api-key` | Where the key is. It is read again for every request, so you can replace it any time |
| `ALLOW_INSECURE_HTTP` | `false` | Allows HTTP to another machine. Only on a network you trust |
| `POLL_INTERVAL` | `10000` | Milliseconds between reports |
| `EVENT_CHECK_INTERVAL` | `5000` | Milliseconds between checks for events |
| `LOG_LEVEL` | `info` | The agent's own log: `debug`, `info`, `warn` or `error` |
| `LOG_SHIPPING` | `off` | `on`, `journal`, `containers` or `off` |
| `LOG_EXCLUDE` | – | Services and containers to leave out |
| `LOG_RATE_LIMIT` | `200` | Lines per second for each service or container. `0` means no limit |
| `OPERATOR` | `auto` | `off` cuts the connection to the service that carries out actions |

<details>
<summary><b>More settings</b></summary>

<br>

| Setting | Default | What it does |
| --- | --- | --- |
| `MTLS` | `auto` | `off` uses only the API key, over plain HTTP too if you allow that |
| `MTLS_URL` | port 4443 of the dashboard's host | Address for mutual TLS, if it is a different one |
| `STREAM` | `auto` | `off` uses HTTP only, without a live connection |
| `HOST_ID`, `HOST_NAME` | found out | Identity and name of the host in Nexora |
| `DOCKER_SOCKET` | `/var/run/docker.sock` | Another container socket, such as Podman's |
| `STATE_DIR` | `/var/lib/nexora-agent` | Where certificate, identity and waiting events are kept |
| `PUBLIC_IP_CHECK` | on | `false` turns off the lookup of your public IP address, which asks a service on the internet |
| `MAX_EVENTS_PER_REPORT` | `50` | Events in one report |
| `PROTOCOL_VERSION` | `1` in packages | Format of reports. Falls back to `0` by itself |

</details>

## Commands

| Command | What it does |
| --- | --- |
| `nexora-agent diagnose` | Checks address, certificate, key, logs and what is allowed. Never prints secrets |
| `nexora-agent operator allow` / `deny` / `status` | Decides what Nexora may do on this host |
| `nexora-agent enroll` | Joins this host to Nexora with a token. `--force` replaces an enrollment |
| `nexora-agent healthcheck` | Succeeds if a report went through recently. For monitoring |
| `nexora-agent version` | Prints the version |

## Security

- **Joining.** The host makes its own key pair. The token never crosses the network; the agent proves that it has it, Nexora proves the same, and the API key comes back sealed.
- **Connecting.** The agent trusts only the certificate authority it got when it enrolled. Its certificate lasts 90 days and is renewed 30 days before that, with a new key each time.
- **Reporting.** The service runs as the user `nexora-agent` in a read-only sandbox. Docker, the journal and disk health need more rights, so each is a separate choice.
- **Acting.** Every request is signed by Nexora, sealed from end to end and good for one use. The host checks it against its own list, whatever Nexora has checked before.
- **Records.** The host's own log says what was done and who asked for it.

What you should know:

- **Without HTTPS, and as long as mutual TLS isn't in use, the API key travels in the clear.** The agent refuses that unless you allow it with `ALLOW_INSECURE_HTTP`. Open port 4443 on Nexora, and the key stays home.
- **`--docker` and `--privileged` make the agent as good as root**, whatever sandbox it runs in. Leave them out where you don't need containers or disk health.
- **Nexora is trusted with what you allow.** Whoever takes over your Nexora can do on this host what `operator status` lists, and nothing else.

Found a security problem? Please don't post the details in public. [Open an issue](https://github.com/johnvexcoder/nexora-agent/issues) that only says you found one, and you'll hear how to send them.

## Upgrading and removing

**Upgrade:** run the install command again, without a token. The agent keeps its settings and identity, and is restarted.

**Remove:** use your package manager. Settings and state stay unless you purge them. Then delete the host in Nexora under **Settings → Agents**, which also revokes its certificate and key.

```bash
sudo apt remove nexora-agent
```

**Coming from version 2:** installing the package takes over address, key and identity, so the host stays the same one in Nexora. Then switch the services:

```bash
sudo systemctl disable --now homelab-agent
sudo systemctl enable --now nexora-agent
```

To go back, swap the two names. Don't run both at once.

## Troubleshooting

Start with `sudo nexora-agent diagnose`. The agent's own log is here:

```bash
sudo journalctl -u nexora-agent -f
```

<details>
<summary><b>The host doesn't show up, or is offline</b></summary>

<br>

- `DASHBOARD_URL` must end in `/api`, and be HTTPS unless `ALLOW_INSECURE_HTTP=true`.
- Check that the host can reach Nexora on its web port and on 4443.
- A wrong or replaced key gives a 401. Create a new token and run `nexora-agent enroll --force`, after deleting the old entry in Nexora.

</details>

<details>
<summary><b>Enrolling fails</b></summary>

<br>

- `enrollment_clock_skew`: the clock is more than five minutes off. Turn on time synchronization.
- `enrollment_token_expired`: the token is too old, used up or revoked. Create another one.
- `host_already_enrolled`: Nexora knows this host already. Delete it there first.

</details>

<details>
<summary><b>It says "API key" instead of "mTLS"</b></summary>

<br>

The host can't reach Nexora's agent port. In Nexora's `.env`, `AGENT_TLS_BIND_ADDRESS` has to be an address your network can reach, and the firewall has to let TCP 4443 through. The agent tries again by itself.

</details>

<details>
<summary><b>Temperatures, disks or containers are missing</b></summary>

<br>

- **Disk health** needs `smartmontools` and `--privileged`.
- **Some sensors** need `--privileged`. Virtual machines usually have none.
- **Containers** need `--docker`.

</details>

<details>
<summary><b>A cloned machine takes the place of the original</b></summary>

<br>

The agent notices when another host has the same identity and picks a new one, unless you have set `HOST_ID`. In that case, give the clone another one.

</details>

## The Node.js agent (v2)

The older agent is still in this repository and still works, also in a container. It has no logs, no actions and no enrollment by token, and it needs Node.js 24.

```bash
sudo ./install.sh --dashboard-url https://nexora.lan/api --api-key-file /secure/path/agent-api-key
```

It runs as the service `homelab-agent`, with its settings in `/etc/homelab-agent`. [PRODUCTION.md](PRODUCTION.md) describes installing it, also with Docker Compose. For new hosts, take version 3.

## Development

```bash
make build      # the binary for this machine, in build/bin
make test       # go vet, and the tests with the race detector
make package    # every package for every processor, in build/release
```

| Folder | What is in it |
| --- | --- |
| `cmd/nexora-agent` | The command line |
| `internal/collectors` | One package per part: Linux, Docker, network, sensors, Proxmox, SMART |
| `internal/agent`, `internal/transport`, `internal/stream` | Reporting, mutual TLS and the live connection |
| `internal/logs` | Reading the journal and container logs |
| `internal/operator`, `internal/relay` | Actions |
| `packaging` | Packages, services and the installer |
| `src` | The Node.js agent |

[docs/PROTOCOL.md](docs/PROTOCOL.md) describes what the agent sends, and [Nexora Lab's PROTOCOL.md](https://github.com/johnvexcoder/nexora-lab/blob/nexora/redesign/PROTOCOL.md) the other side. Pushing a tag such as `v3.0.0` builds and signs everything and drafts a release.

Ideas, bug reports and pull requests are welcome. For something larger, please open an issue first so we can talk it through.

## Support the project

Nexora is free, and made in spare time. If it is useful to you, here is how to help:

- **[Buy me a coffee on Ko-fi](https://ko-fi.com/johnvexcoder)**. Every bit goes into more time for Nexora.
- **Star this repository**, so that others find it.
- **[Report what doesn't work](https://github.com/johnvexcoder/nexora-agent/issues)**, or say what you miss.

<div align="center">

[![Support me on Ko-fi](https://img.shields.io/static/v1?style=for-the-badge&label=Support%20me%20on&message=Ko-fi&color=FF5E5B&logo=kofi&logoColor=white)](https://ko-fi.com/johnvexcoder)

</div>

## Credits

Version 3 uses nothing but the [Go](https://go.dev) standard library. Disk health comes from [smartmontools](https://www.smartmontools.org), packages are built with [nfpm](https://nfpm.goreleaser.com), and releases are signed with [Sigstore](https://www.sigstore.dev). Product names and logos belong to their owners.

## License

[GNU General Public License v3.0 or later](LICENSE). You may use, change and share Nexora Agent. If you pass on a changed version, share its source under the same license.

---

<div align="center">

<img src="img/mark.png" width="48" alt="Nexora">

**Designed and built by [John Vex Coder](https://github.com/johnvexcoder)**

[GitHub](https://github.com/johnvexcoder) · [Ko-fi](https://ko-fi.com/johnvexcoder) · [Nexora Lab](https://github.com/johnvexcoder/nexora-lab)

<sub>Made for people who run their own servers.</sub>

</div>
