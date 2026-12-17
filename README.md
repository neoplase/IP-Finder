<div align="center">

# ◈ IP Finder

**A modern, cross-platform per-network IP, hostname, and live device metrics TUI built with Rust & Ratatui.**

[![Rust](https://img.shields.io/badge/Rust-2021-orange?logo=rust)](https://www.rust-lang.org/)
[![Ratatui](https://img.shields.io/badge/TUI-Ratatui%200.29-7aa2f7)](https://ratatui.rs/)
[![Platform](https://img.shields.io/badge/Platform-Windows%20%7C%20Linux-9ece6a)](#how-discovery-works)
[![Privileges](https://img.shields.io/badge/Root%20%2F%20Admin-Not%20Required-bb9af7)](#how-discovery-works)
[![License: MIT](https://img.shields.io/badge/License-MIT-e0af68.svg)](LICENSE)

</div>

---

**IP Finder** discovers every device connected to each of your active network interfaces (Wi-Fi, Ethernet, VPN, Virtual/Docker/WSL) and presents IPs, hostnames, MAC addresses, hardware vendors, open ports, live latency sparklines, bandwidth throughput, and subnet analytics inside a fast Tokyo Night terminal UI — **without needing Admin/root privileges, Npcap, or `libpcap`.**

## TUI Preview

```text
╭──────────────────╮╭─ Networks  [Tab / ←→] ──────────────────────────╮╭─────────────────────────╮
│ ◈ IP FINDER v0.1 ││ ((•)) WiFi (10) +1 │ [VIRT] Ethernet 2 (1)      ││  1 Devices   2 Analytics│
╰──────────────────╯╰─────────────────────────────────────────────────╯╰─────────────────────────╯
╭─ WiFi · 192.168.50.0/24 ────────────╮╭─ Subnet Utilization ────╮╭─ Traffic  ↓1.4 MB/s ↑84 KB/s ╮
│ IP 192.168.50.119/24  GW .1  1 Gbps ││ ████  10 / 254 (3.9%)   ││ ▁▂▃▆▅▇█▄▃▂▁▂▃▄▆▅▃▂▁▂▄▆▇▅▃▂▁ │
│ DNS 192.168.50.1  Adapter Wi-Fi 6E  ││                         ││                              │
╰─────────────────────────────────────╯╰─────────────────────────╯╰──────────────────────────────╯
╭─ Connected Devices (10/10) · Sort: IP ▲ ──────────────────╮╭─ Device Inspector ────────────────╮
│ St IP Address     Hostname          Tag   MAC      RTT    ││ ● 192.168.50.1  Gateway / Router  │
│ ▸● 192.168.50.1   RT-AX82U-BA50     [GW]  FC:34..  1.0ms  ││ Host     RT-AX82U-BA50            │
│  ● 192.168.50.41  Sonos-7828..local [IoT] 78:28..  1.0ms  ││ MAC      FC:34:97:DA:BA:50        │
│  ● 192.168.50.100 Pixel-8a          [MOB] 0E:1E..  7.0ms  ││ Vendor   ASUS                     │
│  ● 192.168.50.119 GamingPC          [THIS]64:BC..  0.1ms  │╰───────────────────────────────────╯
│  ● 192.168.50.141 09AA01AC381709JY  [IoT] 64:16..  —      │╭─ RTT Latency · LIVE [p] ────────╮
│  ● 192.168.50.200 Android.local     [MOB] 48:B0..  4.0ms  ││ ▂▃▂▂▄▂▃▂▂▅▃▂▂▃▂▄▂▂▃▂▂▄▃▂▂▃▂      │
│                                                           ││ Min 0.8ms Avg 1.1ms Max 2.4ms     │
│                                                           │╰───────────────────────────────────╯
│                                                           │╭─ Packet Loss ─────────────────────╮
│                                                           ││       Loss 0.0% (24/24 replies)   │
│                                                           │╰───────────────────────────────────╯
│                                                           │╭─ Open Ports (3) ──────────────────╮
│                                                           ││  53:DNS   80:HTTP   8443:HTTPS-Alt│
╰───────────────────────────────────────────────────────────╯╰───────────────────────────────────╯
  Tab Network  ↑↓ Device  1/2 View  / Filter  s/S Sort  r/R Rescan  p Live Ping  e Export  ? Help
```

## Features & Ratatui Metrics

### Per-Network Overview (Header)
- **Network Tabs (`Tabs`)**: Auto-detects every active IPv4 adapter (Wi-Fi, Ethernet, VPN, VirtualBox/Hyper-V/Docker/WSL) with live online counts and `+N` new-device badges.
- **Network Context**: Local IP/CIDR, default gateway, DNS servers, link speed, and adapter/driver description.
- **Subnet Utilization & Scan Progress (`Gauge`)**: Shows active host occupancy (`online / usable`) or live scan phase and percentage while sweeping.
- **Interface Bandwidth (`Sparkline`)**: Real-time RX (`↓`) and TX (`↑`) throughput sampled every second from exact 64-bit OS interface counters.

### View 1 — Devices Table & Live Inspector (`1`)
- **Interactive Device Table (`Table` + `Scrollbar`)**: Status dot, IP, Hostname, inferred Role badge (`[GW]`, `[THIS]`, `[SRV]`, `[PC]`, `[MOB]`, `[IoT]`, `[PRT]`, `[NET]`, `[VM]`), MAC address, offline OUI Vendor (plus **Private / Randomized MAC** detection), RTT latency, and open ports.
- **Live Filtering & Sorting**: Press `/` for instant live search across IP, hostname, MAC, vendor, role, and port/service names; `s` / `S` to sort by IP, RTT, Hostname, Vendor, Ports, or Status.
- **Continuous RTT Sparkline (`Sparkline`)**: Automatically pings the selected device with rolling **Min / Avg / Max / Jitter** stats (`p` to pause/resume).
- **Packet Loss (`Gauge`)**: Live packet loss percentage and reply ratio for the selected host.
- **Common Port Scanner**: Concurrent async TCP check for 21 common LAN services (`21, 22, 23, 53, 80, 135, 139, 443, 445, 548, 554, 631, 1883, 3306, 3389, 5000, 5432, 8000, 8080, 8443, 9100`).
- **New & Offline Device Alerts**: Persists known MACs across sessions so newly joined devices get a `NEW` badge and alert entry.

### View 2 — Network Analytics Dashboard (`2` or `v`)
- **16×16 `/24` Subnet Occupancy Map**: Visual color-coded grid of `.0`–`.255` showing Gateway (`◆`), Local host (`★`), New devices (`✦`), Latency tiers (`■`), Offline (`□`), and Free IPs (`·`).
- **Dual RX/TX Throughput Sparklines**: Full-width live Download & Upload curves with current and peak rates.
- **Vendor Distribution (`BarChart`)**: Horizontal bar chart of top hardware manufacturers on the active subnet.
- **Latency Buckets (`BarChart`)**: Distribution across `<5ms`, `5–25ms`, `25–60ms`, `60ms+`, and `N/A`.
- **Network Alerts Feed**: Timestamped stream of new devices, offline/online transitions, and latency spikes.

### Export & Headless CLI Mode
- Press `e` inside the TUI to export the active network's inventory to **both JSON and CSV** under `./exports/`.
- Use `--scan` or `--json` for quick terminal summaries or scripting/piping.

## How Discovery Works

Both platforms run **without root/Administrator privileges** and **without Npcap / `libpcap`**:

| Capability | Windows (`win_api.rs`) | Linux (`linux_api.rs`) |
|---|---|---|
| **Interfaces, Gateway, DNS** | `GetAdaptersAddresses` (`iphlpapi.dll`) | `libc::getifaddrs`, `/sys/class/net`, `/proc/net/route`, `/etc/resolv.conf` |
| **Live RX/TX Throughput** | `GetIfEntry2` (64-bit `InOctets`/`OutOctets`) | `/sys/class/net/<iface>/statistics/{rx,tx}_bytes` |
| **L2 ARP Discovery** | `GetIpNetTable` + active `SendARP` | `/proc/net/arp` + kernel-triggered ARP harvest |
| **ICMP Ping & RTT** | `IcmpCreateFile` / `IcmpSendEcho` | Unprivileged `SOCK_DGRAM` `IPPROTO_ICMP` (auto-fallback to `ping`) |
| **Hostname Resolution** | Winsock `getnameinfo` + NetBIOS (UDP 137) + mDNS (UDP 5353) | POSIX `getnameinfo` + NetBIOS (UDP 137) + mDNS (UDP 5353) |
| **Known Devices Store** | `%LOCALAPPDATA%\ip-finder\known_devices.json` | `$XDG_DATA_HOME/ip-finder/known_devices.json` or `~/.local/share/ip-finder/` |

> **Linux note:** Most modern Linux distributions allow unprivileged ICMP sockets by default (`net.ipv4.ping_group_range`). On older/hardened kernels where it is disabled, IP Finder seamlessly falls back to the system `ping` binary.

## Installation & Usage

### Prerequisites
- [Rust toolchain](https://rustup.rs/) (edition 2021, Rust 1.78+)

### Build from Source

```bash
git clone https://github.com/neoplase/ip-finder.git
cd ip-finder
cargo build --release
```

### Run

**Windows (PowerShell / Windows Terminal):**
```powershell
.\target\release\ip-finder.exe

# One-shot CLI table or JSON dump
.\target\release\ip-finder.exe --scan
.\target\release\ip-finder.exe --json
```

**Linux:**
```bash
./target/release/ip-finder

# One-shot CLI table or JSON dump
./target/release/ip-finder --scan
./target/release/ip-finder --json
```

Or install it globally onto your Cargo `PATH`:
```bash
cargo install --path .
ip-finder
```

## Keyboard Shortcuts

| Key | Action |
|---|---|
| `Tab` / `Shift+Tab` / `←` `→` / `h` `l` | Switch between detected networks |
| `↑` / `↓` or `j` / `k` | Select device & focus live Inspector |
| `1` / `2` or `v` | Switch between Devices view & Analytics Dashboard |
| `/` | Live filter by IP, Hostname, MAC, Vendor, Role, or Port |
| `Esc` | Clear active filter or close Help modal |
| `s` / `S` | Cycle sort column / reverse sort order |
| `r` / `R` | Rescan active network / rescan ALL networks |
| `p` | Pause or resume continuous live ping sparkline |
| `e` | Export active network snapshot to JSON & CSV (`./exports/`) |
| `c` | Acknowledge & clear `NEW` device badges |
| `?` | Toggle Help overlay |
| `q` / `Ctrl+C` | Quit |

## Project Structure

```text
src/
├── main.rs               # Entry point, CLI flags (--scan/--json), Tokio + Crossterm loop
├── app.rs                # App state, event handling, filtering, sorting, alerts
├── model.rs              # NetworkInfo, Device, RTT/jitter stats, bandwidth history
├── oui.rs                # Offline IEEE OUI MAC vendor lookup + randomized MAC detection
├── persistence.rs        # Known-devices baseline store & JSON/CSV snapshot export
├── network/
│   ├── mod.rs            # Concurrent per-network discovery orchestrator
│   ├── platform.rs       # Compile-time Windows / Linux backend selector
│   ├── win_api.rs        # Windows native iphlpapi & Winsock2 bindings
│   ├── linux_api.rs      # Linux native getifaddrs, /sys, /proc, ICMP bindings
│   ├── hostnames.rs      # Multi-protocol rDNS + NetBIOS (137) + mDNS (5353) resolver
│   └── ports.rs          # Concurrent TCP port scanner & device role inference
└── ui/
    ├── mod.rs            # Top-level Ratatui layout
    ├── theme.rs          # Tokyo Night color palette & card helpers
    ├── header.rs         # Per-network tabs, summary card, utilization gauge, RX/TX sparkline
    ├── devices_view.rs   # Device table + live Device Inspector drawer
    ├── analytics_view.rs # 16×16 subnet map, RX/TX sparklines, Vendor & Latency charts
    └── modals.rs         # Footer bar, live filter input, toast notifications, Help modal
```

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md) for development and cross-platform check guidelines.

## License

Licensed under the [MIT License](LICENSE).
