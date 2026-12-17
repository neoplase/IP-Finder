# IP Finder (Rust + Ratatui)

A modern, cross-platform (**Windows & Linux**) per-network IP, hostname, and device metrics TUI built in Rust with **Ratatui** — zero Admin/root privileges or Npcap/libpcap required.

## Features

- **Per-Network Tabs**: Automatically discovers active IPv4 adapters (Wi-Fi, Ethernet, VPN, Virtual/Docker/WSL) with online host counts, `+NEW` badges, gateway, DNS servers, CIDR, and link speed.
- **Fast Non-Privileged Native Discovery**:
  - **Windows**: `GetAdaptersAddresses`, `GetIfEntry2` (64-bit RX/TX), `GetIpNetTable`, active L2 `SendARP`, `IcmpSendEcho`, Winsock `getnameinfo`.
  - **Linux**: `getifaddrs`, `/sys/class/net` (MAC, speed, driver, wireless/VPN/virtual detection, 64-bit RX/TX), `/proc/net/route`, `/proc/net/arp`, `/etc/resolv.conf`, unprivileged ICMP DGRAM sockets (with automatic `ping` fallback), kernel-triggered ARP harvesting, POSIX `getnameinfo`.
  - **Both OSes**: Multi-protocol hostname resolution (**Reverse DNS + NetBIOS UDP 137 + mDNS UDP 5353**), offline IEEE OUI vendor lookup (including randomized/private MAC detection), and concurrent TCP common-port probing.
- **Live Device Inspector**:
  - Rolling **RTT Latency Sparkline** with live **Min / Avg / Max / Jitter**
  - **Packet Loss Gauge**
  - **Open Ports & Services** pills (`SSH`, `HTTP/S`, `DNS`, `SMB`, `RDP`, `MQTT`, etc.)
  - Auto-inferred device role badges (`[GW]`, `[THIS]`, `[SRV]`, `[PC]`, `[MOB]`, `[IoT]`, `[PRT]`, `[NET]`, `[VM]`)
  - First-seen / last-seen tracking & **`NEW` device alerts** persisted across runs (`%LOCALAPPDATA%\ip-finder` on Windows, `$XDG_DATA_HOME/ip-finder` or `~/.local/share/ip-finder` on Linux)
- **Analytics Dashboard (`2` or `v`)**:
  - **16×16 `/24` Subnet Occupancy Map** color-coded by Gateway, Local, New, Latency tier, Offline, and Free IPs
  - **Live Interface RX/TX Throughput Sparklines** with current & peak rates
  - **Vendor Distribution `BarChart`** & **Latency Buckets `BarChart`**
  - **Network Alerts Feed**
- **Export**: Press `e` to export the active network's devices to both **JSON** and **CSV** under `./exports/`.

## Running on Windows

```powershell
# Launch the interactive Ratatui TUI
.\target\release\ip-finder.exe

# Or build & run via cargo
cargo run --release

# One-shot CLI table or JSON dump
.\target\release\ip-finder.exe --scan
.\target\release\ip-finder.exe --json
```

## Building & Running on Linux

No root privileges or `libpcap` needed — just Rust (`rustup`):

```bash
cargo build --release
./target/release/ip-finder

# Optional one-shot CLI table or JSON dump
./target/release/ip-finder --scan
./target/release/ip-finder --json
```

> **Tip (Linux unprivileged ICMP):** Most modern distros enable unprivileged ICMP sockets by default (`net.ipv4.ping_group_range`). If your distro restricts it, IP Finder automatically falls back to the system `ping` binary.

## Keyboard Shortcuts

| Key | Action |
|---|---|
| `Tab` / `Shift+Tab` / `←` `→` | Switch between detected networks |
| `↑` / `↓` or `j` / `k` | Select device & focus live Inspector |
| `1` / `2` or `v` | Switch between Devices view & Analytics Dashboard |
| `/` | Live filter by IP, Hostname, MAC, Vendor, Role, or Port |
| `s` / `S` | Cycle sort column / reverse sort order |
| `r` / `R` | Rescan active network / rescan ALL networks |
| `p` | Pause or resume live RTT ping sparkline |
| `e` | Export active network snapshot to JSON & CSV |
| `c` | Acknowledge & clear `NEW` device badges |
| `?` | Toggle Help modal |
| `q` / `Ctrl+C` | Quit |
