# Contributing to IP Finder

Contributions, bug reports, OUI additions, and new Ratatui metric panels are welcome!

## Development Setup

1. Install Rust via [rustup](https://rustup.rs/).
2. Clone the repository and run the test suite:
   ```bash
   cargo test
   ```
3. Run the interactive TUI or a one-shot scan:
   ```bash
   cargo run
   cargo run -- --scan
   ```

## Cross-Platform Verification

IP Finder targets both **Windows** (`src/network/win_api.rs`) and **Linux** (`src/network/linux_api.rs`).
If you modify `src/network/platform.rs` or any shared model/scanner code, verify both platforms compile cleanly:

```bash
# On Windows (checks Linux target without needing a Linux linker)
rustup target add x86_64-unknown-linux-gnu
cargo check --target x86_64-unknown-linux-gnu --tests

# On Linux (checks Windows target)
rustup target add x86_64-pc-windows-gnu
cargo check --target x86_64-pc-windows-gnu --tests
```

## Pull Requests

- Keep `cargo test` passing with zero compiler warnings.
- Avoid introducing admin/root or `libpcap`/`Npcap` requirements for default discovery.
- Update `README.md` if you add new keybindings, CLI flags, or metric views.
