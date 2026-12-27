# discovery3k (Rust)

Rust rewrite of discovery3k. It retains the original command line/configuration
model, filters the GeoIP CSV by domain/country/region/city, and stores discovered
hosts and service results in `~/.discovery3k/network.db`.

## Code layout

- `cli.rs` parses command line arguments and TOML configuration.
- `model.rs` contains shared scan settings, IP spans, and result records.
- `ranges.rs` reads and validates the range CSV, then selects the requested percentage.
- `scanner.rs` runs Nmap XML, HTTP/HTTPS, SSH banner, and optional ICMP probes.
- `db.rs` initializes the local database and persists scan results.
- `main.rs` wires the modules together and manages scan concurrency.

## Build and run

```sh
cargo build --release
cargo run --release -- --help
```

Place the six-column `ranges.csv` file at `~/.discovery3k/ranges.csv`. A copy of
the example configuration is installed there as `config_example.toml` on first
run. Nmap mode requires the `nmap` executable and the privileges required by
your selected scan type. HTTP, HTTPS, and SSH modes use ordinary TCP connects.

```sh
discovery3k -f country=Japan -r 33-34 -p 80 --http
discovery3k --config ~/.discovery3k/config_example.toml
```

The SSH probe records an SSH service when it returns an SSH banner.
Authentication and remote command checks are currently reported as false.
`--vpn` uses an ICMP library and no longer requires a system `ping` executable.
