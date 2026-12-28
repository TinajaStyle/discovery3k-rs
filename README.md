# discovery3k (Rust)

Rust rewrite of discovery3k (close source tool created by me a long time ago). It retains the
original command line/configuration model, filters the GeoIP CSV by domain/country/region/city, and
stores discovered hosts and service results in `~/.discovery3k/network.db`.

## Code layout

- `cli.rs` parses command line arguments and TOML configuration.
- `model.rs` contains shared scan settings, IP spans, and result records.
- `ranges.rs` reads and validates the range CSV, then selects the requested percentage.
- `scanner.rs` runs Nmap XML, HTTP/HTTPS, SSH/FTP banner, and optional ICMP probes.
- `db.rs` initializes the local database and persists scan results.
- `main.rs` wires the modules together and manages scan concurrency.

Range filtering uses a read-only memory map and Rayon workers. Partitions align
to CSV record boundaries, including quoted fields that contain newlines. Keep
`ranges.csv` unchanged while a scan is starting or running.

## Build and run

```sh
cargo build --release
cargo run --release -- --help
```

Place an IPv4 geolocation CSV at `~/.discovery3k/ranges.csv`. One source is
[IP2Location LITE](https://www.ip2location.com/database/lite): download the
DB11 Country/Region/City IPv4 CSV and extract it if it arrives in an archive.
The IP2Location file has no header. Add this line as its first row before using
it as `ranges.csv`:

```csv
start,end,domain,country,region,city,latitude,longitude,zip_code,time_zone
```

The header names and order must match the fields in each data row. For the
IP2Location DB11 CSV, the mapping is:

| discovery3k column | IP2Location DB11 field | Meaning |
| --- | --- | --- |
| `start` | `ip_from` | First IPv4 address in the range, as a decimal number |
| `end` | `ip_to` | Last IPv4 address in the range, as a decimal number |
| `domain` | `country_code` | Two-letter country code, such as `JP` |
| `country` | `country_name` | Country name, such as `Japan` |
| `region` | `region_name` | Region or state name |
| `city` | `city_name` | City name |
| `latitude` | `latitude` | Latitude |
| `longitude` | `longitude` | Longitude |
| `zip_code` | `zip_code` | Postal code |
| `time_zone` | `time_zone` | Time zone |

The filter uses the discovery3k column names and matches values exactly. For
example, use `domain=JP` to filter by country code or `country=Japan` to filter
by country name. The four final DB11 columns are optional to discovery3k, but
can remain in the CSV. If you remove them, use only the six required columns
and this header:

```csv
start,end,domain,country,region,city
```

`start` and `end` must be decimal IPv4 numbers. `domain`, `country`, `region`,
and `city` are matched exactly by the corresponding filter. The file must have
a header row, and all data rows must have the same number of columns as that
header. IPv6 files are not supported.

IP2Location LITE requires attribution under CC BY-SA 4.0. “Discovery3k uses the IP2Location LITE
database for IP geolocation.”

An example configuration is installed as `~/.discovery3k/config_example.toml` on first run. Nmap
mode requires the `nmap` executable and the privileges required by your selected scan type. HTTP,
HTTPS, and SSH modes use ordinary TCP connections.

```sh
discovery3k http -f country=Japan -r 33-34 -p 80
discovery3k recon --ip 203.0.113.10
discovery3k --config ~/.discovery3k/config_example.toml
```

In reconnaissance mode, `--ip` reports the CSV range containing the IPv4
address and its domain/country/region/city fields. It also reports sequential
percentage ranges from the IP's position through the end of its CSV range for
its country and city filters, so you can use those `-f` and `-r` values in a
scan. The lookup searches the full CSV and ignores filter and percentage range
options. If a service mode is selected, `--ip` is ignored and that scan runs as
usual.

The SSH and FTP probes connect to the selected TCP port and record a service
only when the server returns a matching greeting banner (`SSH-` or FTP `220`).
SSH authentication and remote command checks are currently reported as false.
Use the `ftp` subcommand (or set `ftp = true` under `[services]` in the config)
to run the FTP probe. For example, `discovery3k ftp -f country=Japan -r 33-34 -p 21`.
`--vpn` uses an ICMP library and no longer requires a system `ping` executable.
