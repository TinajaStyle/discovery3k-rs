use crate::model::Settings;
use anyhow::{Context, Result, bail};
use clap::{Args as ClapArgs, Parser, Subcommand};
use serde::Deserialize;
use std::{fs, net::Ipv4Addr, path::PathBuf};

#[derive(Parser, Debug)]
#[command(
    name = "discovery3k",
    about = "a massive port scanner by country, region or city"
)]
pub struct Args {
    #[arg(long)]
    pub config: Option<PathBuf>,
    #[command(subcommand)]
    pub command: Option<Command>,
}

#[derive(Subcommand, Debug)]
pub enum Command {
    Recon(ReconArgs),
    Nmap(NmapArgs),
    Http(ScanArgs),
    Https(ScanArgs),
    Ssh(ScanArgs),
    Ftp(ScanArgs),
}

#[derive(ClapArgs, Debug)]
pub struct ScanArgs {
    #[command(flatten)]
    common: CommonArgs,
}

#[derive(ClapArgs, Debug)]
pub struct NmapArgs {
    #[command(flatten)]
    common: CommonArgs,
    #[arg(long)]
    top_ports: bool,
}

#[derive(ClapArgs, Debug)]
pub struct ReconArgs {
    #[arg(short = 'f', long)]
    filters: Option<String>,
    #[arg(short = 'r', long = "range")]
    range: Option<String>,
    #[arg(short = 's', long, default_value = "sequencial")]
    sorting: String,
    #[arg(long, value_name = "IPv4")]
    ip: Option<Ipv4Addr>,
}

#[derive(ClapArgs, Debug)]
pub struct CommonArgs {
    #[arg(short = 'f', long)]
    filters: Option<String>,
    #[arg(short = 'r', long = "range")]
    range: Option<String>,
    #[arg(short = 'p', long)]
    ports: Option<String>,
    #[arg(short = 's', long, default_value = "sequencial")]
    sorting: String,
    #[arg(short = 't', long, default_value_t = 2)]
    concurrence: usize,
    #[arg(short = 'P', long, default_value = "tcp")]
    protocol: String,
    #[arg(long = "no-banner")]
    no_banner: bool,
    #[arg(long)]
    vpn: bool,
}

#[derive(Deserialize)]
struct FileConfig {
    config: ConfigValues,
    services: ServiceValues,
}
#[derive(Deserialize)]
struct ConfigValues {
    filters: String,
    range: String,
    ports: String,
    #[serde(default = "default_sort")]
    sorting: String,
    #[serde(default = "default_conc")]
    concurrence: usize,
    #[serde(default = "default_protocol")]
    protocol: String,
    #[serde(default)]
    vpn: bool,
    #[serde(default = "default_true")]
    banner: bool,
    #[serde(default)]
    top_ports: bool,
}
#[derive(Deserialize, Default)]
struct ServiceValues {
    #[serde(default)]
    nmap: bool,
    #[serde(default)]
    http: bool,
    #[serde(default)]
    https: bool,
    #[serde(default)]
    ssh: bool,
    #[serde(default)]
    ftp: bool,
}
fn default_sort() -> String {
    "sequencial".into()
}
fn default_protocol() -> String {
    "tcp".into()
}
fn default_conc() -> usize {
    2
}
fn default_true() -> bool {
    true
}

pub fn settings(args: Args) -> Result<Settings> {
    let Args { config, command } = args;
    let (filters, range, ports, sorting, concurrence, protocol, vpn, banner, top, mode, lookup_ip) =
        if let Some(path) = config {
            if command.is_some() {
                bail!("--config cannot be combined with a subcommand");
            }
            let cfg: FileConfig =
                toml::from_str(&fs::read_to_string(path).context("reading config")?)?;
            let mode = if cfg.services.nmap {
                "nmap"
            } else if cfg.services.http {
                "http"
            } else if cfg.services.https {
                "https"
            } else if cfg.services.ssh {
                "ssh"
            } else if cfg.services.ftp {
                "ftp"
            } else {
                "reconnaissance"
            };
            (
                cfg.config.filters,
                cfg.config.range,
                cfg.config.ports,
                cfg.config.sorting,
                cfg.config.concurrence,
                cfg.config.protocol,
                cfg.config.vpn,
                cfg.config.banner,
                cfg.config.top_ports,
                mode.to_string(),
                None,
            )
        } else {
            let (mode, lookup_ip, common, top) = match command {
                Some(Command::Recon(args)) => (
                    "reconnaissance",
                    args.ip,
                    CommonArgs {
                        filters: args.filters,
                        range: args.range,
                        ports: None,
                        sorting: args.sorting,
                        concurrence: default_conc(),
                        protocol: default_protocol(),
                        no_banner: false,
                        vpn: false,
                    },
                    false,
                ),
                Some(Command::Nmap(args)) => ("nmap", None, args.common, args.top_ports),
                Some(Command::Http(args)) => ("http", None, args.common, false),
                Some(Command::Https(args)) => ("https", None, args.common, false),
                Some(Command::Ssh(args)) => ("ssh", None, args.common, false),
                Some(Command::Ftp(args)) => ("ftp", None, args.common, false),
                None => bail!("choose a subcommand or provide --config"),
            };
            let filters = required_or_lookup_default(
                common.filters,
                "--filters",
                lookup_ip.is_some(),
                "country=Japan",
            )?;
            let range =
                required_or_lookup_default(common.range, "--range", lookup_ip.is_some(), "0-100")?;
            let ports = if mode == "reconnaissance" {
                String::new()
            } else {
                common
                    .ports
                    .ok_or_else(|| anyhow::anyhow!("--ports is required"))?
            };
            (
                filters,
                range,
                ports,
                common.sorting,
                common.concurrence,
                common.protocol,
                common.vpn,
                !common.no_banner,
                top,
                mode.to_string(),
                lookup_ip,
            )
        };
    if concurrence == 0 || concurrence > 1000 {
        bail!("Invalid concurrence: {concurrence}");
    }
    if protocol != "tcp" && protocol != "udp" {
        bail!("Invalid protocol: {protocol}");
    }
    let parts: Vec<_> = filters.split(',').collect();
    if parts.is_empty() || parts.len() > 2 {
        bail!("Invalid filters: expected key=value or key=value,key=value");
    }
    for p in &parts {
        let mut kv = p.split('=');
        let key = kv.next().unwrap_or("");
        let val = kv.next().unwrap_or("");
        if kv.next().is_some()
            || !["domain", "country", "region", "city"].contains(&key)
            || val.is_empty()
        {
            bail!("Invalid filter {p}; use domain|country|region|city=value");
        }
    }
    let parsed = if mode == "reconnaissance" {
        Vec::new()
    } else {
        let mut parsed = Vec::new();
        for p in ports.split(',') {
            let n: u16 = p.parse().context("Invalid port")?;
            if n == 0 {
                bail!("Invalid port: 0");
            }
            parsed.push(n);
        }
        if mode != "nmap" && parsed.len() > 1 {
            bail!("Multiple ports are only supported by the nmap subcommand");
        }
        if top && parsed.len() > 1 {
            bail!("Multiple ports scanning incompatible with --top-ports");
        }
        parsed
    };
    let (a, b) = if let Some((a, b)) = range.split_once('-') {
        (a.parse::<f64>()?, b.parse::<f64>()?)
    } else {
        (0.0, range.parse::<f64>()?)
    };
    if !a.is_finite() || !b.is_finite() || a < 0.0 || b > 100.0 || a >= b {
        bail!("Not a valid range: {range}");
    }
    if !["random", "sequencial", "sequential"].contains(&sorting.as_str()) {
        bail!("Invalid sorting: {sorting}");
    }
    let _ = banner;
    Ok(Settings {
        filters,
        range_text: range,
        range_start: a,
        range_end: b,
        ports: parsed,
        ports_text: ports,
        sorting,
        concurrence,
        protocol,
        vpn,
        top_ports: top,
        mode,
        lookup_ip,
    })
}

fn required_or_lookup_default(
    value: Option<String>,
    flag: &str,
    is_ip_lookup: bool,
    lookup_default: &str,
) -> Result<String> {
    match value {
        Some(value) => Ok(value),
        None if is_ip_lookup => Ok(lookup_default.to_string()),
        None => bail!("{flag} is required"),
    }
}
