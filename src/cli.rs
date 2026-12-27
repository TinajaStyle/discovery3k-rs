use crate::model::Settings;
use anyhow::{Context, Result, anyhow, bail};
use clap::{ArgGroup, Parser};
use serde::Deserialize;
use std::{fs, path::PathBuf};

#[derive(Parser, Debug)]
#[command(name="discovery3k", about="a massive port scanner by country, region or city", group(ArgGroup::new("service").args(["nmap", "http", "https", "ssh", "ftp"]).multiple(false)))]
pub struct Args {
    #[arg(short = 'f', long)]
    pub filters: Option<String>,
    #[arg(short = 'r', long = "range")]
    pub range: Option<String>,
    #[arg(short = 'p', long)]
    pub ports: Option<String>,
    #[arg(short = 's', long, default_value = "sequencial")]
    pub sorting: String,
    #[arg(short = 't', long, default_value_t = 2)]
    pub concurrence: usize,
    #[arg(short = 'P', long, default_value = "tcp")]
    pub protocol: String,
    #[arg(long = "no-banner")]
    pub no_banner: bool,
    #[arg(long)]
    pub vpn: bool,
    #[arg(long)]
    pub top_ports: bool,
    #[arg(long)]
    pub config: Option<PathBuf>,
    #[arg(long)]
    pub nmap: bool,
    #[arg(long)]
    pub http: bool,
    #[arg(long)]
    pub https: bool,
    #[arg(long)]
    pub ssh: bool,
    #[arg(long)]
    pub ftp: bool,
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
    let (filters, range, ports, sorting, concurrence, protocol, vpn, banner, top, mode) =
        if let Some(path) = args.config {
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
            )
        } else {
            let mode = if args.nmap {
                "nmap"
            } else if args.http {
                "http"
            } else if args.https {
                "https"
            } else if args.ssh {
                "ssh"
            } else if args.ftp {
                "ftp"
            } else {
                "reconnaissance"
            };
            (
                args.filters
                    .ok_or_else(|| anyhow!("--filters is required"))?,
                args.range.ok_or_else(|| anyhow!("--range is required"))?,
                args.ports.ok_or_else(|| anyhow!("--ports is required"))?,
                args.sorting,
                args.concurrence,
                args.protocol,
                args.vpn,
                !args.no_banner,
                args.top_ports,
                mode.to_string(),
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
    let mut parsed = Vec::new();
    for p in ports.split(',') {
        let n: u16 = p.parse().context("Invalid port")?;
        if n == 0 {
            bail!("Invalid port: 0");
        }
        parsed.push(n);
    }
    if mode != "nmap" && parsed.len() > 1 {
        bail!("Multiple ports for nmap scanning");
    }
    if top && parsed.len() > 1 {
        bail!("Multiple ports scanning incompatible with --top-ports");
    }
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
    })
}
