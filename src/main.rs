mod cli;
mod db;
mod model;
mod ranges;
mod scanner;

use crate::{
    cli::{Args, settings},
    db::{deploy, open_db, persist, save_start},
    ranges::{find_ip_range, host_count, ips, select_ranges},
    scanner::probe,
};
use anyhow::{Result, bail};
use clap::Parser;
use futures_util::{StreamExt, stream};

#[tokio::main]
async fn main() -> Result<()> {
    let args = Args::parse();
    let ranges_path = deploy()?;
    let s = settings(args)?;
    if s.mode == "reconnaissance" {
        if let Some(ip) = s.lookup_ip {
            if let Some(range) = find_ip_range(&ranges_path, ip)? {
                println!(
                    "{ip} is in {}-{} (domain={}, country={}, region={}, city={})",
                    std::net::Ipv4Addr::from(range.start),
                    std::net::Ipv4Addr::from(range.end),
                    range.domain,
                    range.country,
                    range.region,
                    range.city
                );
                if let Some(window) = range.country_window {
                    println!(
                        "Country range: use -f {} -r {:.8}-{:.8} -s sequential",
                        shell_quote(&format!("country={}", range.country)),
                        window.start_percent,
                        window.end_percent,
                    );
                }
                if let Some(window) = range.city_window {
                    println!(
                        "City range: use -f {} -r {:.8}-{:.8} -s sequential",
                        shell_quote(&format!("city={}", range.city)),
                        window.start_percent,
                        window.end_percent,
                    );
                }
            } else {
                println!("No range contains {ip}");
            }
        } else {
            let (spans, total, _) = select_ranges(&ranges_path, &s)?;
            let count = host_count(&spans);
            eprintln!(
                "IPs matching filters: {total}; ranges selected: {}; IPs to inspect: {count}",
                spans.len()
            );
        }
        return Ok(());
    }
    let (spans, total, wanted) = select_ranges(&ranges_path, &s)?;
    let count = host_count(&spans);
    eprintln!(
        "IPs matching filters: {total}; ranges selected: {}; IPs to inspect: {count}",
        spans.len()
    );
    if s.mode == "nmap" && libc_uid() != 0 {
        bail!("It is necessary to run the program as root for nmap scan")
    }
    let mut db = open_db()?;
    let scan = save_start(&db, &s)?;
    let mut done = 0u64;
    let mut pending = stream::iter(ips(&spans))
        .map(|host| probe(host, s.clone()))
        .buffer_unordered(s.concurrence);
    while let Some(rows) = pending.next().await {
        done += 1;
        persist(&mut db, scan, rows)?;
        if done.is_multiple_of(100) {
            eprintln!("Scanned {done}/{count}");
        }
    }
    db.execute(
        "UPDATE Scans SET status='completed',end_time=datetime('now') WHERE id=?1",
        [scan],
    )?;
    eprintln!(
        "Completed {done} hosts ({wanted} selected IP slots). Result saved to ~/.discovery3k/network.db"
    );
    Ok(())
}

fn shell_quote(value: &str) -> String {
    format!("'{}'", value.replace('\'', "'\\''"))
}

#[cfg(unix)]
fn libc_uid() -> u32 {
    unsafe extern "C" {
        fn geteuid() -> u32;
    }
    unsafe { geteuid() }
}
#[cfg(not(unix))]
fn libc_uid() -> u32 {
    1
}
