use crate::model::{Settings, Span};
use anyhow::{Context, Result, bail};
use rand::seq::SliceRandom;
use serde::Deserialize;
use std::{net::Ipv4Addr, path::Path};

#[derive(Deserialize)]
struct RangeRecord {
    start: u32,
    end: u32,
    domain: String,
    country: String,
    region: String,
    city: String,
}

pub fn select_ranges(path: &Path, s: &Settings) -> Result<(Vec<Span>, u64, u64)> {
    let conditions: Vec<_> = s
        .filters
        .split(',')
        .map(|x| x.split_once('=').unwrap())
        .collect();
    let mut spans = Vec::new();
    let mut total = 0u64;
    let mut reader = csv::Reader::from_path(path)
        .with_context(|| format!("opening ranges.csv at {}", path.display()))?;
    for (line_no, record) in reader.deserialize::<RangeRecord>().enumerate() {
        let record = record.with_context(|| {
            format!(
                "invalid CSV record in {} at line {}",
                path.display(),
                line_no + 2
            )
        })?;
        let matches = conditions.iter().all(|(k, v)| {
            let field = match *k {
                "domain" => &record.domain,
                "country" => &record.country,
                "region" => &record.region,
                _ => &record.city,
            };
            field == v
        });
        if matches {
            if record.end < record.start {
                bail!("Invalid range at line {}", line_no + 2)
            }
            total += u64::from(record.end - record.start) + 1;
            spans.push(Span {
                start: record.start,
                end: record.end,
            });
        }
    }
    if spans.is_empty() {
        bail!("No matches for these filters")
    }
    let start = (total as f64 * s.range_start / 100.0).round() as u64;
    let end = (total as f64 * s.range_end / 100.0).round() as u64;
    let (mut skip, mut left) = (start, end.saturating_sub(start));
    let mut selected = Vec::new();
    if s.sorting == "random" {
        spans.shuffle(&mut rand::rng());
    }
    for span in spans {
        if left == 0 {
            break;
        }
        let len = u64::from(span.end - span.start) + 1;
        if skip >= len {
            skip -= len;
            continue;
        }
        let take = (len - skip).min(left);
        let selected_start = u64::from(span.start) + skip;
        let selected_end = selected_start + take - 1;
        selected.push(Span {
            start: selected_start as u32,
            end: selected_end as u32,
        });
        left -= take;
        skip = 0;
    }
    Ok((selected, total, end.saturating_sub(start)))
}

fn ipstr(n: u32) -> String {
    Ipv4Addr::from(n).to_string()
}
fn has_residue(lo: u32, hi: u32, residue: u32) -> u64 {
    if hi < lo {
        return 0;
    }
    let lo = u64::from(lo);
    let hi = u64::from(hi);
    let first = lo + (u64::from(residue) + 256 - lo % 256) % 256;
    if first > hi {
        0
    } else {
        (hi - first) / 256 + 1
    }
}
pub fn host_count(spans: &[Span]) -> u64 {
    spans
        .iter()
        .map(|x| {
            u64::from(x.end - x.start) + 1
                - has_residue(x.start, x.end, 0)
                - has_residue(x.start, x.end, 255)
        })
        .sum()
}
pub fn ips(spans: &[Span]) -> impl Iterator<Item = String> + '_ {
    spans
        .iter()
        .flat_map(|sp| sp.start..=sp.end)
        .filter(|n| n & 255 != 0 && n & 255 != 255)
        .map(ipstr)
}
