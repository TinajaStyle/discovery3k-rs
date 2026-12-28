use crate::model::{Settings, Span};
use anyhow::{Context, Result, bail};
use memmap2::{Mmap, MmapOptions};
use rand::seq::SliceRandom;
use rayon::prelude::*;
use std::{net::Ipv4Addr, path::Path};

struct FilterPlan {
    start_column: usize,
    end_column: usize,
    column_count: usize,
    conditions: Vec<(usize, String)>,
}

fn filter_plan(header: &csv::StringRecord, filters: &str) -> Result<FilterPlan> {
    let column_index = |name: &str| {
        header
            .iter()
            .position(|column| column == name)
            .ok_or_else(|| anyhow::anyhow!("ranges.csv is missing the {name} column"))
    };
    let start_column = column_index("start")?;
    let end_column = column_index("end")?;
    let mut conditions = Vec::new();
    if !filters.is_empty() {
        for filter in filters.split(',') {
            let (field, value) = filter
                .split_once('=')
                .ok_or_else(|| anyhow::anyhow!("invalid filter {filter}"))?;
            conditions.push((column_index(field)?, value.to_string()));
        }
    }
    Ok(FilterPlan {
        start_column,
        end_column,
        column_count: header.len(),
        conditions,
    })
}

fn parse_range(record: &csv::StringRecord, plan: &FilterPlan) -> Result<(u32, u32)> {
    let start: u32 = record
        .get(plan.start_column)
        .context("CSV row is missing start")?
        .parse()
        .context("bad range start")?;
    let end: u32 = record
        .get(plan.end_column)
        .context("CSV row is missing end")?
        .parse()
        .context("bad range end")?;
    if end < start {
        bail!("Invalid range in CSV row");
    }
    Ok((start, end))
}

// CSV records may contain newlines inside quoted fields. Find partition points
// using CSV quote rules; each resulting byte slice is then parsed by the csv crate.
fn record_ends(data: &[u8]) -> Result<Vec<usize>> {
    let mut ends = Vec::new();
    let mut in_quotes = false;
    let mut at_field_start = true;
    let mut cursor = 0;

    while cursor < data.len() {
        let byte = data[cursor];
        if in_quotes {
            if byte == b'"' {
                if data.get(cursor + 1) == Some(&b'"') {
                    cursor += 2;
                    continue;
                }
                in_quotes = false;
            }
        } else if at_field_start && byte == b'"' {
            in_quotes = true;
            at_field_start = false;
        } else if byte == b',' {
            at_field_start = true;
        } else if byte == b'\r' {
            cursor += usize::from(data.get(cursor + 1) == Some(&b'\n')) + 1;
            ends.push(cursor);
            at_field_start = true;
            continue;
        } else if byte == b'\n' {
            ends.push(cursor + 1);
            at_field_start = true;
        } else {
            at_field_start = false;
        }
        cursor += 1;
    }

    if in_quotes {
        bail!("ranges.csv ends inside a quoted field");
    }
    if ends.last().copied() != Some(data.len()) {
        ends.push(data.len());
    }
    Ok(ends)
}

fn partition_ranges(data: &[u8], requested_workers: usize) -> Result<Vec<std::ops::Range<usize>>> {
    let ends = record_ends(data)?;
    let Some(&data_start) = ends.first() else {
        return Ok(Vec::new());
    };
    let record_count = ends.len().saturating_sub(1);
    if record_count == 0 {
        return Ok(Vec::new());
    }
    let workers = requested_workers.max(1).min(record_count);
    let mut boundaries = vec![data_start];
    let mut end_index = 1;
    for worker in 1..workers {
        let target = data_start + (data.len() - data_start) * worker / workers;
        while end_index < ends.len()
            && (ends[end_index] < target || ends[end_index] <= *boundaries.last().unwrap())
        {
            end_index += 1;
        }
        if let Some(&boundary) = ends.get(end_index)
            && boundary < data.len()
        {
            boundaries.push(boundary);
            end_index += 1;
        }
    }
    boundaries.push(data.len());
    Ok(boundaries
        .windows(2)
        .filter_map(|pair| (pair[0] < pair[1]).then_some(pair[0]..pair[1]))
        .collect())
}

fn collect_matching(data: &[u8], plan: &FilterPlan) -> Result<(Vec<Span>, u64)> {
    let mut reader = csv::ReaderBuilder::new()
        .has_headers(false)
        .from_reader(data);
    let mut row = csv::StringRecord::new();
    let mut spans = Vec::new();
    let mut total = 0u64;
    while reader.read_record(&mut row)? {
        if row.len() != plan.column_count {
            bail!(
                "CSV row has {} columns; expected {}",
                row.len(),
                plan.column_count
            );
        }
        let (start, end) = parse_range(&row, plan)?;
        let matches = plan
            .conditions
            .iter()
            .all(|(column, value)| row.get(*column) == Some(value.as_str()));
        if matches {
            if end < start {
                bail!("Invalid range in CSV row");
            }
            total += u64::from(end - start) + 1;
            spans.push(Span { start, end });
        }
    }
    Ok((spans, total))
}

fn parallel_filter(
    data: &[u8],
    plan: &FilterPlan,
    requested_workers: usize,
) -> Result<(Vec<Span>, u64)> {
    let partitions = partition_ranges(data, requested_workers)?;
    let results: Vec<Result<(Vec<Span>, u64)>> = partitions
        .par_iter()
        .map(|range| collect_matching(&data[range.clone()], plan))
        .collect();
    let mut spans = Vec::new();
    let mut total = 0u64;
    for result in results {
        let (mut part_spans, part_total) = result?;
        spans.append(&mut part_spans);
        total += part_total;
    }
    Ok((spans, total))
}

fn mapped_file(path: &Path) -> Result<Mmap> {
    let file = std::fs::File::open(path)
        .with_context(|| format!("opening ranges.csv at {}", path.display()))?;
    if file.metadata()?.len() == 0 {
        bail!("ranges.csv is empty");
    }
    // Safety: ranges.csv is treated as read-only input and must not be modified
    // while the scan is reading it. The mapping is never exposed for mutation.
    unsafe { MmapOptions::new().map(&file) }.context("mapping ranges.csv")
}

pub struct IpRangeMatch {
    pub start: u32,
    pub end: u32,
    pub domain: String,
    pub country: String,
    pub region: String,
    pub city: String,
    pub country_window: Option<PercentWindow>,
    pub city_window: Option<PercentWindow>,
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct PercentWindow {
    pub start_percent: f64,
    pub end_percent: f64,
}

struct CategoryPercentWindows {
    country: Option<PercentWindow>,
    city: Option<PercentWindow>,
}

pub fn find_ip_range(path: &Path, ip: Ipv4Addr) -> Result<Option<IpRangeMatch>> {
    let data = mapped_file(path)?;
    let mut reader = csv::Reader::from_reader(&data[..]);
    let header = reader.headers()?.clone();
    let plan = filter_plan(&header, "")?;
    let column = |name: &str| header.iter().position(|field| field == name);
    let domain_column = column("domain");
    let country_column = column("country");
    let region_column = column("region");
    let city_column = column("city");
    let target = u32::from(ip);

    for record in reader.records() {
        let record = record?;
        if record.len() != plan.column_count {
            bail!(
                "CSV row has {} columns; expected {}",
                record.len(),
                plan.column_count
            );
        }
        let (start, end) = parse_range(&record, &plan)?;
        if (start..=end).contains(&target) {
            let value = |index: Option<usize>| {
                index
                    .and_then(|index| record.get(index))
                    .unwrap_or_default()
                    .to_owned()
            };
            let mut found = IpRangeMatch {
                start,
                end,
                domain: value(domain_column),
                country: value(country_column),
                region: value(region_column),
                city: value(city_column),
                country_window: None,
                city_window: None,
            };
            let windows = category_percent_windows(&data, target, &found.country, &found.city)?;
            found.country_window = windows.country;
            found.city_window = windows.city;
            return Ok(Some(found));
        }
    }
    Ok(None)
}

fn category_percent_windows(
    data: &[u8],
    target: u32,
    country: &str,
    city: &str,
) -> Result<CategoryPercentWindows> {
    let mut reader = csv::Reader::from_reader(data);
    let header = reader.headers()?.clone();
    let plan = filter_plan(&header, "")?;
    let column_index = |name: &str| {
        header
            .iter()
            .position(|field| field == name)
            .ok_or_else(|| anyhow::anyhow!("ranges.csv is missing the {name} column"))
    };
    let country_column = column_index("country")?;
    let city_column = column_index("city")?;
    let mut country_total = 0u64;
    let mut city_total = 0u64;
    let mut country_positions = None;
    let mut city_positions = None;

    for record in reader.records() {
        let record = record?;
        if record.len() != plan.column_count {
            bail!(
                "CSV row has {} columns; expected {}",
                record.len(),
                plan.column_count
            );
        }
        let (start, end) = parse_range(&record, &plan)?;
        let count = u64::from(end - start) + 1;
        if record.get(country_column) == Some(country) {
            if (start..=end).contains(&target) {
                country_positions = Some((
                    country_total + u64::from(target - start),
                    country_total + u64::from(end - start),
                ));
            }
            country_total += count;
        }
        if record.get(city_column) == Some(city) {
            if (start..=end).contains(&target) {
                city_positions = Some((
                    city_total + u64::from(target - start),
                    city_total + u64::from(end - start),
                ));
            }
            city_total += count;
        }
    }

    Ok(CategoryPercentWindows {
        country: country_positions
            .and_then(|(start, end)| covering_percent_window(start, end, country_total)),
        city: city_positions
            .and_then(|(start, end)| covering_percent_window(start, end, city_total)),
    })
}

fn covering_percent_window(
    start_position: u64,
    end_position: u64,
    total: u64,
) -> Option<PercentWindow> {
    if total == 0 {
        return None;
    }
    let precision = 100_000_000.0;
    let start_percent =
        (start_position as f64 / total as f64 * 100.0 * precision).floor() / precision;
    let end_percent = (((end_position + 1) as f64 / total as f64 * 100.0 * precision).ceil()
        / precision)
        .min(100.0);
    (start_percent < end_percent).then_some(PercentWindow {
        start_percent,
        end_percent,
    })
}

fn select_ranges_with_workers(
    path: &Path,
    s: &Settings,
    workers: usize,
) -> Result<(Vec<Span>, u64, u64)> {
    let data = mapped_file(path)?;
    let mut header_reader = csv::Reader::from_reader(&data[..]);
    let header = header_reader.headers()?.clone();
    let plan = filter_plan(&header, &s.filters)?;
    let (mut spans, total) = parallel_filter(&data, &plan, workers)?;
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

pub fn select_ranges(path: &Path, s: &Settings) -> Result<(Vec<Span>, u64, u64)> {
    let workers = std::thread::available_parallelism()
        .map(usize::from)
        .unwrap_or(1);
    select_ranges_with_workers(path, s, workers)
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

#[cfg(test)]
mod tests {
    use super::*;

    const CSV: &[u8] = b"start,end,domain,country,region,city\r\n\
16777216,16777471,JP,Japan,Tokyo,Tokyo\r\n\
16777472,16778239,US,\"United, States\",\"North,\r\nCoast\",\"Metro \"\"One\"\"\"\r\n\
16778240,16779263,JP,Japan,Osaka,\"New\nTown\"\r\n\
16779264,16781311,JP,Japan,Kyoto,Kyoto";

    fn plan_for(data: &[u8], filters: &str) -> (usize, FilterPlan) {
        let mut reader = csv::Reader::from_reader(data);
        let header = reader.headers().expect("header parses").clone();
        let header_end = record_ends(data).expect("record boundaries parse")[0];
        (
            header_end,
            filter_plan(&header, filters).expect("filter fields exist"),
        )
    }

    #[test]
    fn parallel_filter_matches_serial_with_general_csv_records() {
        let (header_end, plan) = plan_for(CSV, "country=Japan");
        let serial = collect_matching(&CSV[header_end..], &plan).expect("serial parse");
        let parallel = parallel_filter(CSV, &plan, 4).expect("parallel parse");
        assert_eq!(parallel.0.len(), serial.0.len());
        assert_eq!(parallel.1, serial.1);
        for (parallel_span, serial_span) in parallel.0.iter().zip(&serial.0) {
            assert_eq!(parallel_span.start, serial_span.start);
            assert_eq!(parallel_span.end, serial_span.end);
        }
        assert_eq!(parallel.0.len(), 3);
    }

    #[test]
    fn parallel_filter_handles_more_workers_than_records_and_final_line_without_newline() {
        let input = b"start,end,domain,country,region,city\n1,4,JP,Japan,Tokyo,Tokyo\n5,8,JP,Japan,Osaka,Osaka";
        let (header_end, plan) = plan_for(input, "country=Japan");
        let serial = collect_matching(&input[header_end..], &plan).expect("serial parse");
        let parallel = parallel_filter(input, &plan, 16).expect("parallel parse");
        assert_eq!(parallel.1, serial.1);
        assert_eq!(parallel.0.len(), serial.0.len());
        for (parallel_span, serial_span) in parallel.0.iter().zip(&serial.0) {
            assert_eq!(parallel_span.start, serial_span.start);
            assert_eq!(parallel_span.end, serial_span.end);
        }
    }

    #[test]
    fn parallel_filter_handles_cr_only_record_terminators() {
        let input = b"start,end,domain,country,region,city\r1,4,JP,Japan,Tokyo,Tokyo\r5,8,JP,Japan,Osaka,Osaka";
        let (header_end, plan) = plan_for(input, "country=Japan");
        let serial = collect_matching(&input[header_end..], &plan).expect("serial parse");
        let parallel = parallel_filter(input, &plan, 2).expect("parallel parse");
        assert_eq!(parallel.1, serial.1);
        assert_eq!(parallel.0.len(), serial.0.len());
        for (parallel_span, serial_span) in parallel.0.iter().zip(&serial.0) {
            assert_eq!(parallel_span.start, serial_span.start);
            assert_eq!(parallel_span.end, serial_span.end);
        }
    }

    #[test]
    fn percentage_windows_cover_target_in_country_and_city_orderings() {
        let input = b"start,end,domain,country,region,city\n\
0,999,JP,Japan,Osaka,Osaka\n\
1000,1999,JP,Japan,Tokyo,Tokyo\n\
2000,3999,JP,Japan,Tokyo,Tokyo\n\
4000,4999,US,United States,California,Tokyo\n";
        let windows =
            category_percent_windows(input, 2500, "Japan", "Tokyo").expect("compute windows");
        assert_eq!(
            windows.country,
            Some(PercentWindow {
                start_percent: 62.5,
                end_percent: 100.0
            })
        );
        assert_eq!(
            windows.city,
            Some(PercentWindow {
                start_percent: 37.5,
                end_percent: 75.0
            })
        );
    }

    #[test]
    fn percentage_window_tracks_target_and_containing_range_end() {
        assert_eq!(
            covering_percent_window(0, 255, 256),
            Some(PercentWindow {
                start_percent: 0.0,
                end_percent: 100.0
            })
        );
        assert_eq!(
            covering_percent_window(999, 999, 1000),
            Some(PercentWindow {
                start_percent: 99.9,
                end_percent: 100.0
            })
        );
    }

    #[test]
    #[ignore = "set DISCOVERY3K_TEST_RANGES to compare the full local ranges.csv"]
    fn parallel_filter_matches_full_ranges_dataset() {
        use std::time::Instant;

        let path = std::env::var_os("DISCOVERY3K_TEST_RANGES")
            .expect("set DISCOVERY3K_TEST_RANGES to a full ranges.csv path");
        let data = mapped_file(Path::new(&path)).expect("map full range CSV");
        let mut header_reader = csv::Reader::from_reader(&data[..]);
        let header = header_reader.headers().expect("read CSV header").clone();
        let header_end = record_ends(&data).expect("find CSV boundaries")[0];
        let plan = filter_plan(&header, "country=Japan").expect("build filter plan");

        let serial_start = Instant::now();
        let serial = collect_matching(&data[header_end..], &plan).expect("serial parse");
        let serial_time = serial_start.elapsed();

        let workers = std::thread::available_parallelism()
            .map(usize::from)
            .unwrap_or(1);
        let parallel_start = Instant::now();
        let parallel = parallel_filter(&data, &plan, workers).expect("parallel parse");
        let parallel_time = parallel_start.elapsed();

        assert_eq!(parallel.1, serial.1);
        assert_eq!(parallel.0.len(), serial.0.len());
        for (parallel_span, serial_span) in parallel.0.iter().zip(&serial.0) {
            assert_eq!(parallel_span.start, serial_span.start);
            assert_eq!(parallel_span.end, serial_span.end);
        }
        eprintln!(
            "full CSV: serial={serial_time:?}, parallel={parallel_time:?}, workers={workers}, matching_rows={}",
            serial.0.len()
        );
    }
}
