use std::net::Ipv4Addr;

#[derive(Clone)]
pub struct Settings {
    pub filters: String,
    pub range_text: String,
    pub range_start: f64,
    pub range_end: f64,
    pub ports: Vec<u16>,
    pub ports_text: String,
    pub sorting: String,
    pub concurrence: usize,
    pub protocol: String,
    pub vpn: bool,
    pub top_ports: bool,
    pub mode: String,
    pub lookup_ip: Option<Ipv4Addr>,
}
#[derive(Clone, Copy, Debug)]
pub struct Span {
    pub start: u32,
    pub end: u32,
}
#[derive(Clone)]
pub struct ResultRow {
    pub ip: String,
    pub port: u16,
    pub protocol: String,
    pub kind: String,
    pub status: String,
    pub ttl: u8,
    pub code: u16,
    pub headers: String,
    pub server: String,
    pub banner: String,
}
