use crate::model::{ResultRow, Settings};
use anyhow::{Result, anyhow, bail};
use rusqlite::{Connection, OptionalExtension, params};
use std::{fs, path::PathBuf};

pub fn app_dir() -> Result<PathBuf> {
    let home = std::env::var_os("HOME").ok_or_else(|| anyhow!("HOME is not set"))?;
    Ok(PathBuf::from(home).join(".discovery3k"))
}
pub fn open_db() -> Result<Connection> {
    let conn = Connection::open(app_dir()?.join("network.db"))?;
    conn.execute_batch("PRAGMA foreign_keys=ON;")?;
    Ok(conn)
}

pub fn deploy() -> Result<PathBuf> {
    let dir = app_dir()?;
    fs::create_dir_all(&dir)?;
    let db = dir.join("network.db");
    let conn = Connection::open(&db)?;
    initialize_schema(&conn)?;
    let ranges = dir.join("ranges.csv");
    if !ranges.is_file() {
        bail!(
            "You need to put a range file in {}. Expected CSV header: start,end,domain,country,region,city",
            ranges.display()
        );
    }
    let example = dir.join("config_example.toml");
    if !example.exists() {
        fs::write(
            example,
            "[config]\nfilters = \"country=Japan\"\nrange = \"33.32-34\"\nports = \"80\"\nsorting = \"random\"\nconcurrence = 5\nprotocol = \"tcp\"\nvpn = false\nbanner = true\n\n[services]\nnmap = true\nhttp = false\nhttps = false\nssh = false\nftp = false\n",
        )?;
    }
    Ok(ranges)
}

fn initialize_schema(conn: &Connection) -> Result<()> {
    conn.execute_batch("PRAGMA foreign_keys=ON;
CREATE TABLE IF NOT EXISTS Scans(id INTEGER PRIMARY KEY,filters TEXT,range TEXT,ports TEXT,status TEXT CHECK(status IN ('completed','aborted')),mode TEXT CHECK(mode IN ('nmap','http','https','ssh','ftp','reconnaissance')),sorting TEXT CHECK(sorting IN ('random','sequencial')),protocol TEXT CHECK(protocol IN ('udp','tcp')),abort_ip TEXT,start_time DATETIME,end_time DATETIME);
CREATE TABLE IF NOT EXISTS IPs(id INTEGER PRIMARY KEY,scan_id INTEGER,ip TEXT UNIQUE,no_ports INTEGER DEFAULT 0,FOREIGN KEY(scan_id) REFERENCES Scans(id) ON DELETE CASCADE);
CREATE TABLE IF NOT EXISTS Ports(id INTEGER PRIMARY KEY,ip_id INTEGER,number INTEGER,protocol TEXT CHECK(protocol IN ('udp','tcp')),ttl INT DEFAULT 0,service_scan BOOLEAN DEFAULT 0,FOREIGN KEY(ip_id) REFERENCES IPs(id) ON DELETE CASCADE,UNIQUE(ip_id,number));
CREATE TABLE IF NOT EXISTS HTTP(id INTEGER PRIMARY KEY,port_id INTEGER,status_code INTEGER,headers TEXT,server TEXT,FOREIGN KEY(port_id) REFERENCES Ports(id) ON DELETE CASCADE);
CREATE TABLE IF NOT EXISTS SSH(id INTEGER PRIMARY KEY,port_id INTEGER,establish_connection BOOLEAN,remote_command BOOLEAN,user TEXT,password TEXT,banner TEXT,FOREIGN KEY(port_id) REFERENCES Ports(id) ON DELETE CASCADE);
CREATE TABLE IF NOT EXISTS FTP(id INTEGER PRIMARY KEY,port_id INTEGER,banner TEXT,FOREIGN KEY(port_id) REFERENCES Ports(id) ON DELETE CASCADE);
CREATE INDEX IF NOT EXISTS idx_scan_id ON IPs(scan_id); CREATE INDEX IF NOT EXISTS idx_ip_id ON Ports(ip_id); CREATE INDEX IF NOT EXISTS idx_port_id ON HTTP(port_id);")?;
    migrate_scan_mode(conn)?;
    Ok(())
}

fn migrate_scan_mode(conn: &Connection) -> Result<()> {
    let schema: String = conn.query_row(
        "SELECT sql FROM sqlite_master WHERE type='table' AND name='Scans'",
        [],
        |row| row.get(0),
    )?;
    if schema.contains("'ftp'") {
        return Ok(());
    }
    conn.execute_batch("PRAGMA foreign_keys=OFF; BEGIN IMMEDIATE;
CREATE TABLE Scans_new(id INTEGER PRIMARY KEY,filters TEXT,range TEXT,ports TEXT,status TEXT CHECK(status IN ('completed','aborted')),mode TEXT CHECK(mode IN ('nmap','http','https','ssh','ftp','reconnaissance')),sorting TEXT CHECK(sorting IN ('random','sequencial')),protocol TEXT CHECK(protocol IN ('udp','tcp')),abort_ip TEXT,start_time DATETIME,end_time DATETIME);
INSERT INTO Scans_new SELECT id,filters,range,ports,status,mode,sorting,protocol,abort_ip,start_time,end_time FROM Scans;
DROP TABLE Scans;
ALTER TABLE Scans_new RENAME TO Scans;
COMMIT; PRAGMA foreign_keys=ON;")?;
    Ok(())
}

pub fn save_start(c: &Connection, s: &Settings) -> Result<i64> {
    c.execute("INSERT INTO Scans(filters,range,ports,status,mode,sorting,protocol,start_time) VALUES (?1,?2,?3,'aborted',?4,?5,?6,datetime('now'))",params![s.filters,s.range_text,s.ports_text,s.mode,if s.sorting=="sequential" {"sequencial"}else{&s.sorting},s.protocol])?;
    Ok(c.last_insert_rowid())
}
pub fn persist(c: &mut Connection, scan: i64, rows: Vec<ResultRow>) -> Result<()> {
    let tx = c.transaction()?;
    for r in rows {
        if r.status == "closed" {
            let ipid: Option<i64> = tx
                .query_row("SELECT id FROM IPs WHERE ip=?1", [&r.ip], |x| x.get(0))
                .optional()?;
            if let Some(ipid) = ipid {
                tx.execute(
                    "DELETE FROM Ports WHERE ip_id=?1 AND number=?2",
                    params![ipid, r.port],
                )?;
                let remaining: i64 =
                    tx.query_row("SELECT count(*) FROM Ports WHERE ip_id=?1", [ipid], |x| {
                        x.get(0)
                    })?;
                if remaining == 0 {
                    tx.execute("DELETE FROM IPs WHERE id=?1", [ipid])?;
                } else {
                    tx.execute(
                        "UPDATE IPs SET no_ports=?1 WHERE id=?2",
                        params![remaining, ipid],
                    )?;
                }
            }
            continue;
        }
        if r.status != "open" {
            continue;
        }
        let found_ip: Option<i64> = tx
            .query_row("SELECT id FROM IPs WHERE ip=?1", [&r.ip], |x| x.get(0))
            .optional()?;
        let ipid = match found_ip {
            Some(id) => id,
            None => {
                tx.execute(
                    "INSERT INTO IPs(scan_id,ip) VALUES (?1,?2)",
                    params![scan, r.ip],
                )?;
                tx.last_insert_rowid()
            }
        };
        let existing: Option<i64> = tx
            .query_row(
                "SELECT id FROM Ports WHERE ip_id=?1 AND number=?2",
                params![ipid, r.port],
                |x| x.get(0),
            )
            .optional()?;
        let pid = if let Some(pid) = existing {
            if r.kind == "nmap" {
                tx.execute("UPDATE Ports SET ttl=?1 WHERE id=?2", params![r.ttl, pid])?;
            } else {
                tx.execute("UPDATE Ports SET service_scan=1 WHERE id=?1", [pid])?;
            }
            pid
        } else {
            tx.execute(
                "INSERT INTO Ports(ip_id,number,protocol,ttl,service_scan) VALUES (?1,?2,?3,?4,?5)",
                params![
                    ipid,
                    r.port,
                    r.protocol,
                    r.ttl,
                    if r.kind == "nmap" { 0 } else { 1 }
                ],
            )?;
            tx.last_insert_rowid()
        };
        if r.kind == "http" {
            let id: Option<i64> = tx
                .query_row("SELECT id FROM HTTP WHERE port_id=?1", [pid], |x| x.get(0))
                .optional()?;
            if let Some(id) = id {
                tx.execute(
                    "UPDATE HTTP SET status_code=?1,headers=?2,server=?3 WHERE id=?4",
                    params![r.code, r.headers, r.server, id],
                )?;
            } else {
                tx.execute(
                    "INSERT INTO HTTP(port_id,status_code,headers,server) VALUES (?1,?2,?3,?4)",
                    params![pid, r.code, r.headers, r.server],
                )?;
            }
        } else if r.kind == "ssh" {
            let id: Option<i64> = tx
                .query_row("SELECT id FROM SSH WHERE port_id=?1", [pid], |x| x.get(0))
                .optional()?;
            if let Some(id) = id {
                tx.execute(
                    "UPDATE SSH SET banner=?1 WHERE id=?2",
                    params![r.banner, id],
                )?;
            } else {
                tx.execute("INSERT INTO SSH(port_id,establish_connection,remote_command,user,password,banner) VALUES (?1,0,0,NULL,NULL,?2)",params![pid,r.banner])?;
            }
        } else if r.kind == "ftp" {
            let id: Option<i64> = tx
                .query_row("SELECT id FROM FTP WHERE port_id=?1", [pid], |x| x.get(0))
                .optional()?;
            if let Some(id) = id {
                tx.execute(
                    "UPDATE FTP SET banner=?1 WHERE id=?2",
                    params![r.banner, id],
                )?;
            } else {
                tx.execute(
                    "INSERT INTO FTP(port_id,banner) VALUES (?1,?2)",
                    params![pid, r.banner],
                )?;
            }
        }
        tx.execute(
            "UPDATE IPs SET no_ports=(SELECT count(*) FROM Ports WHERE ip_id=?1) WHERE id=?1",
            [ipid],
        )?;
    }
    tx.commit()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn settings(mode: &str) -> Settings {
        Settings {
            filters: "country=Japan".into(),
            range_text: "0-100".into(),
            range_start: 0.0,
            range_end: 100.0,
            ports: vec![21],
            ports_text: "21".into(),
            sorting: "sequential".into(),
            concurrence: 1,
            protocol: "tcp".into(),
            vpn: false,
            top_ports: false,
            mode: mode.into(),
            lookup_ip: None,
        }
    }

    fn result_row(ip: &str, port: u16, kind: &str) -> ResultRow {
        ResultRow {
            ip: ip.into(),
            port,
            protocol: "tcp".into(),
            kind: kind.into(),
            status: "open".into(),
            ttl: 0,
            code: 0,
            headers: String::new(),
            server: String::new(),
            banner: String::new(),
        }
    }

    fn ftp_row(banner: &str) -> ResultRow {
        let mut row = result_row("192.0.2.10", 21, "ftp");
        row.banner = banner.into();
        row
    }

    fn assert_database_integrity(conn: &Connection) {
        let integrity: String = conn
            .query_row("PRAGMA integrity_check", [], |row| row.get(0))
            .expect("run SQLite integrity_check");
        assert_eq!(integrity, "ok");
        let foreign_key_violations: i64 = conn
            .query_row("SELECT count(*) FROM pragma_foreign_key_check", [], |row| {
                row.get(0)
            })
            .expect("run SQLite foreign_key_check");
        assert_eq!(foreign_key_violations, 0);
    }

    #[test]
    fn ftp_persistence_updates_banner_without_duplicate_records() {
        let mut conn = Connection::open_in_memory().expect("open in-memory database");
        initialize_schema(&conn).expect("initialize schema");
        let scan = save_start(&conn, &settings("ftp")).expect("create scan");

        persist(&mut conn, scan, vec![ftp_row("220 first greeting")])
            .expect("persist first scan result");
        persist(&mut conn, scan, vec![ftp_row("220 updated greeting")])
            .expect("update scan result");

        let (ip_count, port_count, ftp_count, banner): (i64, i64, i64, String) = conn
            .query_row(
                "SELECT (SELECT count(*) FROM IPs), (SELECT count(*) FROM Ports), (SELECT count(*) FROM FTP), (SELECT banner FROM FTP)",
                [],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
            )
            .expect("read persisted FTP data");
        assert_eq!((ip_count, port_count, ftp_count), (1, 1, 1));
        assert_eq!(banner, "220 updated greeting");
        assert_database_integrity(&conn);
    }

    #[test]
    fn nmap_http_and_ssh_persistence_keep_service_data_consistent() {
        let mut conn = Connection::open_in_memory().expect("open in-memory database");
        initialize_schema(&conn).expect("initialize schema");
        let nmap_scan = save_start(&conn, &settings("nmap")).expect("create Nmap scan");
        let http_scan = save_start(&conn, &settings("http")).expect("create HTTP scan");
        let ssh_scan = save_start(&conn, &settings("ssh")).expect("create SSH scan");

        let mut nmap = result_row("192.0.2.11", 443, "nmap");
        nmap.ttl = 61;
        persist(&mut conn, nmap_scan, vec![nmap]).expect("persist Nmap result");

        let mut http = result_row("192.0.2.12", 80, "http");
        http.code = 204;
        http.headers = "content-type: text/plain".into();
        http.server = "fixture-http".into();
        persist(&mut conn, http_scan, vec![http]).expect("persist HTTP result");

        let mut ssh = result_row("192.0.2.13", 22, "ssh");
        ssh.banner = "SSH-2.0-fixture".into();
        persist(&mut conn, ssh_scan, vec![ssh]).expect("persist SSH result");

        let nmap_values: (String, i64, i64) = conn
            .query_row(
                "SELECT Ports.protocol, Ports.ttl, Ports.service_scan FROM Ports JOIN IPs ON IPs.id=Ports.ip_id WHERE IPs.ip='192.0.2.11'",
                [],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .expect("read Nmap port result");
        assert_eq!(nmap_values, ("tcp".into(), 61, 0));

        let http_values: (i64, String, String) = conn
            .query_row(
                "SELECT HTTP.status_code, HTTP.headers, HTTP.server FROM HTTP JOIN Ports ON Ports.id=HTTP.port_id JOIN IPs ON IPs.id=Ports.ip_id WHERE IPs.ip='192.0.2.12'",
                [],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .expect("read HTTP service result");
        assert_eq!(
            http_values,
            (
                204,
                "content-type: text/plain".into(),
                "fixture-http".into()
            )
        );

        let ssh_values: (String, i64, i64, Option<String>, Option<String>) = conn
            .query_row(
                "SELECT SSH.banner, SSH.establish_connection, SSH.remote_command, SSH.user, SSH.password FROM SSH JOIN Ports ON Ports.id=SSH.port_id JOIN IPs ON IPs.id=Ports.ip_id WHERE IPs.ip='192.0.2.13'",
                [],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?, row.get(4)?)),
            )
            .expect("read SSH service result");
        assert_eq!(ssh_values, ("SSH-2.0-fixture".into(), 0, 0, None, None));

        let mut closed = result_row("192.0.2.12", 80, "nmap");
        closed.status = "closed".into();
        persist(&mut conn, http_scan, vec![closed]).expect("remove closed HTTP port");
        let http_count: i64 = conn
            .query_row("SELECT count(*) FROM HTTP", [], |row| row.get(0))
            .expect("count remaining HTTP rows");
        assert_eq!(http_count, 0);
        assert_database_integrity(&conn);
    }

    #[test]
    fn ftp_mode_migration_preserves_existing_rows_and_foreign_keys() {
        let conn = Connection::open_in_memory().expect("open in-memory database");
        conn.execute_batch(
            "PRAGMA foreign_keys=ON;
             CREATE TABLE Scans(id INTEGER PRIMARY KEY,filters TEXT,range TEXT,ports TEXT,status TEXT CHECK(status IN ('completed','aborted')),mode TEXT CHECK(mode IN ('nmap','http','https','ssh','reconnaissance')),sorting TEXT CHECK(sorting IN ('random','sequencial')),protocol TEXT CHECK(protocol IN ('udp','tcp')),abort_ip TEXT,start_time DATETIME,end_time DATETIME);
             CREATE TABLE IPs(id INTEGER PRIMARY KEY,scan_id INTEGER,ip TEXT UNIQUE,no_ports INTEGER DEFAULT 0,FOREIGN KEY(scan_id) REFERENCES Scans(id) ON DELETE CASCADE);
             INSERT INTO Scans(id,filters,range,ports,status,mode,sorting,protocol) VALUES (1,'country=Japan','0-100','21','aborted','ssh','sequencial','tcp');
             INSERT INTO IPs(id,scan_id,ip) VALUES (1,1,'192.0.2.10');",
        )
        .expect("create legacy schema and sample data");

        migrate_scan_mode(&conn).expect("migrate scan mode constraint");

        let (mode, ip): (String, String) = conn
            .query_row(
                "SELECT Scans.mode, IPs.ip FROM Scans JOIN IPs ON IPs.scan_id=Scans.id WHERE Scans.id=1",
                [],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .expect("read preserved rows");
        assert_eq!(mode, "ssh");
        assert_eq!(ip, "192.0.2.10");
        assert_database_integrity(&conn);

        let ftp_scan =
            save_start(&conn, &settings("ftp")).expect("insert FTP scan after migration");
        assert!(ftp_scan > 1);
        assert_database_integrity(&conn);
    }
}
