//! Read-only local UI. All changes use the CLI's regular lease checks.
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::Path;
use std::time::{Duration, Instant};
use db::{DbError, work::{self, BoardQuery}};
use pe64::MemoryGuard;
use serde_json::{json, Value};
use super::{flags, invalid};

const HTML: &str = include_str!("board.html");

fn decode(value: &str) -> Option<String> {
    let mut bytes = value.bytes();
    let mut result = Vec::new();
    while let Some(b) = bytes.next() {
        result.push(match b {
            b'+' => b' ',
            b'%' => {
                let hi = (bytes.next()? as char).to_digit(16)?;
                let lo = (bytes.next()? as char).to_digit(16)?;
                (hi * 16 + lo) as u8
            },
            b => b,
        });
    }
    String::from_utf8(result).ok().filter(|v| !v.chars().any(char::is_control))
}

fn parse_query(query: &str) -> Option<BoardQuery> {
    let mut q = BoardQuery::default();
    for pair in query.split('&').filter(|s| !s.is_empty()) {
        let (key, s) = pair.split_once('=')?;
        let s = decode(s)?;
        match key {
            "search" => q.search = s,
            "status" => q.status = s,
            "task" => q.task = Some(s),
            "limit" => q.limit = s.parse().ok()?,
            "offset" => q.offset = s.parse().ok()?,
            _ => return None,
        }
    }
    Some(q)
}

fn connection_error(e: std::io::Error) -> DbError {
    DbError::Message(format!("local board: {e}"))
}

fn snapshot(path: &Path, guard: &MemoryGuard, q: &BoardQuery) -> Result<Value, DbError> {
    let mut board = work::board(path, q, guard)?;
    board["queue"] = json!(path);
    board["cli"] = json!(std::env::current_exe().map_err(connection_error)?);
    Ok(board)
}

fn send(socket:&mut TcpStream, status:&str, mime:&str, content:&str) -> std::io::Result<()> {
    write!(socket, "HTTP/1.1 {status}\r\nContent-Type: {mime}; charset=utf-8\r\nContent-Length: {}\r\n\
        Cache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\nReferrer-Policy: no-referrer\r\n\
        Cross-Origin-Resource-Policy: same-origin\r\nContent-Security-Policy: default-src 'none'; \
        script-src 'unsafe-inline'; style-src 'unsafe-inline'; connect-src 'self'; img-src data:; \
        frame-ancestors 'none'; base-uri 'none'; form-action 'none'\r\nConnection: close\r\n\r\n", content.len())?;
    socket.write_all(content.as_bytes())
}

fn serve(mut socket: TcpStream, host: &str, path: &Path, guard: &MemoryGuard) -> std::io::Result<()> {
    socket.set_read_timeout(Some(Duration::from_millis(900)))?;
    socket.set_write_timeout(Some(Duration::from_secs(3)))?;
    let mut request = String::new();
    let mut reader = BufReader::new((&socket).take(8192));
    let began = Instant::now();
    while !request.ends_with("\r\n\r\n") {
        if reader.read_line(&mut request)? == 0 || began.elapsed() > Duration::from_secs(2) {
            return Ok(());
        }
    }
    let mut headers = request.lines();
    let mut line = headers.next().unwrap_or("").split_whitespace();
    let method = line.next();
    let target = line.next().unwrap_or("");
    let mut valid_host = false;
    let mut allowed = true;
    for header in headers {
        if let Some((k,v)) = header.split_once(':') {
            if k.eq_ignore_ascii_case("host") {
                allowed &= !valid_host && v.trim() == host;
                valid_host = true;
            }
            if k.eq_ignore_ascii_case("origin") {
                allowed &= v.trim() == format!("http://{host}");
            }
            if k.eq_ignore_ascii_case("sec-fetch-site") {
                allowed &= matches!(v.trim(), "none" | "same-origin");
            }
        }
    }
    if !valid_host || !allowed {
        return send(&mut socket,"403 Forbidden","text/plain","Local access only");
    }
    if method != Some("GET") {
        return send(&mut socket,"405 Method Not Allowed","text/plain","Read only");
    }
    let (route, query) = target.split_once('?').unwrap_or((target,""));
    match route {
        "/" => send(&mut socket,"200 OK","text/html",HTML),
        "/api/board" => {
            let Some(filter) = parse_query(query) else {
                return send(&mut socket, "400 Bad Request","application/json",r#"{"error":"Invalid query"}"#);
            };
            match snapshot(path,guard,&filter) {
                Ok(body) => send(&mut socket,"200 OK","application/json",&body.to_string()),
                Err(_) => send(&mut socket,"503 Service Unavailable","application/json",
                    r#"{"error":"Queue unavailable or invalid filter"}"#),
            }
        }
        _ => send(&mut socket,"404 Not Found","text/plain","Not found"),
    }
}

pub(super) fn run(args: &[String], guard: &MemoryGuard, live: bool) -> Result<Value, DbError> {
    run_with_opener(args, guard, live, crate::server::open_in_browser)
}

fn run_with_opener(
    args: &[String], guard: &MemoryGuard, live: bool, open_browser: impl FnOnce(&str),
) -> Result<Value, DbError> {
    let open = args.iter().filter(|arg| *arg == "--open").count();
    if open > 1 || (open == 1 && !live) {
        return Err(invalid("--open is only valid once on work board"));
    }
    let rest: Vec<_> = args.iter().filter(|arg| *arg != "--open").cloned().collect();
    let mut opts = flags(&rest)?;
    let filename = opts.remove("--queue").ok_or_else(||invalid("missing --queue"))?;
    let path = std::path::absolute(filename).map_err(connection_error)?;
    if !live {
        let q = BoardQuery {
            task: opts.remove("--task").map(str::to_string),
            status: opts.remove("--status").unwrap_or("").to_owned(),
            search: opts.remove("--search").unwrap_or("").to_owned(),
            limit: opts.remove("--limit").unwrap_or("50").parse().map_err(|_|invalid("bad limit"))?,
            offset: opts.remove("--offset").unwrap_or("0").parse().map_err(|_|invalid("bad offset"))?,
        };
        if !opts.is_empty() { return Err(invalid("invalid snapshot option")); }
        return snapshot(&path, guard, &q);
    }
    let port:u16=opts.remove("--port").unwrap_or("0").parse().map_err(|_|invalid("bad port"))?;
    let seconds:u64=opts.remove("--seconds").unwrap_or("0").parse().map_err(|_|invalid("bad duration"))?;
    if !opts.is_empty() { return Err(invalid("invalid board option")); }
    snapshot(&path,guard,&BoardQuery::default())?;
    let listener = TcpListener::bind(("127.0.0.1", port)).map_err(connection_error)?;
    listener.set_nonblocking(true).map_err(connection_error)?;
    let host = listener.local_addr().map_err(connection_error)?.to_string();
    let url = format!("http://{host}/");
    eprintln!("CallScope claims board {url} (local, read-only). Press Ctrl+C to stop.");
    if open == 1 {
        // Only pass the live listener's loopback URL, never a supplied path.
        open_browser(&url);
    }
    let start = Instant::now();
    while seconds == 0 || start.elapsed().as_secs() < seconds {
        match listener.accept() {
            Ok((stream,_)) => {
                stream.set_nonblocking(false).map_err(connection_error)?;
                // A closing tab or an interrupted request must not end the server.
                let _ = serve(stream, &host, &path, guard);
            }
            Err(e) if e.kind()==std::io::ErrorKind::WouldBlock => std::thread::sleep(Duration::from_millis(30)),
            Err(e) if e.kind()==std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(connection_error(e)),
        }
    }
    Ok(json!({"op":"board","url":url,"stopped":true}))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn opens_only_after_validating_queue_and_binding_loopback() {
        let path = std::env::temp_dir().join(format!(
            "callscope-opener-{}-{}.sqlite3", std::process::id(),
            std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos()
        ));
        let guard = MemoryGuard::from_spec(pe64::MemoryLimitSpec::Auto, Some(1));
        let args = ["--queue", path.to_str().unwrap(), "--open", "--seconds", "1"].map(String::from);
        assert!(run_with_opener(&args, &guard, true, |_| panic!("invalid queue")).is_err());
        work::execute(&path, Some("demo"), Some("lead"),
            work::Action::Add { brief: "Inspect" }, Some(&guard)).unwrap();
        let original = std::fs::read(&path).unwrap();
        assert!(run_with_opener(&args[..3], &guard, false, |_| panic!("snapshot")).is_err());
        let mut repeated = args.to_vec();
        repeated.push("--open".into());
        assert!(run_with_opener(&repeated, &guard, true, |_| panic!("duplicate")).is_err());
        let mut opened = String::new();
        let reply = run_with_opener(&args, &guard, true, |url| {
            let addr: std::net::SocketAddr =
                url.strip_prefix("http://").unwrap().strip_suffix('/').unwrap().parse().unwrap();
            assert!(addr.ip().is_loopback() && addr.port() != 0);
            TcpStream::connect_timeout(&addr, Duration::from_secs(1)).unwrap();
            opened.push_str(url);
        }).unwrap();
        assert_eq!(reply["url"], opened);
        assert_eq!(std::fs::read(&path).unwrap(), original);
        std::fs::remove_file(path).unwrap();
    }
}
