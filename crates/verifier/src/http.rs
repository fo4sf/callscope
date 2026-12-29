//! Outbound-only, synchronous verification transport. No redirects, ambient
//! Windows credentials, cookies or system proxy. Never return a response in an error.
use std::ffi::c_void;
use std::ptr::{null, null_mut};
use std::time::{Duration, Instant};
use windows_sys::{w, Win32::Networking::WinHttp::*};

type Result<T> = std::result::Result<T, &'static str>;
const INVALID: &str = "expected an HTTPS origin or http://127.0.0.1:port";
const MAX_RESPONSE: usize = 2 * 1024 * 1024;

fn origin_parts(origin: &str) -> Result<(&str, u16, bool)> {
    let (scheme, authority) = origin.split_once("://").ok_or(INVALID)?;
    let (host, port) = match authority.split_once(':') {
        Some((host, digits)) => {
            if digits.starts_with('0') || !digits.bytes().all(|b| b.is_ascii_digit()) {
                return Err(INVALID);
            }
            (host, digits.parse::<u16>().map_err(|_| INVALID)?)
        }
        None if scheme == "https" => (authority, 443),
        None => return Err(INVALID),
    };
    if scheme == "http" && host == "127.0.0.1" {
        return Ok((host, port, false));
    }
    // Only literal IPv4 and ASCII DNS names. Do not let WinHTTP reinterpret
    // paths, user info, encoded delimiters or noncanonical numeric hosts.
    let dns = host.len() <= 253
        && host.rsplit('.').next().is_some_and(|s| s.starts_with(|c: char| c.is_ascii_alphabetic()))
        && host.split('.').all(|label| {
            (1..=63).contains(&label.len()) && !label.starts_with('-') && !label.ends_with('-')
                && label.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        });
    if scheme != "https" || (!dns && host.parse::<std::net::Ipv4Addr>().is_err()) {
        return Err(INVALID);
    }
    Ok((host, port, true))
}

struct Handle(*mut c_void);
impl Drop for Handle {
    fn drop(&mut self) {
        // SAFETY: only owned synchronous WinHTTP handles enter this wrapper.
        unsafe { WinHttpCloseHandle(self.0); }
    }
}

impl Handle {
    fn new(value: *mut c_void) -> Result<Self> {
        if value.is_null() { Err("cannot open verifier connection") } else { Ok(Self(value)) }
    }

    fn option(&self, option: u32, value: u32) -> Result<()> {
        // SAFETY: these options take a DWORD by pointer for the duration of the call.
        if unsafe { WinHttpSetOption(self.0, option, (&raw const value).cast(), 4) } == 0 {
            return Err("cannot configure verifier connection");
        }
        Ok(())
    }

    fn response(&self, started: Instant) -> Result<Vec<u8>> {
        let mut status = 0u32;
        let mut kind = [0u16; 128];
        let mut size = size_of_val(&kind) as u32;
        // SAFETY: synchronous queries receive the byte lengths of the output buffers.
        unsafe {
            if WinHttpQueryHeaders(self.0, WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
                null(), (&raw mut status).cast(), &mut 4, null_mut()) == 0 {
                return Err("missing verifier response status");
            }
            match status {
                200 => (),
                401 | 403 => return Err("verifier login refused"),
                429 | 502 | 503 | 504 => return Err("Hub temporarily unavailable"),
                409 => return Err("verification lease conflict"),
                _ => return Err("unexpected verifier response status"),
            }
            if WinHttpQueryHeaders(self.0, WINHTTP_QUERY_CONTENT_TYPE, null(),
                kind.as_mut_ptr().cast(), &mut size, null_mut()) == 0 {
                return Err("missing verifier content type");
            }
        }
        let content_type = String::from_utf16_lossy(&kind[..size as usize / 2]);
        if !content_type.split(';').next().unwrap_or_default().trim().eq_ignore_ascii_case("application/json") {
            return Err("expected a JSON verifier response");
        }
        let mut bytes = Vec::new();
        let mut block = [0u8; 8192];
        loop {
            if started.elapsed() > Duration::from_secs(30) {
                return Err("verifier response timed out");
            }
            let mut count = 0;
            // SAFETY: blocking handle, initialized fixed-size buffer and live byte count.
            if unsafe {
                WinHttpReadData(self.0, block.as_mut_ptr().cast(), block.len() as u32, &mut count)
            } == 0 {
                return Err("cannot read verifier response");
            }
            if count == 0 { return Ok(bytes); }
            if bytes.len() + count as usize > MAX_RESPONSE {
                return Err("verifier response exceeds limit");
            }
            bytes.extend_from_slice(&block[..count as usize]);
        }
    }
}

pub fn post(origin: &str, key: &str, action: &str, body: &[u8]) -> Result<Vec<u8>> {
    let (host, port, secure) = origin_parts(origin)?;
    let path = match action {
        "verify-next" => w!("/work/api/verify-next"),
        "verify-renew" => w!("/work/api/verify-renew"),
        "verify-status" => w!("/work/api/verify-status"),
        "verify-release" => w!("/work/api/verify-release"),
        "verify-handback" => w!("/work/api/verify-handback"),
        "verify-finish" => w!("/work/api/verify-finish"),
        _ => return Err("invalid verifier action"),
    };
    if key.len() != 68 || !key.starts_with("csh_") || !key[4..].bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("invalid verifier key format");
    }
    let maximum = if action == "verify-next" { 96*1024 } else { 1024 };
    if body.is_empty() || body.len() > maximum { return Err("invalid verifier request size"); }
    let started = Instant::now();
    let name: Vec<u16> = host.encode_utf16().chain([0]).collect();
    let headers: Vec<u16> = format!(
        "Content-Type: application/json\r\nAccept: application/json\r\nAuthorization: Bearer {key}\r\n"
    ).encode_utf16().collect();
    // SAFETY: all handles remain live through synchronous use and drop in
    // reverse creation order. Strings are terminated or have explicit lengths.
    // Body and headers remain owned until WinHttpReceiveResponse returns.
    unsafe {
        let session = Handle::new(WinHttpOpen(w!("CallScopeVerifier"), WINHTTP_ACCESS_TYPE_NO_PROXY,
            null(), null(), 0))?;
        if WinHttpSetTimeouts(session.0, 5000, 5000, 10000, 10000) == 0 {
            return Err("cannot set verifier timeouts");
        }
        session.option(WINHTTP_OPTION_CONNECT_RETRIES, 1)?;
        session.option(WINHTTP_OPTION_RECEIVE_RESPONSE_TIMEOUT, 10000)?;
        if secure {
            // Leave WinHTTP's certificate and host-name checks intact.
            session.option(WINHTTP_OPTION_SECURE_PROTOCOLS,
                WINHTTP_FLAG_SECURE_PROTOCOL_TLS1_2 | WINHTTP_FLAG_SECURE_PROTOCOL_TLS1_3)?;
        }
        let server = Handle::new(WinHttpConnect(session.0, name.as_ptr(), port, 0))?;
        let flags = if secure { WINHTTP_FLAG_SECURE } else { 0 };
        let request = Handle::new(WinHttpOpenRequest(server.0, w!("POST"), path, null(),
            null(), null(), flags))?;
        request.option(WINHTTP_OPTION_DISABLE_FEATURE, WINHTTP_DISABLE_AUTHENTICATION
            | WINHTTP_DISABLE_COOKIES | WINHTTP_DISABLE_REDIRECTS | WINHTTP_DISABLE_KEEP_ALIVE)?;
        if WinHttpSendRequest(request.0, headers.as_ptr(), headers.len() as u32, body.as_ptr().cast(),
            body.len() as u32, body.len() as u32, 0) == 0 {
            return Err("cannot send verifier request");
        }
        if WinHttpReceiveResponse(request.0, null_mut()) == 0 {
            return Err("cannot receive verifier response");
        }
        request.response(started)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_https_or_explicit_ipv4_loopback() {
        assert_eq!(origin_parts("https://hub.example"), Ok(("hub.example",443,true)));
        assert_eq!(origin_parts("https://a-1.example:7443"), Ok(("a-1.example",7443,true)));
        assert_eq!(origin_parts("http://127.0.0.1:7851"), Ok(("127.0.0.1",7851,false)));
        for invalid in [
            "http://localhost:80","http://127.0.0.1","http://127.0.0.1.other:80","http://127.1:80",
            "http://example.com:80","https://","https://host/","https://host?x","https://host#part",
            "https://host:443/path","https://a@b","https://a:b@c","https://host\0other",
            "https://host:","https://host:0","https://host:65536","https://host:+443",
            "https://host%2fexample","https://host\\example","https://a..b","https://-a.b",
            "https://127.1","https://0x7f000001","https://host\nexample",
        ] {
            assert_eq!(origin_parts(invalid), Err(INVALID), "{invalid:?}");
        }
    }

    #[test]
    fn only_the_worker_protocol_can_be_sent() {
        let key = format!("csh_{}", "0".repeat(64));
        let origin = "http://127.0.0.1:1";
        assert_eq!(post(origin, &key, "source", b"{}"), Err("invalid verifier action"));
        assert_eq!(post(origin, &key, "verify-finish", &[0; 1025]), Err("invalid verifier request size"));
        let injection = format!("csh_{}\r\n", "0".repeat(62));
        assert_eq!(post(origin, &injection, "verify-next", b"{}"), Err("invalid verifier key format"));
    }

    fn exchange(status: &str, kind: &str, payload: &[u8]) -> Result<Vec<u8>> {
        use std::io::{BufRead, BufReader, ErrorKind, Read, Write};
        use std::net::TcpListener;
        use std::thread;
        let server = TcpListener::bind("127.0.0.1:0").unwrap();
        server.set_nonblocking(true).unwrap();
        let origin = format!("http://{}", server.local_addr().unwrap());
        let key = format!("csh_{}", "0".repeat(64));
        thread::scope(|scope| {
            let worker = scope.spawn(|| post(&origin, &key, "verify-next", b"{}"));
            let start = Instant::now();
            let mut socket = loop {
                match server.accept() {
                    Ok((client, _)) => break client,
                    Err(e) if e.kind() == ErrorKind::WouldBlock && !worker.is_finished()
                        && start.elapsed() < Duration::from_secs(5) => thread::sleep(Duration::from_millis(5)),
                    Err(_) => panic!("loopback request failed before reaching the fixture"),
                }
            };
            drop(server);
            // Winsock can carry nonblocking mode over from the listener.
            // Wait for the headers even when accept wins the race with send.
            socket.set_nonblocking(false).unwrap();
            socket.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
            let mut reader = BufReader::new(&socket);
            let headers: Vec<_> = reader.by_ref().lines().map(|s| s.unwrap())
                .take_while(|s| !s.is_empty()).collect();
            assert_eq!(headers[0], "POST /work/api/verify-next HTTP/1.1");
            assert!(headers.contains(&format!("Authorization: Bearer {key}")));
            let mut body = [0;2];
            reader.read_exact(&mut body).unwrap();
            assert_eq!(&body, b"{}");
            write!(socket, "HTTP/1.1 {status}\r\nContent-Type: {kind}\r\nLocation: {origin}/elsewhere\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", payload.len()).unwrap();
            let _ = socket.write_all(payload);
            drop(socket);
            worker.join().unwrap()
        })
    }

    #[test]
    fn winhttp_worker_checks_status_and_body_limits() {
        const JSON: &str = "application/json; charset=utf-8";
        assert_eq!(exchange("200 OK", JSON, b"{}"), Ok(b"{}".to_vec()));
        assert_eq!(exchange("307 Temporary Redirect", JSON, b"{}"), Err("unexpected verifier response status"));
        assert_eq!(exchange("401 Unauthorized", JSON, b"{}"), Err("verifier login refused"));
        assert_eq!(exchange("200 OK", "text/html", b"{}"), Err("expected a JSON verifier response"));
        assert_eq!(exchange("200 OK", JSON, &vec![b' '; MAX_RESPONSE + 1]), Err("verifier response exceeds limit"));
    }
}
