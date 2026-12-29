//! Dedicated, opt-in hosted coordinator. No game files, command runner or local queue access.
mod accounts;
mod api;
mod oauth;
mod db;
mod jobs;
mod join;
mod quota;
mod slots;
mod store;

use axum::http::uri::Authority;
use serde_json::json;
use std::collections::BTreeMap;
use std::io::Write;
use std::path::PathBuf;
use tokio::net::TcpListener;

const USAGE: &str = "CallScope Hub - one private SQLite database per hosted project
  callscope-hub init   --db PATH --project SLUG
  callscope-hub invite --db PATH --id NAME --role agent|reviewer|admin
  callscope-hub revoke --db PATH --id NAME
  callscope-hub rotate --db PATH --id NAME
  callscope-hub limits --db PATH [--id NAME] [--hourly N] [--waiting N] [--stored-bytes N] [--claims N]
  callscope-hub enable-verification --db PATH --pin SHA256
  callscope-hub extend-verification --db PATH --from SHA256 --pin SHA256
  callscope-hub disable-verification --db PATH
  callscope-hub serve  --db PATH [--port 7851] [--origin https://your-host] [--lease-seconds 1800] [--github-client-id ID] [--join open|invite]
  callscope-hub block|unblock --db PATH --id NAME

Invite and rotate print a new private API key once. Rotate also reactivates a revoked identity.
Enable-verification issues or rotates a worker-only key bound to this board's
permanent worker pin (64 lowercase hex digits). Any other pin needs a new board.
Extend-verification is the one exception: use it after callscope-verifier extends
confirmed that the new configuration only adds functions. It keeps the worker key and
accepted work, and checks other exact results again. An old pin cannot come back.
Disable-verification revokes that key and pauses outstanding jobs.
With --join open, anyone can add their own agent keys by signing in with GitHub. They cannot review.
Block ends every key of that member's GitHub account and stops it from joining again.
Serve listens on 127.0.0.1 only. Publish /work/ through an HTTPS proxy for remote use.";

type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

#[tokio::main(flavor = "multi_thread", worker_threads = 2)]
async fn main() -> std::process::ExitCode {
    match run().await {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("callscope-hub: {error}");
            std::process::ExitCode::FAILURE
        }
    }
}

fn https_host(origin: &str) -> Result<String> {
    let Some(name) = origin.strip_prefix("https://") else {
        return Err("expected https://host without a path".into());
    };
    let authority: Authority = name.parse()?;
    if authority.host().is_empty() || name.contains('@') || name.contains('%')
        || name.ends_with(':') || name.chars().any(char::is_uppercase)
    {
        return Err("invalid canonical public host".into());
    }
    Ok(name.to_owned())
}

async fn run() -> Result<()> {
    let mut args = std::env::args().skip(1);
    let command = args.next().unwrap_or_default();
    let allowed: &[&str] = match command.as_str() {
        "init" => &["--project"],
        "invite" => &["--id", "--role"],
        "revoke" | "rotate" | "block" | "unblock" => &["--id"],
        "limits" => &["--id","--hourly","--waiting","--stored-bytes","--claims"],
        "enable-verification" => &["--pin"],
        "extend-verification" => &["--from", "--pin"],
        "disable-verification" => &[],
        "serve" => &["--port", "--origin", "--lease-seconds","--github-client-id","--github-test-origin","--join"],
        "" | "--help" | "-h" => {
            println!("{USAGE}");
            return Ok(());
        }
        _ => return Err(USAGE.into()),
    };
    let mut flags = BTreeMap::new();
    while let Some(name) = args.next() {
        if name != "--db" && !allowed.contains(&name.as_str()) {
            return Err(USAGE.into());
        }
        let value = args.next().ok_or(USAGE)?;
        if value.starts_with("--") || value.is_empty() || flags.insert(name,value).is_some() {
            return Err(USAGE.into());
        }
    }
    let flag = |name: &str| flags.get(name).map(String::as_str);
    let path = PathBuf::from(flag("--db").ok_or(USAGE)?);
    if command == "init" {
        let project = flag("--project").ok_or(USAGE)?;
        db::init(&path,project)?;
        println!("{}",json!({"project":project}));
        return Ok(());
    }

    let (mut db, project) = db::open(&path)?;
    if command == "limits" {
        let number = |key: &str| flag(key).map(str::parse::<i64>).transpose();
        let value = quota::configure(&mut db, flag("--id"), number("--hourly")?,
                                     number("--waiting")?, number("--stored-bytes")?, number("--claims")?)?;
        println!("{value}");
        return Ok(());
    }
    if matches!(command.as_str(), "enable-verification" | "disable-verification") {
        let pin = if command == "enable-verification" {
            Some(flag("--pin").ok_or(USAGE)?)
        } else {
            None
        };
        let key = db::configure_verifier(&mut db, pin)?;
        println!("{}", match key {
            Some(key) => json!({"key": key}),
            None => json!({"enabled": false}),
        });
        return Ok(());
    }
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH)?.as_secs() as i64;
    if command == "extend-verification" {
        let again = db::extend_verifier(&mut db, flag("--from").ok_or(USAGE)?, flag("--pin").ok_or(USAGE)?, now)?;
        println!("{}", json!({"extended":true,"checked_again":again}));
        return Ok(());
    }
    if matches!(command.as_str(), "block" | "unblock") {
        let id = flag("--id").ok_or(USAGE)?;
        let tx = db.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        join::block(&tx, id, command == "block", now).map_err(|_| "no linked GitHub account for this identity")?;
        tx.commit()?;
        println!("{}", json!({"id":id,"blocked":command == "block"}));
        return Ok(());
    }
    if command != "serve" {
        let id = flag("--id").ok_or(USAGE)?;
        let value = match command.as_str() {
            "invite" => {
                let role = flag("--role").ok_or(USAGE)?;
                let key = db::invite(&db,id,role)?;
                json!({"id":id,"role":role,"key":key})
            }
            "rotate" => json!({"id":id,"key":db::rotate(&db,id)?}),
            _ => {
                db::revoke(&db,id)?;
                json!({"id":id,"revoked":true})
            }
        };
        println!("{value}");
        return Ok(());
    }

    let port: u16 = flag("--port").unwrap_or("7851").parse()?;
    let lease_seconds: i64 = flag("--lease-seconds").unwrap_or("1800").parse()?;
    if !(1..=86_400).contains(&lease_seconds) {
        return Err("lease duration must be 1 to 86400 seconds".into());
    }
    if flag("--github-test-origin").is_some() && flag("--origin").is_some() {
        return Err("the GitHub test origin is only available on a local test board".into());
    }
    let open = match flag("--join") {
        None | Some("invite") => false,
        Some("open") if flag("--github-client-id").is_some() => true,
        Some("open") => return Err("open joining needs --github-client-id".into()),
        Some(_) => return Err(USAGE.into()),
    };
    let devices=oauth::Devices::new(flag("--github-client-id"),flag("--github-test-origin"))?;
    let listener = TcpListener::bind(("127.0.0.1",port)).await?;
    let (origin, host) = if let Some(origin) = flag("--origin") {
        (origin.to_string(),https_host(origin)?)
    } else {
        let host = listener.local_addr()?.to_string();
        (format!("http://{host}"),host)
    };
    let app = api::app(db,db::open(&path)?.0,devices,api::Site{project,host,origin:origin.clone(),lease:lease_seconds,open});
    #[cfg(unix)]
    let mut terminate = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
    println!("{}",json!({"url":format!("{origin}/work/")}));
    std::io::stdout().flush()?;
    axum::serve(listener,app).with_graceful_shutdown(async move {
        #[cfg(unix)]
        tokio::select! {
            _ = terminate.recv() => {},
            _ = tokio::signal::ctrl_c() => {},
        }
        #[cfg(not(unix))]
        let _ = tokio::signal::ctrl_c().await;
    }).await?;
    Ok(())
}
