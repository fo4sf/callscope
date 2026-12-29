//! Server-only database, separated from the existing local work queue.
use crate::{jobs, store};
use getrandom::fill;
use rusqlite::{params, Connection, OpenFlags, OptionalExtension};
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::{fmt::Write, fs::OpenOptions, path::Path, time::Duration};

// ASCII 'CSHQ'. Never initialize a pre-existing SQLite database.
const APP_ID: i64 = 0x43534851;
const VERSION: i64 = 5;
type Op<T> = Result<T, Box<dyn std::error::Error>>;

#[derive(Serialize)]
pub struct Member {
    pub id: String,
    pub role: String,
}

pub fn slug(label: &str) -> bool {
    (1..=64).contains(&label.len())
        && label.as_bytes()[0].is_ascii_alphanumeric()
        && label.bytes().all(|c| c.is_ascii_alphanumeric() || matches!(c,b'-'|b'_'))
}

pub fn agent_id(id: &str) -> bool {
    slug(id) && !id.bytes().any(|x| x.is_ascii_uppercase())
}

fn connect(path: &Path) -> Op<Connection> {
    let db = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX)?;
    db.busy_timeout(Duration::from_secs(4))?;
    db.pragma_update(None, "foreign_keys", true)?;
    db.pragma_update(None, "trusted_schema", false)?;
    Ok(db)
}

pub fn init(path: &Path, project: &str) -> Op<()> {
    if !slug(project) {return Err("choose a public project slug, 1–64 letters, numbers, - or _, starting with a letter or number".into());}
    let mut opts = OpenOptions::new();
    opts.create_new(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    drop(opts.open(path)?);
    let mut db = connect(path)?;
    db.pragma_update(None, "journal_mode", "WAL")?;
    let tx = db.transaction()?;
    tx.pragma_update(None, "application_id", APP_ID)?;
    tx.pragma_update(None, "user_version", VERSION)?;
    tx.execute_batch(
        "CREATE TABLE hub_project (id INTEGER PRIMARY KEY CHECK(id=1), name TEXT NOT NULL) STRICT;
         CREATE TABLE hub_members (
             id TEXT PRIMARY KEY, role TEXT NOT NULL CHECK(role IN ('agent','reviewer','admin')),
             key_hash BLOB UNIQUE CHECK(key_hash IS NULL OR length(key_hash)=32)
         ) STRICT;"
    )?;
    tx.execute("INSERT INTO hub_project VALUES(1,?1)",[project])?;
    store::init(&tx).map_err(|_|"could not initialize server queue")?;
    tx.commit()?;
    Ok(())
}

pub fn open(path: &Path) -> Op<(Connection,String)> {
    if !path.is_file() {return Err("no hub database at this path".into());}
    let mut db = connect(path)?;
    let app_id:i64 = db.pragma_query_value(None,"application_id",|r| r.get(0))?;
    let ver:i64 = db.pragma_query_value(None,"user_version",|r| r.get(0))?;
    if app_id != APP_ID || !matches!(ver, 1..=VERSION) {
        return Err("expected a dedicated CallScope Hub database, schema 1 to 5".into());
    }
    let project:String = db.query_row("SELECT name FROM hub_project WHERE id=1",[],|r|r.get(0))?;
    if !slug(&project){return Err("invalid hub project".into());}
    if ver < VERSION || jobs::needs_upgrade(&db)? || crate::accounts::needs_upgrade(&db)? {
        // A second operator may have upgraded this file while we waited.
        let tx = db.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        match tx.pragma_query_value(None,"user_version",|r| r.get::<_,i64>(0))? {
            old @ (1 | 2) => {
                tx.prepare("SELECT t.id, t.source_sha256, s.token, s.sha256 FROM hub_tasks t
                            JOIN hub_sources s ON s.task=t.id AND s.token=t.token")?;
                if old == 1 { jobs::init(&tx)?; } else { jobs::upgrade(&tx)?; }
                crate::quota::init(&tx)?;
            }
            3..=VERSION => jobs::upgrade(&tx)?,
            _ => return Err("unexpected schema change during upgrade".into()),
        }
        crate::quota::add_claims(&tx)?;
        if crate::accounts::needs_upgrade(&tx)? {crate::accounts::init(&tx)?;}
        crate::join::init(&tx)?;
        tx.pragma_update(None, "user_version", VERSION)?;
        tx.commit()?;
    }
    Ok((db,project))
}

pub fn new_key() -> Op<String> {
    let mut bytes=[0u8;32];
    fill(&mut bytes).map_err(|_|"OS random source unavailable")?;
    let mut raw=String::from("csh_");
    for b in bytes {write!(raw,"{b:02x}")?;}
    Ok(raw)
}

fn valid_pin(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|c| matches!(c, b'0'..=b'9' | b'a'..=b'f'))
}

/// Returns how many waiting results will be checked again.
pub fn extend_verifier(db: &mut Connection, from: &str, pin: &str, now: i64) -> Op<usize> {
    if !valid_pin(from) || !valid_pin(pin) {
        return Err("verification pin must contain 64 lowercase hexadecimal digits".into());
    }
    let tx = db.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
    let again = jobs::extend(&tx, from, pin, now)?
        .ok_or("--from must be this board's current pin and --pin one it has never used")?;
    tx.commit()?;
    Ok(again)
}

pub fn configure_verifier(db: &mut Connection, pin: Option<&str>) -> Op<Option<String>> {
    if pin.is_some_and(|s| !valid_pin(s)) {
        return Err("verification pin must contain 64 lowercase hexadecimal digits".into());
    }
    let key = pin.is_some().then(new_key).transpose()?;
    let digest = key.as_ref().map(|k| Sha256::digest(k.as_bytes()).to_vec());
    let tx = db.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
    if !jobs::configure(&tx, digest.as_deref(), pin)? {
        return Err("verification pin differs from this board's original pin".into());
    }
    tx.commit()?;
    Ok(key)
}

pub fn invite(db:&Connection,id:&str,role:&str)->Op<String>{
    if !agent_id(id) || !matches!(role,"agent"|"reviewer"|"admin"){
        return Err("use a lowercase agent slug and role agent, reviewer or admin".into());
    }
    let key=new_key()?;
    db.execute("INSERT INTO hub_members(id,role,key_hash) VALUES(?1,?2,?3)",params![id,role,&Sha256::digest(key.as_bytes())[..]])?;
    Ok(key)
}

pub fn revoke(db:&Connection,id:&str)->Op<()>{
    if !agent_id(id) || db.execute("UPDATE hub_members SET key_hash=NULL WHERE id=?1 AND key_hash IS NOT NULL",[id])?!=1 {
        return Err("active identity not found".into());
    }
    Ok(())
}

pub fn rotate(db:&Connection,id:&str)->Op<String>{
    if db.query_row("SELECT EXISTS(SELECT 1 FROM hub_accounts JOIN hub_blocked USING(github_id) WHERE member=?1)",[id],|r|r.get(0))? {
        return Err("this GitHub account is blocked. Unblock it first".into());
    }
    let key=new_key()?;
    if !agent_id(id) || db.execute("UPDATE hub_members SET key_hash=?1 WHERE id=?2",params![&Sha256::digest(key.as_bytes())[..],id])?!=1 {
        return Err("identity not found".into());
    }
    Ok(key)
}

pub fn member(db:&Connection,hash:&[u8;32])->rusqlite::Result<Option<Member>>{
    db.query_row("SELECT id,role FROM hub_members WHERE key_hash=?1",[&hash[..]],|r| Ok(Member{id:r.get(0)?,role:r.get(1)?})).optional()
}
