//! Optional self-service membership. A verified GitHub account can add its own
//! browser and agent keys. These keys never carry a review or admin role.
use crate::{accounts, db, store::{self, Error}};
use rusqlite::{params, Connection, OptionalExtension};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

const MAX_AGENTS: i64 = 10;
const MAX_BROWSERS: i64 = 5;
const MAX_ROWS: i64 = 40;
const MAX_TEXT: usize = 65_536;

pub fn init(db: &Connection) -> rusqlite::Result<()> {
    db.execute_batch(
        "CREATE TABLE IF NOT EXISTS hub_agents (
            member TEXT PRIMARY KEY REFERENCES hub_members(id),
            browser INTEGER NOT NULL CHECK(browser IN (0,1)),
            joined_at INTEGER NOT NULL
         ) STRICT;
         CREATE TABLE IF NOT EXISTS hub_blocked (github_id INTEGER PRIMARY KEY CHECK(github_id>0)) STRICT;
         CREATE TABLE IF NOT EXISTS hub_briefs (
            task TEXT PRIMARY KEY REFERENCES hub_tasks(id),
            brief TEXT NOT NULL CHECK(length(CAST(brief AS BLOB)) BETWEEN 1 AND 65536),
            starter TEXT NOT NULL CHECK(length(CAST(starter AS BLOB))<=65536)
         ) STRICT;"
    )
}

fn failed(_: Box<dyn std::error::Error>) -> Error {
    Error::Conflict("Could not create a key. Try again.")
}

/// Runs in the caller's write transaction, with identity data obtained from GitHub only.
pub fn redeem(tx: &Connection, name: Option<&str>, browser: bool, github: i64, login: &str,
              visible: Option<bool>, now: i64) -> Result<(String, String), Error> {
    let name = if browser { "web" } else { name.unwrap_or("agent") };
    if !db::agent_id(name) || name.len() > 24 || (!browser && name == "web") {
        return Err(Error::Invalid("Use an agent name of 1-24 lowercase letters, digits, - or _."));
    }
    if tx.query_row("SELECT EXISTS(SELECT 1 FROM hub_blocked WHERE github_id=?1)", [github], |r| r.get(0))? {
        return Err(Error::Conflict("This GitHub account cannot join this board."));
    }
    let count = |active: bool| tx.query_row(
        "SELECT count(*) FROM hub_agents j JOIN hub_accounts a USING(member) JOIN hub_members m ON m.id=j.member
         WHERE a.github_id=?1 AND j.browser=?2 AND (m.key_hash IS NOT NULL OR NOT ?3)",
        params![github, browser, active], |r| r.get::<_, i64>(0));
    if !browser && count(true)? >= MAX_AGENTS {
        return Err(Error::Conflict("This account already has 10 agents. Remove one on the work page first."));
    }
    // Reuse a signed-out row, or the oldest browser session, once an account has many.
    let reuse: Option<String> = if count(false)? >= if browser { MAX_BROWSERS } else { MAX_ROWS } {
        tx.query_row(
            "SELECT j.member FROM hub_agents j JOIN hub_accounts a USING(member) JOIN hub_members m ON m.id=j.member
             WHERE a.github_id=?1 AND j.browser=?2 AND (?2 OR m.key_hash IS NULL)
             ORDER BY m.key_hash IS NOT NULL, j.joined_at, j.member LIMIT 1",
            params![github, browser], |r| r.get(0)).optional()?
    } else { None };
    let key = db::new_key().map_err(failed)?;
    let digest = Sha256::digest(key.as_bytes()).to_vec();
    let member = match reuse {
        Some(member) => {
            tx.execute("UPDATE hub_members SET key_hash=?2 WHERE id=?1", params![member, digest])?;
            tx.execute("UPDATE hub_agents SET joined_at=?2 WHERE member=?1", params![member, now])?;
            member
        }
        None => {
            let member = format!("{name}-{}", &db::new_key().map_err(failed)?[4..12]);
            tx.execute("INSERT INTO hub_members(id,role,key_hash) VALUES(?1,'agent',?2)", params![member, digest])?;
            tx.execute("INSERT INTO hub_agents VALUES(?1,?2,?3)", params![member, browser, now])?;
            member
        }
    };
    // Adding an agent never changes the account's public credit choice.
    let previous: Option<bool> = tx.query_row(
        "SELECT visible FROM hub_profiles WHERE github_id=?1", [github], |r| r.get(0)).optional()?;
    let visible = visible.filter(|_| browser).or(previous).unwrap_or(false);
    accounts::link(tx, &member, github, login, visible)?;
    Ok((member, key))
}

/// Every key of the viewer's account that works or has work on the board.
pub fn agents(db: &Connection, viewer: &str, now: i64) -> rusqlite::Result<Value> {
    let mut stmt = db.prepare(
        "SELECT m.id, j.browser, m.key_hash IS NOT NULL,
                count(*) FILTER(WHERE t.status='claimed' AND t.expires_at>?2),
                count(*) FILTER(WHERE t.status='submitted'), count(*) FILTER(WHERE t.status='accepted')
         FROM hub_accounts a JOIN hub_members m ON m.id=a.member
         LEFT JOIN hub_agents j ON j.member=m.id LEFT JOIN hub_tasks t ON t.owner=m.id
         WHERE a.github_id=(SELECT github_id FROM hub_accounts WHERE member=?1)
         GROUP BY m.id HAVING m.key_hash IS NOT NULL OR count(t.id)>0 ORDER BY coalesce(j.joined_at,0), m.id")?;
    let rows = stmt.query_map(params![viewer, now], |r| {
        let browser: Option<bool> = r.get(1)?;
        Ok(json!({"id":r.get::<_, String>(0)?, "browser":browser==Some(true), "joined":browser.is_some(),
                  "active":r.get::<_, bool>(2)?, "claimed":r.get::<_, i64>(3)?,
                  "submitted":r.get::<_, i64>(4)?, "accepted":r.get::<_, i64>(5)?}))
    })?.collect::<rusqlite::Result<Vec<_>>>()?;
    Ok(json!(rows))
}

/// End one self-service key of the same account and free its live claims.
pub fn remove(tx: &Connection, actor: &str, target: &str, now: i64) -> Result<(), Error> {
    if !accounts::same(tx, actor, target)? || tx.execute(
        "UPDATE hub_members SET key_hash=NULL WHERE id=?1 AND key_hash IS NOT NULL
         AND id IN (SELECT member FROM hub_agents)", [target])? != 1 {
        return Err(Error::Missing);
    }
    store::release_all(tx, target, actor, now)
}

/// Operator control. A blocked account loses all of its keys and cannot rejoin.
pub fn block(tx: &Connection, member: &str, blocked: bool, now: i64) -> Result<(), Error> {
    let github = accounts::identity(tx, member)?.ok_or(Error::Missing)?;
    if !blocked {
        tx.execute("DELETE FROM hub_blocked WHERE github_id=?1", [github])?;
        return Ok(());
    }
    tx.execute("INSERT OR IGNORE INTO hub_blocked VALUES(?1)", [github])?;
    let members = tx.prepare("SELECT member FROM hub_accounts WHERE github_id=?1")?
        .query_map([github], |r| r.get::<_, String>(0))?.collect::<rusqlite::Result<Vec<_>>>()?;
    for id in members {
        tx.execute("UPDATE hub_members SET key_hash=NULL WHERE id=?1", [&id])?;
        store::release_all(tx, &id, "operator", now)?;
    }
    Ok(())
}

pub fn set_briefs(tx: &Connection, rows: &[(String, String, String)]) -> Result<usize, Error> {
    if rows.is_empty() || rows.len() > 500 { return Err(Error::Invalid("Expected 1 to 500 briefs.")); }
    for (id, brief, starter) in rows {
        if brief.trim().is_empty() || brief.len() > MAX_TEXT || starter.len() > MAX_TEXT
            || (brief.chars().chain(starter.chars())).any(|c| c.is_control() && !matches!(c, '\t' | '\n' | '\r')) {
            return Err(Error::Invalid("Expected plain-text briefs up to 64 KiB."));
        }
        if !tx.query_row("SELECT EXISTS(SELECT 1 FROM hub_tasks WHERE id=?1)", [id], |r| r.get(0))? {
            return Err(Error::Missing);
        }
        tx.execute("INSERT INTO hub_briefs VALUES(?1,?2,?3)
                    ON CONFLICT(task) DO UPDATE SET brief=excluded.brief,starter=excluded.starter",
                   params![id, brief, starter])?;
    }
    Ok(rows.len())
}

/// Only the account holding this exact assignment, or a reviewer, can read its brief.
pub fn brief(db: &Connection, actor: &str, review: bool, id: &str, token: i64, now: i64) -> Result<Value, Error> {
    let (owner, brief, starter): (String, String, String) = db.query_row(
        "SELECT t.owner,b.brief,b.starter FROM hub_tasks t JOIN hub_briefs b ON b.task=t.id
         WHERE t.id=?1 AND t.token=?2 AND t.owner IS NOT NULL AND (t.expires_at IS NULL OR t.expires_at>?3)",
        params![id, token, now], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?))).optional()?.ok_or(Error::Missing)?;
    if !review && !accounts::same(db, actor, &owner)? { return Err(Error::Missing); }
    Ok(json!({"id":id, "token":token, "brief":brief, "starter":starter}))
}
