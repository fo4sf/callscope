//! Admission limits are checked under the submission writer lock. Historical
//! source sizes and events count even after release, review or key rotation.
use crate::store::Error;
use rusqlite::{params, Connection, TransactionBehavior};
use serde_json::{json, Value};

pub fn init(db: &Connection) -> rusqlite::Result<()> {
    db.execute_batch(
        "CREATE TABLE IF NOT EXISTS hub_accounts (
            member TEXT PRIMARY KEY REFERENCES hub_members(id),
            github_id INTEGER NOT NULL CHECK(github_id>0)
         ) STRICT;
         CREATE INDEX IF NOT EXISTS hub_account_group ON hub_accounts(github_id);
         CREATE TABLE IF NOT EXISTS hub_limits (
            owner TEXT PRIMARY KEY,
            hourly INTEGER CHECK(hourly>0),
            waiting INTEGER CHECK(waiting>0),
            stored_bytes INTEGER CHECK(stored_bytes>0)
         ) STRICT;
         INSERT OR IGNORE INTO hub_limits(owner,hourly,waiting,stored_bytes) VALUES('*',120,500,67108864);
         CREATE INDEX IF NOT EXISTS hub_submission_rate ON hub_events(actor,at) WHERE kind='submit';
         CREATE INDEX IF NOT EXISTS hub_waiting ON hub_tasks(owner) WHERE status='submitted';
         CREATE INDEX IF NOT EXISTS hub_stored ON hub_sources(author,length(CAST(body AS BLOB)));
         CREATE TABLE IF NOT EXISTS hub_returns (
            token INTEGER PRIMARY KEY CHECK(token>0),
            task TEXT NOT NULL REFERENCES hub_tasks(id),
            author TEXT NOT NULL,
            reviewer TEXT NOT NULL,
            at INTEGER NOT NULL,
            reason TEXT NOT NULL CHECK(length(reason) BETWEEN 1 AND 1000)
         ) STRICT;
         CREATE INDEX IF NOT EXISTS hub_return_author ON hub_returns(author,at);
         CREATE TRIGGER IF NOT EXISTS hub_return_update BEFORE UPDATE ON hub_returns
            BEGIN SELECT RAISE(ABORT, 'immutable return'); END;
         CREATE TRIGGER IF NOT EXISTS hub_return_delete BEFORE DELETE ON hub_returns
            BEGIN SELECT RAISE(ABORT, 'immutable return'); END;"
    )?;
    add_claims(db)
}

/// Schema 4 replaces the one-claim index with a limit shared by an account's keys.
pub fn add_claims(db: &Connection) -> rusqlite::Result<()> {
    if !db.query_row("SELECT EXISTS(SELECT 1 FROM pragma_table_info('hub_limits') WHERE name='claims')",
                     [], |r| r.get::<_, bool>(0))? {
        db.execute_batch("ALTER TABLE hub_limits ADD COLUMN claims INTEGER CHECK(claims>0);
                          UPDATE hub_limits SET claims=5 WHERE owner='*';")?;
    }
    db.execute_batch("DROP INDEX IF EXISTS hub_active_owner;
                      CREATE INDEX IF NOT EXISTS hub_claims ON hub_tasks(owner) WHERE status='claimed';")
}

pub fn owner(db:&Connection, member:&str) -> rusqlite::Result<String> {
    db.query_row(
        "SELECT coalesce((SELECT 'g:'||github_id FROM hub_accounts WHERE member=?1),'m:'||?1)",
        [member], |r|r.get(0))
}

fn limits(db:&Connection, owner:&str) -> rusqlite::Result<(i64,i64,i64,i64)> {
    db.query_row(
        "SELECT coalesce(o.hourly,d.hourly), coalesce(o.waiting,d.waiting),
                coalesce(o.stored_bytes,d.stored_bytes), coalesce(o.claims,d.claims)
         FROM hub_limits d LEFT JOIN hub_limits o ON o.owner=?1 WHERE d.owner='*'",
        [owner], |r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?)))
}

/// Live claims across every key of the account, and how many it may hold.
pub fn claims(db:&Connection, actor:&str, now:i64) -> rusqlite::Result<(i64,i64)> {
    let limit=limits(db,&owner(db,actor)?)?.3;
    let held=db.query_row(
        "SELECT count(*) FROM hub_tasks WHERE status='claimed' AND expires_at>?2 AND owner IN (
            SELECT ?1 UNION SELECT member FROM hub_accounts
            WHERE github_id=(SELECT github_id FROM hub_accounts WHERE member=?1))",
        params![actor,now], |r|r.get(0))?;
    Ok((held,limit))
}

/// Allow as many new claims per hour as submissions, plus one full set of claims.
pub fn claim_rate(db:&Connection, actor:&str, now:i64) -> Result<(), Error> {
    let (hourly,_,_,held)=limits(db,&owner(db,actor)?)?;
    let recent:i64=db.query_row(
        "SELECT count(*) FROM hub_events WHERE kind='claim' AND at>?2 AND actor IN (
            SELECT ?1 UNION SELECT member FROM hub_accounts
            WHERE github_id=(SELECT github_id FROM hub_accounts WHERE member=?1))",
        params![actor,now-3600], |r|r.get(0))?;
    if recent>=hourly+held { return Err(Error::Quota("Hourly claim limit reached.")); }
    Ok(())
}

pub fn configure(db:&mut Connection, member:Option<&str>, hourly:Option<i64>,
                 waiting:Option<i64>, stored:Option<i64>, claims:Option<i64>) -> Result<Value, Box<dyn std::error::Error>> {
    if [hourly,waiting,stored,claims].into_iter().flatten().any(|n| n<1) {
        return Err("limits must be positive integers".into());
    }
    let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let key = if let Some(id)=member {
        if !crate::db::agent_id(id) || !tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM hub_members WHERE id=?1)",[id],|r|r.get::<_,bool>(0))? {
            return Err("unknown member".into());
        }
        owner(&tx,id)?
    } else { "*".into() };
    if hourly.is_some() || waiting.is_some() || stored.is_some() || claims.is_some() {
        tx.execute(
            "INSERT INTO hub_limits(owner,hourly,waiting,stored_bytes,claims) VALUES(?1,?2,?3,?4,?5)
             ON CONFLICT(owner) DO UPDATE SET hourly=coalesce(?2,hourly),
             waiting=coalesce(?3,waiting),stored_bytes=coalesce(?4,stored_bytes),
             claims=coalesce(?5,claims)",
            params![key,hourly,waiting,stored,claims])?;
    }
    let (hourly,waiting,stored,claims)=limits(&tx,&key)?;
    tx.commit()?;
    Ok(json!({"id":member,"hourly":hourly,"waiting":waiting,"stored_bytes":stored,"claims":claims}))
}

pub fn check(db:&Connection, actor:&str, now:i64, bytes:usize) -> Result<(), Error> {
    let (hourly,waiting,stored,_)=limits(db,&owner(db,actor)?)?;
    // Count every identity of the account, even if an old key has been revoked.
    // Waiting includes all submitted tasks regardless of the checker state.
    let (rate,pending,used):(i64,i64,i64)=db.query_row(
        "WITH members(id) AS (
            SELECT ?1 UNION SELECT member FROM hub_accounts
            WHERE github_id=(SELECT github_id FROM hub_accounts WHERE member=?1)
         )
         SELECT (SELECT count(*) FROM hub_events
                 WHERE kind='submit' AND actor IN members AND at>?2),
                (SELECT count(*) FROM hub_tasks
                 WHERE status='submitted' AND owner IN members),
                (SELECT coalesce(sum(length(CAST(body AS BLOB))),0)
                 FROM hub_sources WHERE author IN members)",
        params![actor,now-3600], |r|Ok((r.get(0)?,r.get(1)?,r.get(2)?)))?;
    if rate>=hourly { return Err(Error::Quota("Hourly submission limit reached.")); }
    if pending>=waiting { return Err(Error::Quota("Waiting submission limit reached.")); }
    if bytes as i64 > stored-used { return Err(Error::Quota("Lifetime stored source byte limit reached.")); }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::{self, Action::*};

    #[test]
    fn two_keys_share_rolling_limits_and_old_immutable_sources_after_linking() {
        let mut db = Connection::open_in_memory().unwrap();
        db.execute_batch("CREATE TABLE hub_members(id TEXT PRIMARY KEY);
                          INSERT INTO hub_members VALUES('alice'),('other-key'),('bob');").unwrap();
        store::init(&db).unwrap();
        store::import(&mut db, &[("one".into(),7), ("two".into(),8)], 1).unwrap();
        crate::accounts::link(&db,"alice",11,"alpha",false).unwrap();
        let task = store::act(&mut db,"alice",false,Next,2,60).unwrap().unwrap();
        let token = task["token"].as_i64().unwrap();
        store::act(&mut db,"alice",false,Submit("one",token,"r",Some("π"),"none"),3,60).unwrap();
        crate::accounts::link(&db,"other-key",11,"alpha",false).unwrap();
        crate::accounts::link(&db,"bob",12,"bravo",false).unwrap();
        configure(&mut db,None,Some(1),Some(1),Some(2),None).unwrap();
        assert!(matches!(check(&db,"other-key",3602,1),Err(Error::Quota(r)) if r.starts_with("Hourly")));
        assert!(matches!(check(&db,"other-key",3603,1),Err(Error::Quota(r)) if r.starts_with("Waiting")));
        let next = store::act(&mut db,"other-key",false,Next,3603,60).unwrap().unwrap();
        let new_token = next["token"].as_i64().unwrap();
        let submit = Submit("two",new_token,"r2",Some("z"),"none");
        assert!(matches!(store::act(&mut db,"other-key",false,submit,3603,60),Err(Error::Quota(_))));
        store::act(&mut db,"bob",true,Return("one",token,"Please revise"),3604,60).unwrap();
        assert!(matches!(check(&db,"other-key",3604,1),Err(Error::Quota(r)) if r.starts_with("Lifetime")));
        assert!(check(&db,"bob",3604,2).is_ok());
        configure(&mut db,Some("alice"),None,None,Some(3),None).unwrap();
        store::act(&mut db,"other-key",false,submit,3605,60).unwrap();
        assert!(matches!(check(&db,"bob",3606,3),Err(Error::Quota(_))));
        assert!(configure(&mut db,Some("unknown"),Some(1),None,None,None).is_err());
        assert!(configure(&mut db,None,None,Some(0),None,None).is_err());
    }

    #[test]
    fn keys_of_one_account_share_a_claim_limit_and_expired_claims_free_a_place() {
        let mut db = Connection::open_in_memory().unwrap();
        db.execute_batch("CREATE TABLE hub_members(id TEXT PRIMARY KEY);
                          INSERT INTO hub_members VALUES('alice'),('other-key'),('bob');").unwrap();
        store::init(&db).unwrap();
        let rows:Vec<_> = (0..8).map(|n|(format!("f{n}"),1)).collect();
        store::import(&mut db,&rows,1).unwrap();
        crate::accounts::link(&db,"alice",11,"alpha",false).unwrap();
        crate::accounts::link(&db,"other-key",11,"alpha",false).unwrap();
        assert_eq!(claims(&db,"alice",2).unwrap(),(0,5));
        configure(&mut db,None,None,None,None,Some(2)).unwrap();
        store::act(&mut db,"alice",false,Another,2,10).unwrap().unwrap();
        store::act(&mut db,"other-key",false,Another,4,10).unwrap().unwrap();
        for member in ["alice","other-key"] {
            assert_eq!(claims(&db,member,5).unwrap(),(2,2));
            assert!(matches!(store::act(&mut db,member,false,Another,5,10),Err(Error::Conflict(r)) if r.contains("limit")));
        }
        // Another person has their own allowance. An override applies to the account.
        store::act(&mut db,"bob",false,Another,5,10).unwrap().unwrap();
        configure(&mut db,Some("alice"),None,None,None,Some(3)).unwrap();
        store::act(&mut db,"other-key",false,Another,6,10).unwrap().unwrap();
        assert_eq!(claims(&db,"bob",6).unwrap(),(1,2));
        assert!(store::act(&mut db,"alice",false,Another,11,10).is_err());
        assert_eq!(claims(&db,"alice",12).unwrap(),(2,3));
        store::act(&mut db,"alice",false,Another,12,10).unwrap().unwrap();
        assert!(configure(&mut db,None,None,None,None,Some(0)).is_err());
        // Claiming and releasing in a loop runs out too.
        configure(&mut db,None,Some(1),None,None,None).unwrap();
        for now in [20,21,22] {
            let t=store::act(&mut db,"bob",false,Another,5000+now,10).unwrap().unwrap();
            store::act(&mut db,"bob",false,Release(t["id"].as_str().unwrap(),t["token"].as_i64().unwrap()),5000+now,10).unwrap();
        }
        assert!(matches!(store::act(&mut db,"bob",false,Another,5023,10),Err(Error::Quota(r)) if r.contains("claim")));
    }
}
