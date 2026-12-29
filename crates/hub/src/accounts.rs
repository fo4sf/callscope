//! Invitations authorize membership. A verified, immutable numeric identity
//! groups keys for review, limits and optional credit. Logins are labels only.
use crate::store::Error;
use rusqlite::{params, Connection, OptionalExtension};
use serde_json::{json,Value};

pub fn needs_upgrade(db:&Connection) -> rusqlite::Result<bool> {
    db.query_row("SELECT NOT EXISTS(SELECT 1 FROM sqlite_schema
        WHERE type='table' AND name='hub_profiles')",[],|r|r.get(0))
}

pub fn init(db:&Connection) -> rusqlite::Result<()> {
    db.execute_batch(
        "CREATE TABLE hub_profiles (
            github_id INTEGER PRIMARY KEY CHECK(github_id>0),
            login TEXT NOT NULL CHECK(length(login) BETWEEN 1 AND 39),
            visible INTEGER NOT NULL DEFAULT 0 CHECK(visible IN (0,1))
         ) STRICT;
         CREATE TABLE hub_models (
            token INTEGER PRIMARY KEY CHECK(token>0),
            model TEXT NOT NULL CHECK(length(model) BETWEEN 1 AND 64 AND
                model NOT GLOB '*[^a-z0-9_.+-]*' AND model GLOB '[a-z0-9]*')
         ) STRICT;
         CREATE TRIGGER hub_model_replace BEFORE INSERT ON hub_models
            WHEN EXISTS(SELECT 1 FROM hub_models WHERE token=NEW.token)
            BEGIN SELECT RAISE(ABORT, 'immutable model'); END;
         CREATE TRIGGER hub_model_update BEFORE UPDATE ON hub_models
            BEGIN SELECT RAISE(ABORT, 'immutable model'); END;
         CREATE TRIGGER hub_model_delete BEFORE DELETE ON hub_models
            BEGIN SELECT RAISE(ABORT, 'immutable model'); END;
         CREATE TRIGGER hub_account_update BEFORE UPDATE ON hub_accounts
            BEGIN SELECT RAISE(ABORT, 'immutable identity'); END;
         CREATE TRIGGER hub_account_delete BEFORE DELETE ON hub_accounts
            BEGIN SELECT RAISE(ABORT, 'immutable identity'); END;
         CREATE TRIGGER hub_account_bind BEFORE INSERT ON hub_accounts
            WHEN EXISTS(SELECT 1 FROM hub_accounts WHERE member=NEW.member)
              OR NOT EXISTS(SELECT 1 FROM hub_profiles WHERE github_id=NEW.github_id)
            BEGIN SELECT RAISE(ABORT, 'invalid identity binding'); END;
         CREATE TRIGGER hub_return_identity BEFORE INSERT ON hub_returns
            WHEN NOT EXISTS(SELECT 1 FROM hub_tasks t JOIN hub_accounts a ON a.member=t.owner
                            JOIN hub_accounts r ON r.github_id<>a.github_id
                            WHERE t.id=NEW.task AND t.token=NEW.token AND t.status='submitted'
                            AND t.owner=NEW.author AND r.member=NEW.reviewer)
            BEGIN SELECT RAISE(ABORT, 'independent account required'); END;"
    )?;
    for event in ["INSERT","UPDATE"] {
        db.execute_batch(&format!(
            "CREATE TRIGGER hub_review_{event} BEFORE {event} ON hub_tasks
             WHEN NEW.status='accepted' AND NOT EXISTS(
                SELECT 1 FROM hub_events e JOIN hub_accounts a ON a.member=e.actor
                JOIN hub_accounts r ON r.github_id<>a.github_id
                WHERE e.task=NEW.id AND e.token=NEW.token AND e.kind='submit'
                AND e.actor=NEW.owner AND r.member=NEW.reviewer)
             BEGIN SELECT RAISE(ABORT, 'independent account required'); END;
             CREATE TRIGGER hub_submit_{event} BEFORE {event} ON hub_tasks
             WHEN NEW.status='submitted' AND (
                NOT EXISTS(SELECT 1 FROM hub_accounts WHERE member=NEW.owner) OR
                NOT EXISTS(SELECT 1 FROM hub_models WHERE token=NEW.token))
             BEGIN SELECT RAISE(ABORT, 'linked account and model required'); END;"
        ))?;
    }
    Ok(())
}

pub fn identity(db:&Connection, member:&str) -> rusqlite::Result<Option<i64>> {
    db.query_row("SELECT github_id FROM hub_accounts WHERE member=?1",
                 [member],|r|r.get(0)).optional()
}

/// The same key, or two keys linked to one GitHub account.
pub fn same(db:&Connection, a:&str, b:&str) -> rusqlite::Result<bool> {
    if a==b {return Ok(true);}
    let known=identity(db,a)?;
    Ok(known.is_some() && known==identity(db,b)?)
}

pub fn profile(db:&Connection, member:&str) -> Result<Value,Error> {
    Ok(db.query_row("SELECT login,visible FROM hub_accounts JOIN hub_profiles USING(github_id)
                     WHERE member=?1", [member], |r|Ok(json!({
                       "login":r.get::<_,String>(0)?, "visible":r.get::<_,bool>(1)?
                     }))).optional()?.unwrap_or(Value::Null))
}

// Caller holds the writer lock, revalidates the invitation and supplies only
// identity data obtained from GitHub. Never accept a user-supplied account ID.
pub fn link(db:&Connection, member:&str, id:i64, login:&str, visible:bool) -> Result<(),Error> {
    if id<=0 || !(1..=39).contains(&login.len())
        || !login.bytes().all(|b| b.is_ascii_alphanumeric() || b==b'-') {
        return Err(Error::Invalid("invalid GitHub identity"));
    }
    if db.query_row("SELECT EXISTS(SELECT 1 FROM hub_blocked WHERE github_id=?1)",[id],|r|r.get(0))? {
        return Err(Error::Conflict("This GitHub account cannot join this board."));
    }
    let prior=identity(db,member)?;
    if prior.is_some_and(|old|old!=id) {
        return Err(Error::Conflict("This invitation is already linked to another account."));
    }
    db.execute("INSERT INTO hub_profiles(github_id,login,visible) VALUES(?1,?2,?3)
                ON CONFLICT(github_id) DO UPDATE SET login=excluded.login,visible=excluded.visible",
               params![id,login,visible])?;
    if prior.is_none() {
        db.execute("INSERT INTO hub_accounts(member,github_id) VALUES(?1,?2)",params![member,id])?;
    }
    Ok(())
}

pub fn public(db:&Connection) -> Result<Value,Error> {
    let (total,bytes):(i64,i64)=db.query_row(
        "SELECT count(*),coalesce(sum(bytes),0) FROM hub_tasks",[],|r|Ok((r.get(0)?,r.get(1)?)))?;
    // The inventory is public. Exclude non-consenting authors even from
    // aggregate accepted counts. Legacy rows have no self-reported model.
    let mut accounts=Vec::new();
    let mut models=Vec::new();
    let mut accepted=0;
    let mut accepted_bytes=0;
    let mut stmt=db.prepare(
        "WITH visible AS (
            SELECT a.github_id,p.login,m.model,t.bytes FROM hub_tasks t
            JOIN hub_accounts a ON a.member=t.owner JOIN hub_profiles p USING(github_id)
            LEFT JOIN hub_models m ON m.token=t.token
            WHERE p.visible AND t.status='accepted'
         )
         SELECT 0 AS kind,login AS label,count(*) AS functions,sum(bytes) AS size
         FROM visible GROUP BY github_id,login
         UNION ALL
         SELECT 1,model,count(*),sum(bytes) FROM visible WHERE model IS NOT NULL GROUP BY model
         ORDER BY kind,size DESC,label")?;
    let mut rows=stmt.query([])?;
    while let Some(row)=rows.next()? {
        let (name,n,size):(String,i64,i64)=(row.get(1)?,row.get(2)?,row.get(3)?);
        if row.get::<_,bool>(0)? {
            models.push(json!({"model":name,"functions":n,"bytes":size,"self_reported":true}));
        } else {
            accounts.push(json!({"login":name,"functions":n,"bytes":size}));
            accepted+=n;
            accepted_bytes+=size;
        }
    }
    Ok(json!({"counts":{"total":total,"bytes":bytes,"accepted":accepted,"accepted_bytes":accepted_bytes},
              "accounts":accounts,"models":models}))
}

#[cfg(test)]
pub fn seed(db:&Connection) {
    db.execute_batch("CREATE TABLE IF NOT EXISTS hub_members(id TEXT PRIMARY KEY,role TEXT)").unwrap();
    for (i,name) in ["alice","bob","peer","sam","worker","alex"].iter().enumerate() {
        db.execute("INSERT OR IGNORE INTO hub_members(id,role) VALUES(?1,'agent')",[name]).unwrap();
        link(db,name,(i+1) as i64,name,true).unwrap();
    }
}

#[cfg(test)]
pub fn remove_for_legacy_fixture(db:&Connection) {
    db.execute_batch("DROP TRIGGER hub_review_INSERT;
                      DROP TRIGGER hub_review_UPDATE;
                      DROP TRIGGER hub_submit_INSERT;
                      DROP TRIGGER hub_submit_UPDATE;
                      DROP TRIGGER hub_account_update;
                      DROP TRIGGER hub_account_delete;
                      DROP TRIGGER hub_account_bind;
                      DROP TRIGGER hub_return_identity;
                      DELETE FROM hub_accounts;
                      DROP TABLE hub_profiles;
                      DROP TABLE hub_models;").unwrap();
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::{self,Action::*};

    #[test]
    fn sqlite_rejects_alias_review_and_missing_accounts_independently_of_http() {
        let mut db=Connection::open_in_memory().unwrap();
        db.execute_batch("CREATE TABLE hub_members(id TEXT PRIMARY KEY);
                          INSERT INTO hub_members VALUES('a'),('alias'),('reviewer'),('unlinked');").unwrap();
        store::init(&db).unwrap();
        store::import(&mut db,&[("job".into(),12)],1).unwrap();
        link(&db,"a",102,"demo",false).unwrap();
        link(&db,"alias",102,"demo",false).unwrap();
        link(&db,"reviewer",103,"independent",false).unwrap();
        assert!(link(&db,"alias",104,"demo",true).is_err());
        assert!(db.execute("UPDATE hub_accounts SET github_id=103 WHERE member='alias'",[]).is_err());
        assert!(db.execute("INSERT OR REPLACE INTO hub_accounts VALUES('alias',103)",[]).is_err());
        let claim=store::act(&mut db,"a",false,Next,2,60).unwrap().unwrap();
        let token=claim["token"].as_i64().unwrap();
        store::act(&mut db,"a",false,Submit("job",token,"sample",None,"none"),3,60).unwrap();
        for reviewer in ["alias","unlinked"] {
            assert!(db.execute("UPDATE hub_tasks SET status='accepted',reviewer=?1",[reviewer]).is_err());
            assert!(db.execute("INSERT INTO hub_returns VALUES(?1,'job','a',?2,4,'revise')",
                               params![token,reviewer]).is_err());
        }
        assert!(db.execute("UPDATE hub_tasks SET status='accepted',owner='unlinked',
                            reviewer='reviewer'",[]).is_err());
        store::act(&mut db,"reviewer",true,Accept("job",token),4,60).unwrap();
        assert_eq!(public(&db).unwrap()["counts"]["accepted"],0);
        assert!(db.execute("UPDATE hub_models SET model='replacement'",[]).is_err());
        assert!(db.execute("INSERT OR REPLACE INTO hub_models VALUES(?1,'replacement')",[token]).is_err());
    }
}
