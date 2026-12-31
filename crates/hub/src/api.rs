//! Authenticated mutations only. Visitor and member responses are never cacheable.
use crate::{accounts, db, jobs, join, oauth, quota, slots::{Busy, Permit, Slots}, store};
use axum::{
    body::{Bytes, to_bytes},
    extract::{Path, Request, State},
    http::{header, HeaderMap, HeaderValue, StatusCode},
    middleware::{self, Next},
    response::{Html, IntoResponse, Redirect, Response},
    routing::{get, post},
    Json, Router,
};
use rusqlite::Connection;
use serde::{de::DeserializeOwned, Deserialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};
use std::sync::atomic::{AtomicU64,Ordering};
use tokio::sync::{Semaphore, Mutex as AsyncMutex};
use tokio::time::{timeout, Duration};

struct Server {
    db: Mutex<Connection>,
    oauth: oauth::Devices,
    signins: Arc<Slots>,
    joins: Option<Arc<Slots>>,
    capacity: Arc<Semaphore>,
    auth_db: Mutex<Connection>,
    lookups: Arc<Semaphore>,
    uploads: Arc<Slots>,
    generation: AtomicU64,
    public: AsyncMutex<Option<(u64,i64,Value)>>,
    project: String,
    lease: i64,
    host: String,
    origin: String,
}
type Shared = Arc<Server>;

/// How this board is served. `open` lets visitors join with their GitHub account.
pub struct Site { pub project: String, pub host: String, pub origin: String, pub lease: i64, pub open: bool }

pub fn app(db: Connection, auth_db: Connection, oauth: oauth::Devices, site: Site) -> Router {
    let Site { project, host, origin, lease, open } = site;
    let state = Arc::new(Server {
        db: Mutex::new(db),
        oauth,
        signins: Slots::new(4, 1),
        joins: open.then(||Slots::new(8, 2)),
        auth_db: Mutex::new(auth_db),
        lookups: Arc::new(Semaphore::new(4)),
        uploads: Slots::new(8, 2),
        generation: AtomicU64::new(0),
        public: AsyncMutex::new(None),
        capacity: Arc::new(Semaphore::new(24)),
        project, lease, host, origin,
    });
    Router::new()
        .route("/",get(||async { Redirect::temporary("/work/") }))
        .route("/work",get(||async { Redirect::permanent("/work/") }))
        .route("/work/",get(||async { Html(include_str!("../web/index.html")) }))
        .route("/work/app.js",get(||async {
            ([(header::CONTENT_TYPE,"text/javascript; charset=utf-8")],include_str!("../web/app.js"))
        }))
        .route("/work/agent.txt",get(|State(state):State<Shared>| async move {
            if state.joins.is_none() {return StatusCode::NOT_FOUND.into_response();}
            ([(header::CONTENT_TYPE,"text/plain; charset=utf-8")],
             include_str!("../web/agent.txt").replace("{BASE}",&format!("{}/work/api/",state.origin))).into_response()
        }))
        .route("/work/style.css",get(||async {
            ([(header::CONTENT_TYPE,"text/css; charset=utf-8")],include_str!("../web/style.css"))
        }))
        .route("/work/mark.svg",get(||async {
            ([(header::CONTENT_TYPE,"image/svg+xml")],include_str!("../../../docs/mark.svg"))
        }))
        .route("/work/api/board",get(board))
        .route("/work/api/{action}",post(change))
        .layer(middleware::from_fn_with_state(state.clone(),guard))
        .with_state(state)
}

struct Failure(StatusCode, &'static str);
type Output = Result<Json<Value>,Failure>;
const LOGIN: Failure = Failure(StatusCode::UNAUTHORIZED,"Use a valid invitation key.");
const DENIED: Failure = Failure(StatusCode::FORBIDDEN,"This action requires a different role.");
const DATABASE: Failure = Failure(StatusCode::SERVICE_UNAVAILABLE,"Queue unavailable. Retry shortly.");
const INVALID: Failure = Failure(StatusCode::BAD_REQUEST,"Expected only the documented fields and types.");

impl IntoResponse for Failure {
    fn into_response(self) -> Response {
        (self.0,Json(json!({"error":self.1}))).into_response()
    }
}

impl From<Busy> for Failure {
    fn from(e: Busy) -> Self {
        match e {
            Busy::Member => Self(StatusCode::TOO_MANY_REQUESTS, "Too many concurrent requests for this account. Retry shortly."),
            Busy::Global => DATABASE,
        }
    }
}

impl From<store::Error> for Failure {
    fn from(e: store::Error) -> Self {
        match e {
            store::Error::Quota(reason) => Self(StatusCode::TOO_MANY_REQUESTS,reason),
            store::Error::WrongPin => Self(StatusCode::FORBIDDEN,"Verifier does not match this board."),
            store::Error::Conflict(reason) => Self(StatusCode::CONFLICT,reason),
            store::Error::Invalid(reason) => Self(StatusCode::BAD_REQUEST,reason),
            store::Error::Missing => Self(StatusCode::NOT_FOUND,"Unknown function."),
            store::Error::Sql(e) => {
                eprintln!("hub: database error {:?}", e.sqlite_error_code());
                DATABASE
            }
        }
    }
}

async fn guard(State(state):State<Shared>, req:Request, next:Next) -> Response {
    let headers = req.headers();
    let upload = req.method() != "GET" || headers.contains_key(header::TRANSFER_ENCODING)
        || headers.get(header::CONTENT_LENGTH).is_some_and(|v|v!="0");
    let same = headers.get(header::HOST).is_some_and(|v| v.as_bytes()==state.host.as_bytes())
        && headers.get_all(header::ORIGIN).iter().all(|v| v.as_bytes()==state.origin.as_bytes())
        && !headers.get("sec-fetch-site").is_some_and(|v| v=="cross-site" && req.method()!="GET");
    let mut res = if !same {
        Failure(StatusCode::FORBIDDEN,"Use the configured board origin.").into_response()
    } else if req.uri().query().is_some() {
        Failure(StatusCode::BAD_REQUEST,"Query parameters are not supported.").into_response()
    } else {
        next.run(req).await
    };
    // Never drain or reuse a connection after refusing an upload.
    if upload && (res.status().is_client_error() || res.status().is_server_error()) {
        res.headers_mut().insert(header::CONNECTION, HeaderValue::from_static("close"));
    }
    let h = res.headers_mut();
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static("private, no-store"));
    h.insert(header::X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff"));
    h.insert(header::REFERRER_POLICY, HeaderValue::from_static("no-referrer"));
    h.insert(header::CONTENT_SECURITY_POLICY, HeaderValue::from_static(
        "default-src 'none'; style-src 'self'; script-src 'self'; img-src 'self'; connect-src 'self'; base-uri 'none'; frame-ancestors 'none'; form-action 'none'"
    ));
    res
}

fn auth(headers:&HeaderMap) -> Result<Option<[u8;32]>,Failure> {
    let mut values = headers.get_all(header::AUTHORIZATION).iter();
    let Some(value) = values.next() else {return Ok(None)};
    let token = value.to_str().ok().and_then(|s| s.strip_prefix("Bearer ")).ok_or(LOGIN)?;
    if values.next().is_some() || token.len()!=68 || !token.starts_with("csh_")
        || !token[4..].bytes().all(|c| c.is_ascii_hexdigit())
    {
        return Err(LOGIN);
    }
    Ok(Some(Sha256::digest(token.as_bytes()).into()))
}

fn verification_action(op:&str) -> bool {
    matches!(op,"verify-next"|"verify-finish"|"verify-handback"|"verify-renew"|"verify-status"|"verify-release")
}

// A separate, bounded read connection checks credentials before consuming
// upload or member slots. Recheck under dispatch after any slow request body.
async fn preflight(state:Shared, hash:[u8;32], worker:bool) -> Result<Option<String>,Failure> {
    let permit = timeout(Duration::from_secs(2),state.lookups.clone().acquire_owned()).await
        .map_err(|_|DATABASE)?.map_err(|_|DATABASE)?;
    tokio::task::spawn_blocking(move || {
        let _permit=permit;
        let db=state.auth_db.lock().map_err(|_|DATABASE)?;
        if worker && jobs::authorized(&db,&hash).map_err(|_|DATABASE)? {return Ok(None);}
        let member=db::member(&db,&hash).map_err(|_|DATABASE)?.ok_or(LOGIN)?;
        if worker {return Err(DENIED);}
        quota::owner(&db,&member.id).map(Some).map_err(|_|DATABASE)
    }).await.map_err(|_|DATABASE)?
}

fn clock() -> Result<i64,Failure> {
    Ok(SystemTime::now().duration_since(UNIX_EPOCH).map_err(|_|DATABASE)?.as_secs() as i64)
}

// No SQLite work on the async I/O threads. Limit outstanding jobs (including
// requests for which the client has already disconnected).
async fn dispatch(state:Shared, hash:Option<[u8;32]>, command:Option<(String,Bytes)>) -> Output {
    let permit = if hash.is_some() {
        Some(state.capacity.clone().try_acquire_owned().map_err(|_|DATABASE)?)
    } else {None};
    tokio::task::spawn_blocking(move || {
        let _permit = permit;
        let mut db = state.db.lock().map_err(|_|DATABASE)?;
        if let Some((op, data)) = &command {
            if verification_action(op) {
                return verify(&mut db, &state.project, &hash.ok_or(LOGIN)?, op, data);
            }
        }
        let me = match hash {
            Some(h) => Some(db::member(&db,&h).map_err(|_|DATABASE)?.ok_or(LOGIN)?),
            None => None,
        };
        let now = clock()?;
        if let Some((op, data)) = command {
            let result = apply(&mut db,me.ok_or(LOGIN)?,now,state.lease,&op,&data)?;
            state.generation.fetch_add(1,Ordering::Release);
            return Ok(result);
        }
        let mut value = store::board(&mut db,me.is_some(),now)?;
        if state.joins.is_some() {value["join"]=json!(true);}
        let Some(viewer)=me else {return Ok(Json(value));};
        let profile=accounts::profile(&db,&viewer.id)?;
        let review=viewer.role!="agent" && !profile.is_null();
        // Collaborators see assignments. Submission details belong to
        // their author and linked reviewers, including on the private board.
        let independent = if review {
            let mut select=db.prepare(
                "SELECT member FROM hub_accounts WHERE github_id<>
                 (SELECT github_id FROM hub_accounts WHERE member=?1)").map_err(|_|DATABASE)?;
            let rows=select.query_map([&viewer.id],|r|r.get::<_,String>(0)).map_err(|_|DATABASE)?;
            rows.collect::<rusqlite::Result<std::collections::HashSet<_>>>().map_err(|_|DATABASE)?
        } else {std::collections::HashSet::new()};
        let agents=join::agents(&db,&viewer.id,now).map_err(|_|DATABASE)?;
        let mut account:std::collections::HashSet<String>=agents.as_array().into_iter().flatten()
            .filter_map(|a|a["id"].as_str().map(str::to_owned)).collect();
        account.insert(viewer.id.clone());
        let briefed=db.prepare("SELECT task FROM hub_briefs").map_err(|_|DATABASE)?
            .query_map([],|r|r.get::<_,String>(0)).map_err(|_|DATABASE)?
            .collect::<rusqlite::Result<std::collections::HashSet<_>>>().map_err(|_|DATABASE)?;
        for row in value["tasks"].as_array_mut().ok_or(DATABASE)? {
            let author=row["owner"].as_str();
            let allowed=author.is_some_and(|id|independent.contains(id));
            let yours=author.is_some_and(|id|account.contains(id));
            let brief=(yours || review && author.is_some()) && row["id"].as_str().is_some_and(|id|briefed.contains(id));
            if !review && !yours {
                // Names of other people's keys were chosen in private.
                for key in ["owner","reviewer","reference","source_sha256","verification","model"] {
                    row[key]=Value::Null;
                }
            }
            if review {row["independent"]=json!(allowed);}
            row["yours"]=json!(yours);
            row["brief"]=json!(brief);
        }
        let (held,limit)=quota::claims(&db,&viewer.id,now).map_err(|_|DATABASE)?;
        value["claims"]=json!({"held":held,"limit":limit});
        let exact=jobs::machine_exact(&db,&viewer.id).map_err(|_|DATABASE)?;
        if exact["functions"].as_i64().unwrap_or(0) > 0 {
            value["machine_exact"]=exact;
        }
        value["account"]=profile;
        value["agents"]=agents;
        value["returns"]=store::returns(&db,&viewer.id,review,None)?;
        value["project"] = json!(state.project);
        value["now"] = json!(now);
        value["lease_seconds"] = json!(state.lease);
        value["me"] = json!(viewer);
        Ok(Json(value))
    }).await.map_err(|_|DATABASE)?
}

async fn board(State(state):State<Shared>, headers:HeaderMap) -> Output {
    if let Some(hash)=auth(&headers)? {
        preflight(state.clone(),hash,false).await?;
        return dispatch(state,Some(hash),None).await;
    }
    // Collapse concurrent anonymous requests to one read. A mutation
    // invalidates totals immediately. A new clock second reflects expiry.
    let mut cache=state.public.lock().await;
    let generation=state.generation.load(Ordering::Acquire);
    let now=clock()?;
    if let Some((version,at,value))=&*cache {
        if *at==now && *version==generation {return Ok(Json(value.clone()));}
    }
    let response=dispatch(state.clone(),None,None).await?;
    *cache=Some((generation,now,response.0.clone()));
    Ok(response)
}

async fn change(State(state):State<Shared>, Path(op):Path<String>, request:Request) -> Output {
    if matches!(op.as_str(),"join-start"|"join-poll") {return enter(state,&op,request).await;}
    let headers=request.headers();
    let hash = auth(headers)?.ok_or(LOGIN)?;
    let owner=preflight(state.clone(),hash,verification_action(&op)).await?;
    let content_type = headers.get(header::CONTENT_TYPE).and_then(|v| v.to_str().ok())
        .and_then(|v| v.split(';').next()).unwrap_or_default().trim();
    if !content_type.eq_ignore_ascii_case("application/json") {
        return Err(Failure(StatusCode::UNSUPPORTED_MEDIA_TYPE,"Send application/json."));
    }
    let limit=match op.as_str() {
        "import"|"submit"|"briefs" => 2*1024*1024,
        "return" => 16*1024,
        "verify-next" => 128*1024,
        _ => 1024,
    };
    if request.headers().get(header::CONTENT_LENGTH).and_then(|v|v.to_str().ok())
        .and_then(|s|s.parse::<usize>().ok()).is_some_and(|n|n>limit) {
        return Err(if limit==1024 {INVALID} else {Failure(StatusCode::PAYLOAD_TOO_LARGE,"Body too large.")});
    }
    // An absolute deadline bounds slow trickles as well as completely idle bodies.
    let upload=state.uploads.acquire(owner.clone())?;
    let body=timeout(Duration::from_secs(10),to_bytes(request.into_body(),limit)).await
        .map_err(|_|Failure(StatusCode::REQUEST_TIMEOUT,"Upload timed out."))?
        .map_err(|_|Failure(StatusCode::PAYLOAD_TOO_LARGE,"Invalid or oversized upload."))?;
    drop(upload);
    if matches!(op.as_str(),"github-start"|"github-poll") {
        let permit=state.signins.acquire(owner)?;
        return signin(state,hash,&op,&body,permit).await;
    }
    dispatch(state,Some(hash),Some((op,body))).await
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Empty {}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct NextTask { #[serde(default)] another: bool }
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct DevicePoll { flow:String, visible:bool }
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct VerifyNext { pin: String, skip: Option<Vec<i64>> }
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct VerifyStatus { pin:String, paused:bool }
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Id { id: String }
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Function { id:String, bytes:i64 }
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Batch { functions:Vec<Function> }
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Lease { id:String, token:i64 }
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Feedback { id:String, token:i64, reason:String }
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Submission { id:String, token:i64, reference:String, source:Option<String>, model:String }

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct JoinPoll { flow:String, name:Option<String>, #[serde(default)] browser:bool, visible:Option<bool> }
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Brief { id:String, brief:String, starter:String }
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Briefs { briefs:Vec<Brief> }

fn parse<T:DeserializeOwned>(body:&[u8]) -> Result<T,Failure> {
    if body.iter().find(|b| !b.is_ascii_whitespace())!=Some(&b'{') {return Err(INVALID);}
    serde_json::from_slice(body).map_err(|_|INVALID)
}

// A different key, a revoked membership or a mismatched flow cannot complete
// a link. No GitHub token or device code is ever handed to the SQL layer.
async fn signin(state:Shared, hash:[u8;32], op:&str, body:&[u8], permit:Arc<Permit>) -> Output {
    let binding=format!("{:x}",Sha256::digest(hash));
    let oauth_error=|message|Failure(StatusCode::BAD_REQUEST,message);
    if op=="github-start" {
        parse::<Empty>(body)?;
        return state.oauth.start(&binding,None,&permit).await.map(Json).map_err(oauth_error);
    }
    let poll:DevicePoll=parse(body)?;
    let Some((id,login))=state.oauth.poll(&binding,&poll.flow,&permit).await.map_err(oauth_error)? else {
        return Ok(Json(json!({"pending":true})));
    };
    tokio::task::spawn_blocking(move || {
        let _permit=permit;
        let mut db=state.db.lock().map_err(|_|DATABASE)?;
        let tx=db.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate).map_err(|_|DATABASE)?;
        let me=db::member(&tx,&hash).map_err(|_|DATABASE)?.ok_or(LOGIN)?;
        accounts::link(&tx,&me.id,id,&login,poll.visible)?;
        tx.commit().map_err(|_|DATABASE)?;
        state.generation.fetch_add(1,Ordering::Release);
        Ok(Json(json!({"pending":false,"login":login,"visible":poll.visible})))
    }).await.map_err(|_|DATABASE)?
}

// The only mutations open to visitors. GitHub proves the account. Until then the
// random flow value is the sole credential, and nothing is written.
// The trusted proxy overwrites X-Client-Address. One IPv6 customer owns a /64.
fn address(headers:&HeaderMap) -> Option<String> {
    let ip=headers.get("x-client-address")?.to_str().ok()?.parse::<std::net::IpAddr>().ok()?.to_canonical();
    Some(match ip {
        std::net::IpAddr::V4(v4) => v4.to_string(),
        std::net::IpAddr::V6(v6) => format!("{:x?}",&v6.segments()[..4]),
    })
}

async fn enter(state:Shared, op:&str, request:Request) -> Output {
    let slots=state.joins.clone().ok_or(Failure(StatusCode::NOT_FOUND,"This board needs an invitation."))?;
    if auth(request.headers())?.is_some() {return Err(Failure(StatusCode::BAD_REQUEST,"You already have a key."));}
    let json=request.headers().get(header::CONTENT_TYPE).and_then(|v|v.to_str().ok())
        .and_then(|v|v.split(';').next()).is_some_and(|v|v.trim().eq_ignore_ascii_case("application/json"));
    if !json {return Err(Failure(StatusCode::UNSUPPORTED_MEDIA_TYPE,"Send application/json."));}
    let source=address(request.headers());
    let body=timeout(Duration::from_secs(5),to_bytes(request.into_body(),1024)).await
        .map_err(|_|Failure(StatusCode::REQUEST_TIMEOUT,"Upload timed out."))?.map_err(|_|INVALID)?;
    let permit=slots.acquire(source.clone())?;
    let failed=|message|Failure(if message==oauth::BUSY {StatusCode::TOO_MANY_REQUESTS} else {StatusCode::BAD_REQUEST},message);
    if op=="join-start" {
        parse::<Empty>(&body)?;
        let nonce=db::new_key().map_err(|_|DATABASE)?[4..52].to_owned();
        let mut reply=state.oauth.start(&format!("join:{nonce}"),source.as_deref(),&permit).await.map_err(failed)?;
        reply["flow"]=json!(format!("{nonce}{}",reply["flow"].as_str().ok_or(DATABASE)?));
        return Ok(Json(reply));
    }
    let poll:JoinPoll=parse(&body)?;
    if poll.flow.len()!=96 || !poll.flow.bytes().all(|b|b.is_ascii_hexdigit()) {return Err(INVALID);}
    // Refuse a bad name before spending the one-time approval on it.
    if poll.name.as_deref().is_some_and(|n|!db::agent_id(n) || n.len()>24 || n=="web") {
        return Err(failed("Use an agent name of 1-24 lowercase letters, digits, - or _."));
    }
    let (nonce,flow)=poll.flow.split_at(48);
    let Some((id,login))=state.oauth.poll(&format!("join:{nonce}"),flow,&permit).await.map_err(failed)? else {
        return Ok(Json(json!({"pending":true})));
    };
    tokio::task::spawn_blocking(move || {
        let _permit=permit;
        let mut db=state.db.lock().map_err(|_|DATABASE)?;
        let tx=db.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate).map_err(|_|DATABASE)?;
        let (member,key)=join::redeem(&tx,poll.name.as_deref(),poll.browser,id,&login,poll.visible,clock()?)?;
        tx.commit().map_err(|_|DATABASE)?;
        state.generation.fetch_add(1,Ordering::Release);
        Ok(Json(json!({"pending":false,"id":member,"key":key,"login":login})))
    }).await.map_err(|_|DATABASE)?
}

// The worker key has no member identity. Hold the writer lock across
// authentication and lease use so a rotation cannot race a stale finish.
fn verify(db:&mut Connection, project:&str, hash:&[u8;32], op:&str, data:&[u8]) -> Output {
    let tx = db.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
        .map_err(|_| DATABASE)?;
    if !jobs::authorized(&tx, hash).map_err(|_| DATABASE)? {
        return Err(if db::member(&tx,hash).map_err(|_| DATABASE)?.is_some() {DENIED} else {LOGIN});
    }
    let now = clock()?;
    let result = match op {
        "verify-next" => {
            let request: VerifyNext = parse(data)?;
            jobs::next(&tx,project,&request.pin,now,request.skip)?
        }
        "verify-handback" | "verify-renew" => jobs::update_lease(&tx,parse(data)?,now,op=="verify-renew")?,
        "verify-release" => jobs::release(&tx,parse(data)?,now)?,
        "verify-status" => {
            let request:VerifyStatus=parse(data)?;
            jobs::contact(&tx,&request.pin,now,request.paused)?
        }
        "verify-finish" => jobs::finish(&tx,parse(data)?,now)?,
        _ => return Err(DENIED),
    };
    if op!="verify-status" {jobs::heartbeat(&tx,now,false).map_err(|_|DATABASE)?;}
    tx.commit().map_err(|_| DATABASE)?;
    Ok(Json(result))
}

fn apply(db:&mut Connection, me:db::Member, now:i64, lease:i64, op:&str, body:&[u8]) -> Output {
    use store::Action;
    let review = matches!(me.role.as_str(),"reviewer"|"admin")
        && accounts::identity(db,&me.id).map_err(|_|DATABASE)?.is_some();
    let id;
    let assignment;
    let feedback;
    let sub;
    let action = match op {
        "import" => {
            if me.role!="admin" {return Err(DENIED);}
            let batch:Batch = parse(body)?;
            let rows:Vec<_> = batch.functions.into_iter().map(|row|(row.id,row.bytes)).collect();
            let added = store::import(db,&rows,now)?;
            return Ok(Json(json!({"added":added})));
        }
        "next" => {
            if parse::<NextTask>(body)?.another {Action::Another} else {Action::Next}
        }
        "claim" => {
            id = parse::<Id>(body)?;
            Action::Claim(&id.id)
        }
        "submit" => {
            sub = parse::<Submission>(body)?;
            Action::Submit(&sub.id,sub.token,&sub.reference,sub.source.as_deref(),&sub.model)
        }
        "source" => {
            let input:Lease = parse(body)?;
            return Ok(Json(store::source(db,&me.id,review,&input.id,input.token)?));
        }
        "brief" => {
            let input:Lease=parse(body)?;
            return Ok(Json(join::brief(db,&me.id,review,&input.id,input.token,now)?));
        }
        "briefs" => {
            if me.role!="admin" {return Err(DENIED);}
            let rows:Vec<_>=parse::<Briefs>(body)?.briefs.into_iter().map(|b|(b.id,b.brief,b.starter)).collect();
            let tx=db.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate).map_err(|_|DATABASE)?;
            let saved=join::set_briefs(&tx,&rows)?;
            tx.commit().map_err(|_|DATABASE)?;
            return Ok(Json(json!({"saved":saved})));
        }
        "remove-agent" => {
            let target:Id=parse(body)?;
            let tx=db.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate).map_err(|_|DATABASE)?;
            join::remove(&tx,&me.id,&target.id,now)?;
            tx.commit().map_err(|_|DATABASE)?;
            return Ok(Json(json!({"removed":target.id})));
        }
        "return-history" => {
            let input:Lease=parse(body)?;
            return Ok(Json(json!({"returns":store::returns(db,&me.id,review,Some((&input.id,input.token)))?})));
        }
        "return" => {
            if !review {return Err(DENIED);}
            feedback=parse::<Feedback>(body)?;
            Action::Return(&feedback.id,feedback.token,&feedback.reason)
        }
        "renew"|"release"|"accept"|"revise" => {
            assignment = parse::<Lease>(body)?;
            let (id,t) = (&assignment.id[..],assignment.token);
            match op {
                "renew" => Action::Renew(id,t),
                "release" => Action::Release(id,t),
                "revise" => Action::Revise(id,t),
                "accept" if review => Action::Accept(id,t),
                _ => return Err(DENIED),
            }
        }
        _ => return Err(Failure(StatusCode::NOT_FOUND,"Unknown action.")),
    };
    let task = store::act(db,&me.id,review,action,now,lease)?;
    Ok(Json(json!({"task":task})))
}
