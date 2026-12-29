//! Authenticated mutations only. Visitor and member responses are never cacheable.
use crate::{db, jobs, store};
use axum::{
    body::Bytes,
    extract::{DefaultBodyLimit, Path, Request, State},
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
use tokio::sync::Semaphore;

struct Server {
    db: Mutex<Connection>,
    capacity: Arc<Semaphore>,
    project: String,
    lease: i64,
    host: String,
    origin: String,
}
type Shared = Arc<Server>;

pub fn app(db: Connection, project: String, host: String, origin: String, lease: i64) -> Router {
    let state = Arc::new(Server {
        db: Mutex::new(db),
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
        .route("/work/style.css",get(||async {
            ([(header::CONTENT_TYPE,"text/css; charset=utf-8")],include_str!("../web/style.css"))
        }))
        .route("/work/mark.svg",get(||async {
            ([(header::CONTENT_TYPE,"image/svg+xml")],include_str!("../../../docs/mark.svg"))
        }))
        .route("/work/api/board",get(board))
        .route("/work/api/{action}",post(change))
        .layer(DefaultBodyLimit::max(2*1024*1024))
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

impl From<store::Error> for Failure {
    fn from(e: store::Error) -> Self {
        match e {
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

// No SQLite work on the async I/O threads. Limit outstanding jobs (including
// requests for which the client has already disconnected).
async fn dispatch(state:Shared, hash:Option<[u8;32]>, command:Option<(String,Bytes)>) -> Output {
    let permit = state.capacity.clone().try_acquire_owned().map_err(|_|DATABASE)?;
    tokio::task::spawn_blocking(move || {
        let _permit = permit;
        let mut db = state.db.lock().map_err(|_|DATABASE)?;
        if let Some((op, data)) = &command {
            if matches!(op.as_str(), "verify-next" | "verify-finish") {
                return verify(&mut db, &state.project, &hash.ok_or(LOGIN)?, op, data);
            }
        }
        let me = match hash {
            Some(h) => Some(db::member(&db,&h).map_err(|_|DATABASE)?.ok_or(LOGIN)?),
            None => None,
        };
        let now = SystemTime::now().duration_since(UNIX_EPOCH).map_err(|_|DATABASE)?.as_secs() as i64;
        if let Some((op, data)) = command {
            return apply(&mut db,me.ok_or(LOGIN)?,now,state.lease,&op,&data);
        }
        let mut value = store::board(&mut db,me.is_some(),now)?;
        // A collaborator can see who holds work. Submission details belong to
        // its author and the review team, even in an authenticated snapshot.
        if let Some(viewer) = me.as_ref().filter(|m| m.role=="agent") {
            for row in value["tasks"].as_array_mut().ok_or(DATABASE)? {
                if row["owner"].as_str()!=Some(&viewer.id) {
                    row["reference"] = Value::Null;
                    row["source_sha256"] = Value::Null;
                    row["verification"] = Value::Null;
                }
            }
        }
        value["project"] = json!(state.project);
        value["now"] = json!(now);
        value["lease_seconds"] = json!(state.lease);
        value["me"] = json!(me);
        Ok(Json(value))
    }).await.map_err(|_|DATABASE)?
}

async fn board(State(state):State<Shared>, headers:HeaderMap) -> Output {
    dispatch(state,auth(&headers)?,None).await
}

async fn change(State(state):State<Shared>, Path(op):Path<String>, headers:HeaderMap, body:Bytes) -> Output {
    let hash = auth(&headers)?.ok_or(LOGIN)?;
    let content_type = headers.get(header::CONTENT_TYPE).and_then(|v| v.to_str().ok())
        .and_then(|v| v.split(';').next()).unwrap_or_default().trim();
    if !content_type.eq_ignore_ascii_case("application/json") {
        return Err(Failure(StatusCode::UNSUPPORTED_MEDIA_TYPE,"Send application/json."));
    }
    if !matches!(op.as_str(),"import"|"submit") && body.len()>1024 {
        return Err(INVALID);
    }
    dispatch(state,Some(hash),Some((op,body))).await
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Empty {}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct VerifyNext { pin: String }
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
struct Submission { id:String, token:i64, reference:String, source:Option<String> }

fn parse<T:DeserializeOwned>(body:&[u8]) -> Result<T,Failure> {
    if body.iter().find(|b| !b.is_ascii_whitespace())!=Some(&b'{') {return Err(INVALID);}
    serde_json::from_slice(body).map_err(|_|INVALID)
}

// The worker key has no member identity. Hold the writer lock across
// authentication and lease use so a rotation cannot race a stale finish.
fn verify(db:&mut Connection, project:&str, hash:&[u8;32], op:&str, data:&[u8]) -> Output {
    let tx = db.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
        .map_err(|_| DATABASE)?;
    if !jobs::authorized(&tx, hash).map_err(|_| DATABASE)? {
        return Err(if db::member(&tx,hash).map_err(|_| DATABASE)?.is_some() {DENIED} else {LOGIN});
    }
    let now = SystemTime::now().duration_since(UNIX_EPOCH).map_err(|_|DATABASE)?.as_secs() as i64;
    let result = match op {
        "verify-next" => {
            let request: VerifyNext = parse(data)?;
            jobs::next(&tx,project,&request.pin,now)?
        }
        "verify-finish" => jobs::finish(&tx,parse(data)?,now)?,
        _ => return Err(DENIED),
    };
    tx.commit().map_err(|_| DATABASE)?;
    Ok(Json(result))
}

fn apply(db:&mut Connection, me:db::Member, now:i64, lease:i64, op:&str, body:&[u8]) -> Output {
    use store::Action;
    let review = matches!(me.role.as_str(),"reviewer"|"admin");
    let id;
    let assignment;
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
            parse::<Empty>(body)?;
            Action::Next
        }
        "claim" => {
            id = parse::<Id>(body)?;
            Action::Claim(&id.id)
        }
        "submit" => {
            sub = parse::<Submission>(body)?;
            Action::Submit(&sub.id,sub.token,&sub.reference,sub.source.as_deref())
        }
        "source" => {
            let input:Lease = parse(body)?;
            return Ok(Json(store::source(db,&me.id,review,&input.id,input.token)?));
        }
        "renew"|"release"|"accept"|"return"|"revise" => {
            assignment = parse::<Lease>(body)?;
            let (id,t) = (&assignment.id[..],assignment.token);
            match op {
                "renew" => Action::Renew(id,t),
                "release" => Action::Release(id,t),
                "revise" => Action::Revise(id,t),
                "accept" if review => Action::Accept(id,t),
                "return" if review => Action::Return(id,t),
                _ => return Err(DENIED),
            }
        }
        _ => return Err(Failure(StatusCode::NOT_FOUND,"Unknown action.")),
    };
    let task = store::act(db,&me.id,review,action,now,lease)?;
    Ok(Json(json!({"task":task})))
}
