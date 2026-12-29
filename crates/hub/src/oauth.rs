//! Operator-configured, invitation-bound device authorization. Only the
//! numeric identity and display login leave this module. No token database.
use serde::Deserialize;
use serde_json::{Value,json};
use std::{collections::HashMap,io::{Read,Write},path::PathBuf,process::{Command,Stdio},
    sync::{Arc,Mutex},time::{Duration,Instant}};
use crate::slots::Permit;

const AUTH:&str="https://github.com";
const API:&str="https://api.github.com";
const OFF:&str="GitHub sign-in is not configured.";
const ERROR:&str="GitHub sign-in could not be completed. Please start again.";
pub const BUSY:&str="Sign-in is busy. Retry shortly.";
const MAX_FLOWS:usize=256;
const MAX_JOINS:usize=192;
const MAX_PER_ADDRESS:usize=5;
const EXPIRED:&str="Device authorization expired or belongs to a different invitation.";
type Result<T>=std::result::Result<T,&'static str>;

#[derive(Deserialize)]
struct Challenge {device_code:String,user_code:String,verification_uri:String,expires_in:u64,interval:u64}
#[derive(Deserialize)]
struct Exchange {access_token:Option<String>,token_type:Option<String>,scope:Option<String>,error:Option<String>}
#[derive(Deserialize)]
struct Account {id:i64,login:String}
struct Pending { source:Option<String>, flow:String, code:String, expires:Instant, next:Instant, interval:Duration }
pub struct Devices {
    client:Option<String>, fixture:Option<String>,
    flows:Mutex<HashMap<String,Pending>>,
}

fn atom(text:&str,max:usize)->bool{
    !text.is_empty() && text.len()<=max &&
        text.bytes().all(|x|x.is_ascii_alphanumeric() || matches!(x,b'-'|b'_'|b'.'))
}
fn curl()->Result<PathBuf>{
    #[cfg(windows)]
    {
        let root=std::env::var_os("SystemRoot").ok_or(ERROR)?;
        Ok(PathBuf::from(root).join("System32").join("curl.exe"))
    }
    #[cfg(not(windows))]
    { Ok(PathBuf::from("/usr/bin/curl")) }
}

// Use the installed system TLS client, never a shell. Ignore user config,
// redirects and proxies. Request credentials travel via stdin only. Never
// print response bodies, stderr, an access token, device code or local path.
fn request(url:String, data:String, user:bool)->Result<Vec<u8>>{
    let mut cmd=Command::new(curl()?);
    cmd.env_clear();
    #[cfg(windows)]
    for name in ["SystemRoot","WINDIR"] {
        if let Some(v)=std::env::var_os(name){cmd.env(name,v);}
    }
    let proto=if url.starts_with("http://127.0.0.1:"){ "=http" }else{"=https"};
    cmd.args(["--disable","--silent","--fail","--proto",proto,"--noproxy","*",
        "--max-redirs","0","--max-time","12","--connect-timeout","5","--max-filesize","16384",
        "--user-agent","CallScope-Hub","--header","Accept: application/json","--write-out","\n%{http_code}"]);
    if user {cmd.args(["--header","@-"]);} else {cmd.args(["--data-binary","@-"]);}
    let mut child=cmd.arg(url).stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::null())
        .spawn().map_err(|_|ERROR)?;
    let response=(||{
        child.stdin.take().ok_or(ERROR)?.write_all(data.as_bytes()).map_err(|_|ERROR)?;
        let mut body=vec![];
        child.stdout.take().ok_or(ERROR)?.take(16389).read_to_end(&mut body).map_err(|_|ERROR)?;
        if body.len()>16388 || !body.ends_with(b"\n200"){return Err(ERROR)}
        body.truncate(body.len()-4);
        Ok(body)
    })();
    if response.is_err(){let _=child.kill();}
    if !child.wait().map_err(|_|ERROR)?.success(){return Err(ERROR)}
    response
}

async fn fetch<T:serde::de::DeserializeOwned>(url:String, data:String, user:bool, permit:&Arc<Permit>)->Result<T>{
    // A disconnected HTTP request cannot cancel a running blocking operation.
    // Retain its slot until the provider process actually finishes.
    let permit=permit.clone();
    let body=tokio::task::spawn_blocking(move||{
        let _permit=permit;
        request(url,data,user)
    }).await.map_err(|_|ERROR)??;
    serde_json::from_slice(&body).map_err(|_|ERROR)
}

// Visitors joining without a key cannot crowd out members linking an account,
// and one address cannot crowd out other visitors.
fn room(flows:&mut HashMap<String,Pending>,identity:&str,source:Option<&str>)->Result<()>{
    let now=Instant::now();
    flows.retain(|_,v|v.expires>now);
    let full=identity.starts_with("join:") && (flows.keys().filter(|k|k.starts_with("join:")).count()>=MAX_JOINS
        || source.is_some() && flows.values().filter(|v|v.source.as_deref()==source).count()>=MAX_PER_ADDRESS);
    if full || flows.len()>=MAX_FLOWS && !flows.contains_key(identity){return Err(BUSY)}
    Ok(())
}

impl Devices {
    pub fn new(client:Option<&str>,fixture:Option<&str>)->std::result::Result<Self,Box<dyn std::error::Error>>{
        if client.is_some_and(|s|!atom(s,128)){return Err("invalid GitHub client ID".into())}
        if let Some(url)=fixture {
            let port=url.strip_prefix("http://127.0.0.1:").and_then(|s|s.parse::<u16>().ok());
            if !port.is_some_and(|p|p>0 && url==format!("http://127.0.0.1:{p}")) || client!=Some("synthetic-client"){
                return Err("expected an isolated test provider and synthetic client".into())
            }
        }
        Ok(Self{client:client.map(str::to_owned),fixture:fixture.map(str::to_owned),
            flows:Mutex::new(HashMap::new())})
    }

    fn url(&self,base:&str,path:&str)->String{
        format!("{}{path}",self.fixture.as_deref().unwrap_or(base))
    }
    pub async fn start(&self,identity:&str,source:Option<&str>,permit:&Arc<Permit>)->Result<Value>{
        let client=self.client.as_ref().ok_or(OFF)?;
        room(&mut *self.flows.lock().map_err(|_|ERROR)?,identity,source)?;
        let mut bytes=[0u8;24];
        getrandom::fill(&mut bytes).map_err(|_|ERROR)?;
        let flow:String=bytes.iter().map(|b|format!("{b:02x}")).collect();
        let c:Challenge=fetch(self.url(AUTH,"/login/device/code"),format!("client_id={client}"),false,permit).await?;
        if !atom(&c.device_code,256) || !atom(&c.user_code,32) || c.verification_uri!="https://github.com/login/device" ||
            !(1..=1800).contains(&c.expires_in) || c.interval>120 || (c.interval==0 && self.fixture.is_none()){
            return Err(ERROR)
        }
        let now=Instant::now();
        let interval=Duration::from_secs(c.interval);
        let mut flows=self.flows.lock().map_err(|_|ERROR)?;
        room(&mut flows,identity,source)?;
        flows.insert(identity.to_owned(),Pending{source:source.map(str::to_owned),flow:flow.clone(),code:c.device_code,
            expires:now+Duration::from_secs(c.expires_in),next:now+interval,interval});
        Ok(json!({"flow":flow,"user_code":c.user_code,"verification_uri":c.verification_uri,
            "expires_in":c.expires_in,"interval":c.interval}))
    }
    pub async fn poll(&self,identity:&str,flow:&str,permit:&Arc<Permit>)->Result<Option<(i64,String)>>{
        let client=self.client.as_ref().ok_or(OFF)?;
        let mut pending={
            let mut flows=self.flows.lock().map_err(|_|ERROR)?;
            let row=flows.get(identity).ok_or(EXPIRED)?;
            let now=Instant::now();
            if row.expires<=now || flow!=row.flow{return Err(EXPIRED)}
            if now<row.next{return Ok(None)}
            flows.remove(identity).ok_or(EXPIRED)?
        };
        let grant="urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Adevice_code";
        let reply:Exchange=fetch(self.url(AUTH,"/login/oauth/access_token"),
            format!("client_id={client}&device_code={}&grant_type={grant}",pending.code),false,permit).await?;
        if let Some(error)=reply.error {
            match error.as_str() {
                "authorization_pending"=>(),
                "slow_down"=>pending.interval+=Duration::from_secs(5),
                "expired_token"|"access_denied"=>return Err(EXPIRED),
                _=>return Err(ERROR),
            }
            pending.next=Instant::now()+pending.interval;
            self.flows.lock().map_err(|_|ERROR)?.entry(identity.to_owned()).or_insert(pending);
            return Ok(None)
        }
        let token=reply.access_token.ok_or(ERROR)?;
        if !atom(&token,512) || reply.scope.is_some_and(|s|!s.is_empty()) ||
            !reply.token_type.is_some_and(|s|s.eq_ignore_ascii_case("bearer")){return Err(ERROR)}
        let account:Account=fetch(self.url(API,"/user"),format!("Authorization: Bearer {token}\n"),true,permit).await?;
        if account.id<=0 || !atom(&account.login,64) || Instant::now()>=pending.expires ||
            self.flows.lock().map_err(|_|ERROR)?.contains_key(identity){return Err(EXPIRED)}
        Ok(Some((account.id,account.login)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn restrict_test_provider_and_fields(){
        for url in ["https://example.org","http://localhost:8080","http://127.0.0.1:80/path","http://127.0.0.1:0"]{
            assert!(Devices::new(Some("synthetic-client"),Some(url)).is_err())
        }
        assert!(Devices::new(Some("real"),Some("http://127.0.0.1:8888")).is_err());
        assert!(Devices::new(Some("test&scope=extra"),None).is_err());
        assert!(!atom("x\r\nx",64));
    }
}
