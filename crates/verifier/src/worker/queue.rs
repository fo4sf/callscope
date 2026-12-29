//! Outbound only. Never let the Hub provide policy, approval or a command.
use super::*;
use crate::operator::{self,Settings};
use std::sync::mpsc;
use std::time::Instant;

struct Checker<'a> {
    bundle:&'a Bundle,
    key:String,
    config:&'a Path,
    settings:Settings,
}

fn acknowledge(b:&Bundle,key:&str,action:&str,request:serde_json::Value)->Result<()> {
    let data=http::post(&b.origin,key,action,request.to_string().as_bytes())?;
    if serde_json::from_slice::<serde_json::Value>(&data).map_err(|_|PROTOCOL_ERROR)?!=json!({"ok":true}){
        return Err(PROTOCOL_ERROR)
    }
    Ok(())
}

fn wait(seconds:u64) {
    for _ in 0..seconds*5 {
        if operator::stop(){break}
        std::thread::sleep(Duration::from_millis(200));
    }
}

impl Checker<'_>{
    fn paused(&self)->Result<bool>{
        if !self.settings.busy(){return Ok(false)}
        acknowledge(self.bundle,&self.key,"verify-status",json!({"pin":self.bundle.pin,"paused":true}))?;
        Ok(true)
    }

    fn classify(&self,j:&Job)->&'static str{
        let s=&self.settings;
        if operator::stop() || s.busy(){return "paused"}
        let approval=operator::approval(self.config,&self.bundle.pin,j.token,&j.source_sha256);
        if !s.screening_off && !operator::approved(&approval) {
            let output=sandbox::screen(&s.screen_command,&j.source,s.screen_timeout_ms);
            if operator::stop() || s.busy(){return "paused"}
            match output.ok().and_then(|v|operator::verdict(&v,&j.source_sha256)) {
                Some("pass")=>(),
                Some("hold")=>return "held",
                _=>return "screen_error",
            }
        }
        outcome(self.bundle,j,s)
    }

    fn process(&self,j:&Job)->Result<&'static str>{
        let mut proof=json!({"pin":self.bundle.pin,"id":j.id,"token":j.token,"lease":j.lease,"source_sha256":j.source_sha256});
        // Keep the same lease through screening and both builds. If the lease
        // is fenced or expires, no result is allowed to replace its successor.
        let result=std::thread::scope(|scope|->Result<_>{
            let (tx,rx)=mpsc::channel::<()>();
            let keepalive=scope.spawn(|| {
                let rx=rx;
                while matches!(rx.recv_timeout(Duration::from_secs(45)), Err(mpsc::RecvTimeoutError::Timeout)) {
                    acknowledge(self.bundle,&self.key,"verify-renew",proof.clone())?;
                }
                Ok(())
            });
            let result=self.classify(j);
            drop(tx);
            keepalive.join().map_err(|_|"lease heartbeat stopped")??;
            Ok(result)
        })?;
        let action=if matches!(result,"handback"|"paused"|"screen_error") {
            "verify-handback"
        } else {
            proof["outcome"]=json!(result);
            "verify-finish"
        };
        acknowledge(self.bundle,&self.key,action,proof)?;
        Ok(result)
    }

    fn poll(&self,skip:&[u64])->Result<Response> {
        let request=json!({"pin":self.bundle.pin,"skip":skip}).to_string();
        let data=http::post(&self.bundle.origin,&self.key,"verify-next",request.as_bytes())?;
        let response:Response=serde_json::from_slice(&data).map_err(|_|PROTOCOL_ERROR)?;
        if let Some(j)=&response.job {
            validate(j,&self.bundle.project)?;
            if skip.contains(&j.token){return Err(PROTOCOL_ERROR)}
        }
        Ok(response)
    }

    fn work(&self,cmd:&str,counts:&mut BTreeMap<&'static str,u64>)->Result<()> {
        let mut screen_errors=0;
        let mut failures=0;
        let mut skip=vec![];
        let mut delay=1;
        let mut retry_at=Instant::now();
        let mut checked=false;
        while !operator::stop() {
            if self.paused()? {
                if cmd=="once"{println!("paused");break}
                wait(3);
                continue
            }
            if !checked {
                self_test(&self.bundle.tools,self.settings.limits())?;
                checked=true;
                continue
            }
            if cmd=="run" && !skip.is_empty() && Instant::now()>=retry_at {skip.clear()}
            let result=(||->Result<_>{
                self.settings.limits().check_scratch()
                    .map_err(|_|"bounded scratch volume changed or unavailable")?;
                let response=self.poll(&skip)?;
                let Some(j)=response.job else{return Ok((0,if response.leased>0 {"leased"}else{"idle"}))};
                self.process(&j).map(|out|(j.token,out))
            })();
            let (token,state)=match result {
                Ok(r)=>{failures=0;r}
                Err("verification lease conflict")=>{
                    eprintln!("discarding stale result");
                    *counts.entry("conflict").or_default()+=1;
                    if cmd=="once"{break}
                    wait(1);continue
                }
                Err("cannot send verifier request"|"cannot receive verifier response"|
                    "cannot read verifier response"|"verifier response timed out"|"Hub temporarily unavailable")
                    if cmd!="once" && failures<3 => {
                        failures+=1;
                        eprintln!("verification connection interrupted, retrying");
                        wait(1<<failures);continue
                    }
                Err(e)=>return Err(e),
            };
            if matches!(state,"idle"|"leased") {
                if cmd=="once" {println!("idle");break}
                if cmd=="drain" && state=="idle" {break}
                wait(delay);
                delay=(delay+1).min(5);
                continue
            }
            delay=1;
            println!("{state}");
            *counts.entry(state).or_default()+=1;
            if state=="worker_error" {return Err("worker fault, inspect the isolated host")}
            if matches!(state,"screen_error"|"handback") {
                if skip.len()>=5000{return Err("too many deferred submissions, restart after inspection")}
                skip.push(token);
                retry_at=Instant::now()+Duration::from_secs(300);
            }
            if state=="screen_error" {
                screen_errors+=1;
                if screen_errors>=3 {return Err("three consecutive screening errors, work returned to the queue")}
            } else if state!="paused" {screen_errors=0}
            if cmd=="once" {break}
        }
        Ok(())
    }
}

pub(super) fn start(b:&Bundle,cmd:&str,path:&Path,extra:&[String])->Result<()>{
    let key=std::env::var("CALLSCOPE_VERIFIER_KEY").map_err(|_|"missing verifier key")?;
    if cmd=="release" {
        let token=extra[0].parse::<u64>().ok().filter(|n|(1..=9_007_199_254_740_991).contains(n)).ok_or(USAGE)?;
        let hash=&extra[1];
        if hash.len()!=64 || !hash.bytes().all(|c|c.is_ascii_hexdigit() && !c.is_ascii_uppercase()){return Err(USAGE)}
        // Persist the explicit local decision first. A process interruption or
        // lost reply can never expose a requeued job before the approval exists.
        operator::approve(&operator::approval(path,&b.pin,token,hash))?;
        acknowledge(b,&key,"verify-release",json!({"pin":b.pin,"token":token,"source_sha256":hash}))?;
        println!("released");
        return Ok(())
    }
    let settings=Settings::load(path)?;
    let _lock=operator::start(path)?;
    settings.limits().cleanup_bounded()
        .map_err(|_|"could not reclaim abandoned bounded scratch")?;
    let checker=Checker{bundle:b,key,config:path,settings};
    let mut counts=BTreeMap::new();
    let result=checker.work(cmd,&mut counts);
    if cmd=="drain" {println!("counts {}",json!(counts))}
    result
}
