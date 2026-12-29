// Disposable, loopback-only device provider. Never contacts an external service.
"use strict";
const assert = require("node:assert/strict");
const { createServer } = require("node:http");
const { randomBytes } = require("node:crypto");
const { once } = require("node:events");
async function githubFixture(t) {
  const pending = new Map(), tokens = new Map(), issued = [];
  const client = "synthetic-client";
  let hold;
  // Signal once the provider is actually in flight. No delay-based races.
  function holdNext(path) {
    assert.ok(!hold);
    let enter, release;
    const entered = new Promise(done => { enter = done; });
    const wait = new Promise(done => { release = done; });
    hold = { path, enter, wait };
    return { entered, release };
  }
  const server = createServer(async (req,res) => {
    function reply(data,status=200) {
      res.writeHead(status, {"Content-Type":"application/json"});
      res.end(JSON.stringify(data));
    }
    try {
      let data="";
      for await(const chunk of req) data+=chunk;
      if (req.url === hold?.path) {
        const current = hold;
        hold = undefined;
        current.enter();
        await current.wait;
      }
      if (req.url==="/user") {
        assert.equal(req.method,"GET");
        const auth=req.headers.authorization;
        assert.match(auth,/^Bearer [a-f0-9]{48}$/);
        const session=auth.slice(7);
        const account=tokens.get(session);
        tokens.delete(session);
        return account ? reply(account) : reply({},401);
      }
      assert.equal(req.method,"POST");
      assert.equal(req.headers.authorization,undefined);
      const form=new URLSearchParams(data);
      assert.equal(form.get("client_id"),client);
      assert.equal(form.has("scope"),false);
      if(req.url==="/login/device/code") {
        const user_code=randomBytes(4).toString("hex").toUpperCase();
        const device_code=randomBytes(20).toString("hex");
        pending.set(user_code,{device_code});
        return reply({user_code,device_code,verification_uri:"https://github.com/login/device",expires_in:900,interval:0});
      }
      assert.equal(req.url,"/login/oauth/access_token");
      assert.equal(form.get("grant_type"),"urn:ietf:params:oauth:grant-type:device_code");
      const row=[...pending.values()].find(x=>x.device_code===form.get("device_code"));
      if(!row)return reply({error:"expired_token"});
      if(!row.account)return reply({error:"authorization_pending"});
      const access_token=randomBytes(24).toString("hex");
      issued.push(access_token);
      tokens.set(access_token,row.account);
      return reply({access_token,scope:"",token_type:"bearer"});
    } catch(e) {reply({},400);throw e;}
  });
  server.listen(0,"127.0.0.1");
  await once(server,"listening");
  t.after(()=>new Promise(resolve=>server.close(resolve)));
  const origin="http://127.0.0.1:"+server.address().port;
  return {args:["--github-client-id",client,"--github-test-origin",origin],issued,holdNext,
    approve(code,id,login) {
      const row=pending.get(code);
      assert.ok(row);
      row.account={id,login};
    }};
}
module.exports={githubFixture};
