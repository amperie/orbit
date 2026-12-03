const assert = require('node:assert/strict');
const fs = require('node:fs');
const vm = require('node:vm');
const src = fs.readFileSync('browser/chrome/background.js','utf8');
const handlers = {};
let rules = [];
let savedRevision = 0;
let policyServer;
let clientId = null;
let focused = true;
let tracking = false;
let samples = 0;
let uploads = 0;
let observedDomain = 'example.com';
let revision = 1;
let config = {serverURL:'https://example.test',browserToken:'b'.repeat(40)};
const api = {
  storage:{
    managed:{get:async()=>config},
    local:{get:async()=>({lastRevision:savedRevision,policyServer,clientId}),set:async v=>{if ('policyServer' in v) policyServer=v.policyServer; if ('lastRevision' in v) savedRevision=v.lastRevision; if ('clientId' in v) clientId=v.clientId;}}
  },
  idle:{queryState:async()=> {samples++; return 'active';}},
  windows:{getLastFocused:async()=>({id:1,focused})},
  tabs:{query:async()=>[{url:'https://example.com/path?private=1'}]},
  declarativeNetRequest:{
    getDynamicRules:async()=>rules,
    updateDynamicRules:async({removeRuleIds,addRules})=>{
      rules=rules.filter(r=>!removeRuleIds.includes(r.id)).concat(addRules);
    }
  },
  runtime:{onInstalled:{addListener:f=>handlers.install=f},onStartup:{addListener:f=>handlers.start=f}},
  alarms:{create:()=>{},onAlarm:{addListener:f=>handlers.alarm=f}}
};
let domains=['instagram.com','tiktok.com'];
const context = {chrome:api,console,URL,Date,AbortSignal,crypto:{randomUUID:()=> '11111111-1111-4111-8111-111111111111'},fetch:async(url,opts)=>{
  assert.ok(opts.signal instanceof AbortSignal);
  assert.equal(opts.headers.Authorization,'Bearer '+config.browserToken);
  if (url.href.endsWith('/api/browser/activity')) {
    uploads++;
    assert.equal(opts.method,'POST');
    assert.equal(JSON.parse(opts.body).domain,observedDomain);
    assert.equal(JSON.parse(opts.body).clientId,'11111111-1111-4111-8111-111111111111');
    return {ok:true};
  }
  assert.equal(url.href,new URL('/api/browser/domains',config.serverURL).href);
  return {ok:true,json:async()=>({revision,blockedDomains:domains,websiteTrackingEnabled:tracking})};
}};
vm.runInNewContext(src,context);
(async()=>{
  await handlers.alarm({name:'policy'});
  assert.equal(rules.length,2);
  assert.equal(rules[0].condition.urlFilter,'||instagram.com^');
  domains=['youtube.com'];
  await handlers.alarm({name:'policy'});
  assert.equal(rules.length,1);
  assert.equal(rules[0].condition.urlFilter,'||youtube.com^');
  domains=['https://evil.com'];
  await handlers.alarm({name:'policy'}).catch(()=>{});
  assert.equal(rules[0].condition.urlFilter,'||youtube.com^');
  revision = 2; domains=['reddit.com'];
  await handlers.alarm({name:'policy'});
  assert.equal(rules[0].condition.urlFilter,'||reddit.com^');
  revision = 1; domains=['instagram.com'];
  await handlers.alarm({name:'policy'});
  assert.equal(rules[0].condition.urlFilter,'||reddit.com^');
  config = {...config, serverURL:'https://other.example.test'};
  await handlers.alarm({name:'policy'});
  assert.equal(rules[0].condition.urlFilter,'||instagram.com^', 'A new server must not inherit the previous server revision');
  assert.equal(policyServer,'https://other.example.test');
  revision = 2; domains = ['reddit.com'];
  await handlers.alarm({name:'policy'});
  revision = 1; domains = ['instagram.com'];
  await handlers.alarm({name:'policy'});
  assert.equal(rules[0].condition.urlFilter,'||reddit.com^','Rollback protection still applies on the new server');
  await handlers.alarm({name:'website'});
  assert.equal(samples, 0);
  assert.equal(uploads, 0);
  tracking = true;
  await handlers.alarm({name:'website'});
  focused = false; observedDomain = null;
  await handlers.alarm({name:'website'});
  assert.equal(samples, 2);
  assert.equal(uploads, 2);
  tracking = false;
  await handlers.alarm({name:'website'});
  assert.equal(samples, 2);
  assert.equal(uploads, 2);
  console.log('WebExtension policy and website telemetry tests passed');
})().catch(e=>{console.error(e);process.exit(1)});
