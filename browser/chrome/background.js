// Shared Chromium/Safari WebExtension policy engine.
// Configuration must be provisioned by a parent or device administrator.
// Never store the parent or privileged daemon credential in a browser extension.
const api = globalThis.browser || globalThis.chrome;
const normalize = value => {
  if (typeof value !== 'string') return null;
  const host = value.trim().toLowerCase();
  if (host.length > 253 || !/^[a-z0-9-]+(?:\.[a-z0-9-]+)+$/.test(host)) return null;
  return host;
};
async function settings() {
  const managed = await api.storage.managed.get(['serverURL', 'browserToken', 'localPolicy']).catch(() => ({}));
  return managed.serverURL && managed.browserToken ? managed : null;
}
function serverOrigin(cfg) {
  const base = new URL(cfg.serverURL);
  if (base.protocol !== 'https:' || base.username || base.password || base.search || base.hash ||
      (base.pathname !== '/' && base.pathname !== '')) throw Error('Invalid server URL');
  return base;
}
function fetchBounded(url, options) {
  // A hung request must not permanently block the serialized policy queue.
  return fetch(url, {...options, signal: AbortSignal.timeout(15000)});
}
let pending = Promise.resolve();
function update() {
  const task = pending.then(applyPolicy);
  pending = task.catch(() => {});
  return task;
}
async function fetchBrowserPolicy(cfg, base) {
  const url = new URL('/api/browser/domains', base);
  const response = await fetchBounded(url, {
    headers: {Authorization: 'Bearer ' + cfg.browserToken}, redirect: 'error', cache: 'no-store'
  });
  if (!response.ok) throw Error('Browser policy fetch failed: ' + response.status);
  return response.json();
}

async function applyPolicy() {
  const cfg = await settings();
  if (!cfg) throw Error('Orbit managed configuration missing');
  if (cfg.localPolicy) return connectLocalPolicy();
  if (nativePort) return;
  const base = serverOrigin(cfg);
  const policy = await fetchBrowserPolicy(cfg, base);
  if (!Number.isSafeInteger(policy.revision) || policy.revision < 1 ||
      !Array.isArray(policy.blockedDomains)) throw Error('Invalid domain policy');
  const saved = await api.storage.local.get(['lastRevision','policyServer']);
  if ((!saved.policyServer || saved.policyServer === base.origin) &&
      Number.isSafeInteger(saved.lastRevision) && policy.revision < saved.lastRevision)
    throw Error('Rejected older browser policy');
  const domains = [...new Set(policy.blockedDomains.map(normalize).filter(Boolean))].slice(0, 500);
  if (domains.length !== policy.blockedDomains.length) throw Error('Invalid domain policy');
  const existing = await api.declarativeNetRequest.getDynamicRules();
  const rules = domains.map((host,i)=>({
    id:i+1,priority:1,action:{type:'block'},
    condition:{urlFilter:'||'+host+'^',resourceTypes:['main_frame','sub_frame']}
  }));
  await api.declarativeNetRequest.updateDynamicRules({removeRuleIds:existing.map(r=>r.id),addRules:rules});
  await api.storage.local.set({lastRevision:policy.revision,policyServer:base.origin,lastSuccess:Date.now()});
}
const frameTypes = ['main_frame', 'sub_frame'];
let nativePort;
let reconnectTimer;
let activeMode;
let nativeRevision = 0;

function tabAllowed(rawURL, policy) {
  if (!rawURL || /^(about:blank|chrome:\/\/newtab\/?)$/.test(rawURL)) return true;
  let url;
  try { url = new URL(rawURL.replace(/^view-source:/, '')); } catch (_) { return false; }
  if (!['http:', 'https:'].includes(url.protocol)) return !policy.allowOnly;
  const host = url.hostname.replace(/\.$/, '');
  const matches = domains => domains.some(domain => host === domain || host.endsWith('.' + domain));
  return matches(policy.allowDomains) || (!policy.allowOnly && !matches(policy.blockDomains));
}

async function closeDisallowedTab(tab, policy) {
  if (tabAllowed(tab.url, policy) && tabAllowed(tab.pendingUrl, policy)) return;
  try { await api.tabs.remove(tab.id); }
  catch (error) {
    if (await api.tabs.get(tab.id).catch(() => null)) throw error;
  }
}

async function closeDisallowedTabs(policy) {
  for (const tab of await api.tabs.query({})) await closeDisallowedTab(tab, policy);
}

async function applyLocalPolicy(policy) {
  if (policy.unavailable) {
    // An enrolled browser with no local policy starts with web navigation blocked.
    if (activeMode) return;
    policy = {revision: 0, mode: 'school', domains: []};
  }
  // Accept the legacy two-mode snapshot during staged upgrades.
  if (Array.isArray(policy.domains) && ['school', 'afterSchool'].includes(policy.mode)) {
    policy = {...policy, allowOnly: policy.mode === 'school',
      allowDomains: policy.mode === 'school' ? policy.domains : [],
      blockDomains: policy.mode === 'afterSchool' ? policy.domains : []};
  }
  const validDomains = domains => Array.isArray(domains) && domains.length <= 100 &&
    new Set(domains).size === domains.length && domains.every(host => host && normalize(host) === host);
  if (!Number.isSafeInteger(policy.revision) || policy.revision < nativeRevision ||
      typeof policy.mode !== 'string' || !/^[A-Za-z][A-Za-z0-9-]{0,47}$/.test(policy.mode) ||
      typeof policy.allowOnly !== 'boolean' || !validDomains(policy.allowDomains) ||
      !validDomains(policy.blockDomains)) throw Error('Invalid local website policy');

  const rules = [...policy.allowDomains.map(host => ({host, type: 'allow', priority: 3})),
    ...policy.blockDomains.map(host => ({host, type: 'block', priority: 2}))]
    .map(({host, type, priority}, index) => ({
      id: index + 2, priority, action: {type},
      condition: {requestDomains: [host], resourceTypes: frameTypes}
    }));
  if (policy.allowOnly) rules.unshift({
    id: 1, priority: 1, action: {type: 'block'},
    condition: {regexFilter: '^https?://', resourceTypes: frameTypes}
  });
  const existing = await api.declarativeNetRequest.getDynamicRules();
  const matches = loaded => loaded.length === rules.length && rules.every(rule => loaded.some(candidate =>
    candidate.id === rule.id && candidate.priority === rule.priority && candidate.action.type === rule.action.type &&
    candidate.condition.regexFilter === rule.condition.regexFilter &&
    JSON.stringify(candidate.condition.requestDomains) === JSON.stringify(rule.condition.requestDomains) &&
    [...candidate.condition.resourceTypes].sort().join(',') === [...frameTypes].sort().join(',')
  ));
  if (!matches(existing)) {
    await api.declarativeNetRequest.updateDynamicRules({removeRuleIds: existing.map(rule => rule.id), addRules: rules});
    if (!matches(await api.declarativeNetRequest.getDynamicRules())) throw Error('Local website rule readback mismatch');
  }
  nativeRevision = policy.revision;
  activeMode = policy;
  if (policy.revision > 0) await closeDisallowedTabs(policy);
}

function queueLocalPolicy(policy, port = nativePort) {
  const task = pending.then(async () => {
    if (port !== nativePort) return;
    try {
      if (!policy.unavailable && !(await settings())?.localPolicy) throw Error('Orbit managed policy is missing');
      await applyLocalPolicy(policy);
      if (policy.epoch && port === nativePort) port.postMessage({epoch: policy.epoch, status: 'verified'});
    } catch (error) {
      if (policy.epoch && port === nativePort) port.postMessage({epoch: policy.epoch, status: 'failed'});
      throw error;
    }
  });
  pending = task.catch(console.error);
}

function connectLocalPolicy() {
  if (nativePort) return;
  clearTimeout(reconnectTimer);
  const port = api.runtime.connectNative('com.side_forge.orbit.policy');
  nativePort = port;
  port.onMessage.addListener(policy => queueLocalPolicy(policy, port));
  port.onDisconnect.addListener(() => {
    if (port !== nativePort) return;
    // Reading lastError suppresses Chrome's unchecked-disconnect warning.
    if (api.runtime.lastError) console.warn('Orbit local connection closed:', api.runtime.lastError.message);
    nativePort = undefined;
    if (!activeMode) queueLocalPolicy({unavailable: true});
    // Give the native bridge a chance to recover before the daemon blocks Chrome.
    reconnectTimer = setTimeout(() => update().catch(console.error), 2000);
  });
}

api.tabs.onUpdated?.addListener((id, change) => {
  if (!change.url && change.status !== 'complete') return;
  pending = pending.then(async () => {
    if (!(activeMode?.revision > 0)) return;
    const tab = await api.tabs.get(id).catch(() => null);
    if (tab) await closeDisallowedTab(tab, activeMode);
  }).catch(console.error);
});

async function reportWebsite() {
  const cfg = await settings();
  if (!cfg) return;
  const base = serverOrigin(cfg);
  const policy = await fetchBrowserPolicy(cfg, base);
  if (policy.websiteTrackingEnabled !== true) return;
  let domain = null;
  const idle = await api.idle.queryState(60);
  if (idle === 'active') {
    const window = await api.windows.getLastFocused();
    if (window && window.focused) {
      const tabs = await api.tabs.query({active:true,windowId:window.id});
      const active = tabs[0];
      if (active && active.url) {
        try {
          const page = new URL(active.url);
          if (page.protocol === 'https:' || page.protocol === 'http:')
            domain = normalize(page.hostname);
        } catch (_) { /* Ignore browser-internal and malformed URLs. */ }
      }
    }
  }
  const saved = await api.storage.local.get('clientId');
  const clientId = saved.clientId || crypto.randomUUID();
  if (!saved.clientId) await api.storage.local.set({clientId});
  const response = await fetchBounded(new URL('/api/browser/activity', base), {
    method:'POST', headers:{Authorization:'Bearer '+cfg.browserToken,'Content-Type':'application/json'},
    body:JSON.stringify({domain,clientId}), redirect:'error',cache:'no-store'
  });
  if (!response.ok) throw Error('Website activity upload failed: '+response.status);
}
api.runtime.onInstalled.addListener(()=>update().catch(console.error));
api.runtime.onStartup.addListener(()=>{update().catch(console.error);});
api.alarms.onAlarm.addListener(a=>a.name==='policy' ? update().catch(console.error) : a.name==='website' ? reportWebsite().catch(console.error) : Promise.resolve());
api.alarms.create('policy',{periodInMinutes:1});
api.alarms.create('website',{periodInMinutes:1});
update().catch(console.error);
