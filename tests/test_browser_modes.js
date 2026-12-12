const assert = require('node:assert/strict');
const fs = require('node:fs');
const vm = require('node:vm');

const acknowledgements = [];
const removed = [];
let rules = [];
let tabs = [];
let receive;
let disconnect;
let reconnect;
let connections = 0;
let rejectCleanup = false;
const port = {
  onMessage: {addListener: listener => { receive = listener; }},
  onDisconnect: {addListener: listener => { disconnect = listener; }},
  postMessage: value => acknowledgements.push({...value})
};
const chrome = {
  storage: {managed: {get: async () => ({
    serverURL: 'https://orbit.example', browserToken: 'test-token', localPolicy: true
  })}},
  runtime: {
    onInstalled: {addListener() {}},
    onStartup: {addListener() {}},
    connectNative: name => {
      assert.equal(name, 'com.side_forge.orbit.policy');
      connections++;
      return port;
    }
  },
  alarms: {onAlarm: {addListener() {}}, create() {}},
  tabs: {
    query: async () => [...tabs],
    remove: async id => {
      if (rejectCleanup) throw Error('Cannot close tab');
      removed.push(id);
      tabs = tabs.filter(tab => tab.id !== id);
    },
    get: async id => tabs.find(tab => tab.id === id)
  },
  declarativeNetRequest: {
    getDynamicRules: async () => rules,
    updateDynamicRules: async ({removeRuleIds, addRules}) => {
      assert.deepEqual(Array.from(removeRuleIds), rules.map(rule => rule.id));
      rules = Array.from(addRules);
    }
  }
};
const context = vm.createContext({
  chrome, URL, console: {error() {}}, clearTimeout() {},
  setTimeout: (callback, delay) => {
    assert.equal(delay, 2000);
    reconnect = callback;
  }
});
vm.runInContext(fs.readFileSync('browser/chrome/background.js', 'utf8'), context);
const idle = () => vm.runInContext('pending', context);

(async () => {
  await idle();
  assert.equal(typeof receive, 'function');
  tabs = [
    {id: 1, url: 'https://work.school.example/course', pinned: true},
    {id: 2, url: 'https://school.example.other.test/', discarded: true},
    {id: 3, url: 'https://outside.example/', incognito: true},
    {id: 4, url: 'https://school.example/', pendingUrl: 'http://outside.example/'},
    {id: 5, url: 'chrome://newtab/'}
  ];
  receive({revision: 1, epoch: 'school', mode: 'school', domains: ['school.example']});
  await idle();
  assert.deepEqual(removed, [2, 3, 4]);
  assert.deepEqual(tabs.map(tab => tab.id), [1, 5]);
  assert.equal(rules[0].action.type, 'block');
  assert.equal(rules[1].action.type, 'allow');
  assert.deepEqual(acknowledgements.pop(), {epoch: 'school', status: 'verified'});

  tabs.push({id: 6, url: 'https://social.example/'}, {id: 7, url: 'https://other.example/'});
  receive({revision: 1, epoch: 'after', mode: 'afterSchool', domains: ['social.example']});
  await idle();
  assert.deepEqual(removed, [2, 3, 4, 6]);
  assert.equal(rules.length, 1);
  assert.equal(rules[0].action.type, 'block');
  assert.deepEqual(acknowledgements.pop(), {epoch: 'after', status: 'verified'});

  rejectCleanup = true;
  tabs.push({id: 8, url: 'https://social.example/'});
  receive({revision: 1, epoch: 'after', mode: 'afterSchool', domains: ['social.example']});
  await idle();
  assert.deepEqual(acknowledgements.pop(), {epoch: 'after', status: 'failed'});

  rejectCleanup = false;
  tabs = [{id: 9, url: 'https://class.video.example/'}, {id: 10, url: 'https://other.video.example/'}];
  receive({revision: 2, epoch: 'homework', mode: 'mode-homework', allowOnly: false,
    allowDomains: ['class.video.example'], blockDomains: ['video.example']});
  await idle();
  assert.deepEqual(tabs.map(tab => tab.id), [9]);
  const priorities = Object.fromEntries(rules.map(({action, priority}) => [action.type, priority]));
  assert.ok(priorities.allow > priorities.block);

  disconnect();
  assert.equal(typeof reconnect, 'function');
  await reconnect();
  assert.equal(connections, 2);
  assert.equal(rules[0].condition.requestDomains[0], 'class.video.example');

})().catch(error => { console.error(error); process.exitCode = 1; });
