import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import vm from 'node:vm';

test('invitation is stripped, then only fixed HTTPS probes without credentials or ticket', async () => {
  const script = await fs.readFile(new URL('../web/core-join.js',import.meta.url),'utf8');
  const message = {}, steps = {}, requests = [], window = {};
  window.top = window;
  let polls = 0, stripped = false;
  await vm.runInNewContext(script,{
    window, AbortSignal,
    document:{getElementById:id => id === 'message' ? message : steps},
    location:{hash:'#ticket',pathname:'/core-join.html'},
    history:{replaceState:(_,__,p) => {stripped = p === '/core-join.html';}},
    setTimeout:f => f(),
    fetch:async (url,options) => {
      if (url === '/core-join') {
        assert.equal(stripped,true);
        assert.equal(options.headers['X-VG-Participant'],'ticket');
        return {ok:true,json:async () => ({state:++polls === 1 ? 'waiting' : 'start'})};
      }
      requests.push({url,options,polls});
      return {};
    }
  });
  assert.equal(steps.value,10);
  assert.equal(requests.length,20);
  for (const {url,options,polls} of requests) {
    assert.equal(polls,2);
    assert.match(url,/^https:\/\/(1\.1\.1\.1|1\.0\.0\.1)\/cdn-cgi\/trace\?vg=\d$/);
    assert.equal(options.credentials,'omit');
    assert.equal(options.referrerPolicy,'no-referrer');
    assert.equal(options.mode,'no-cors');
    assert.equal(options.redirect,'follow');
    assert.equal(options.headers,undefined);
  }
});
