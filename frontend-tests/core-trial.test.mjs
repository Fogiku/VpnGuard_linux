import test from 'node:test';
import assert from 'node:assert/strict';
import {trialCard} from '../web/core-trial.js';
import {tailCard,connectionFile} from '../web/tailscale.js';

test('trial success does not imply activation or transfer of routes',()=>{
  const r={release:'test',arch:'arm64',state:'running'};
  assert.match(trialCard(r,String),/id="core-trial-run"[^>]*disabled/);
  const html=trialCard({...r,state:'passed',inventory:{profiles:3,activeRules:4,clients:1,review:['exits','applications','policies']}},String);
  for(const label of ['104','64','не разрешает замену','выходы вне direct','приложения и сервисы','резервы и политики']) assert.ok(html.includes(label));
  assert.doesNotMatch(html,/disabled/);
});

test('separate Linux terminal uses existing account without diagnostic command or token',()=>{
  const info={network:'direct',ssh:'192.168.1.2:38474',hostKey:'ssh-ed25519 example',login:'operator'};
  const data=connectionFile(info,'private');
  assert.equal(data.ssh.user,'operator');
  assert.equal(data.ssh.mode,'openssh');
  assert.equal(data.ssh.command,undefined);
  assert.equal(data.commands,undefined);
  assert.ok(!JSON.stringify(data).includes('private'));
  assert.match(tailCard({tailWeb:true},{state:'missing'},String),/data-tail="openssh"/);
  for(const p of [{running:true},{tailBlocked:true},{enabled:true},{tailWeb:false}])assert.doesNotMatch(tailCard({tailWeb:true,...p},{state:'missing'},String),/data-tail="openssh"/);
});
