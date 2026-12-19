// SPDX-License-Identifier: Apache-2.0
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { createRequire } from 'node:module';

const [sourceDirectory, webSource] = process.argv.slice(2);
const require = createRequire(webSource + '/package.json');
const compiler = require('vue-template-compiler');
let passed = 0;
function check(value, name) {
  assert.ok(value, name);
  console.log('PASS', name);
  passed++;
}
global.window = new EventTarget();
const source = readFileSync(sourceDirectory + '/securityReauthentication.js', 'utf8');
const { requestSecurityReauthentication: request, needsSecurityReauthentication: needs } =
  await import('data:text/javascript;base64,' + Buffer.from(source).toString('base64'));
const forbidden = {
  response: { status: 403, data: { error: { code: 'DongShan.Security.ReauthenticationRequired' } } },
  config: {},
};
check(needs(forbidden), 'only explicit step-up denial requests verification');
check(!needs({ ...forbidden, response: { status: 401 } }), 'login failure does not trigger step-up');
check(!needs({ ...forbidden, response: { status: 403, data: {} } }), 'normal forbidden does not trigger step-up');
check(!needs({ ...forbidden, config: { _securityRetried: true } }), 'at most one automatic retry');
check(!needs({}), 'network failure handled without exception');
let received;
let events = 0;
window.addEventListener('dongshan-security-reauthenticate', (event) => {
  received = event.detail;
  events++;
});
const first = request();
const second = request();
check(first === second && events === 1, 'concurrent requests share one verification dialog');
received.resolve();
await Promise.all([first, second]);
const third = request();
check(events === 2, 'new verification after completed dialog');
received.reject(new Error('Cancelled'));
await assert.rejects(third, /Cancelled/);
passed++;
console.log('PASS cancellation rejects pending mutation');
const fourth = request();
check(events === 3, 'cancellation does not leave stale pending dialog');
received.resolve();
await fourth;
for (const name of ['SecurityCenter.vue', 'SecurityReauthentication.vue']) {
  const file = compiler.parseComponent(readFileSync(sourceDirectory + '/' + name, 'utf8'));
  const result = compiler.compile(file.template.content);
  check(result.errors.length === 0, name + ' Vue 2 template compiles');
}
const modal = readFileSync(sourceDirectory + '/SecurityReauthentication.vue', 'utf8');
check(modal.includes('type="password"'), 'second authentication input is masked');
check(!source.includes('localStorage') && !modal.includes('localStorage'), 'verification secrets not saved in localStorage');
console.log(passed + ' checks passed');
