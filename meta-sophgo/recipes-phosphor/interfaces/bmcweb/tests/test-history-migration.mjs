// SPDX-License-Identifier: Apache-2.0
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { spawnSync } from 'node:child_process';
const [platformRoot, installedPam] = process.argv.slice(2);
const unit = readFileSync(
  platformRoot + '/recipes-phosphor/users/phosphor-user-manager/20-dongshan-history.conf',
  'utf8'
);
const expression = unit.match(/ExecStartPre=\/bin\/sed -i -E "([^"]+)"/)[1];
const current = readFileSync(installedPam, 'utf8');
assert.match(current, /pam_pwhistory\.so.*enforce_for_root.*remember=5/);
let count = 1;
console.log('PASS installed PAM enforces history 5 including root');
for (const retained of [0, 1, 2, 3, 4, 5, 8, 50, 255]) {
  const input = current.replace(/remember=\d+/, 'remember=' + retained);
  const result = spawnSync('/bin/sed', ['-E', expression], {
    input, encoding: 'utf8', timeout: 2000, killSignal: 'SIGKILL',
  });
  assert.equal(result.status, 0);
  const actual = Number(result.stdout.match(/pam_pwhistory\.so.*remember=(\d+)/)[1]);
  assert.equal(actual, Math.max(5, retained));
  console.log('PASS retained history ' + retained + ' migrates to ' + actual);
  count++;
}
const whitelist = readFileSync(
  platformRoot + '/recipes-phosphor/initrdscripts/files/dongshan-security-whitelist',
  'utf8'
);
assert.ok(whitelist.includes('/etc/security/opasswd\n'));
assert.ok(whitelist.includes('/var/lib/bmcweb/security-permissions\n'));
assert.ok(!whitelist.split('\n').includes('/var/lib/bmcweb'));
console.log('PASS history and permissions preserved without preserving web sessions');
console.log(++count + ' checks passed');
