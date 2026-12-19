// Exercise the patched Vue store and component against simulated Redfish.
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { createRequire } from 'node:module';
import { resolve } from 'node:path';
import vm from 'node:vm';

const root = resolve(process.argv[2]);
const compiler = createRequire(resolve(root, 'package.json'))('vue-template-compiler');
const read = (name) => readFileSync(resolve(root, 'src', name), 'utf8');
const vue = compiler.parseComponent(read('views/HardwareStatus/PcieDevices/PcieDevices.vue'));
assert.deepEqual(compiler.compile(vue.template.content).errors, []);
const load = (src, context) => vm.runInNewContext(
  src.replace(/^import .*;$/gm, '').replace('export default ', 'result = '), context);
const page = load(vue.script.content, { BSpinner: {}, PageTitle: {} });
const collection = '/redfish/v1/Systems/system/PCIeDevices';
const device = { Id: 'pcie_0000_03_02', Manufacturer: 'Sophgo', Name: '0xabcd',
  PCIeInterface: { PCIeType: 'Gen4', LanesInUse: 8 } };
const url = collection + '/' + device.Id;
async function visit(members, fail = false) {
  const calls = [];
  const api = { async get(path) {
    calls.push(path);
    if (path === collection) return { data: { Members: members } };
    if (fail) throw Error('unavailable');
    return { data: device };
  } };
  const store = load(read('store/modules/HardwareStatus/PcieStore.js'), { api });
  const state = { ...page.data(), $store: { dispatch(action) {
    assert.equal(action, 'pcie/getPcieDevices');
    return store.actions.getPcieDevices();
  } } };
  await page.created.call(state);
  assert.equal(state.isFetching, false);
  assert.equal(state.error, fail);
  assert.deepEqual(calls, members.length ? [collection, url] : [collection]);
  return JSON.parse(JSON.stringify(state.items));
}
const members = [{ '@odata.id': url }];
assert.deepEqual(await visit(members), [{ address: '0000:03:02', manufacturer: 'Sophgo',
  name: '0xabcd', generation: 'Gen4', width: 'x8' }]);
assert.deepEqual(await visit([]), []);
assert.deepEqual(await visit(members, true), []);
console.log('PASS: Vue template, Redfish requests, device row, empty and failure states');
