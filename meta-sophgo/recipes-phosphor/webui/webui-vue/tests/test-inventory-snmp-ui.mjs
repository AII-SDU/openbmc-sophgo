// SPDX-License-Identifier: Apache-2.0
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { createRequire } from 'node:module';

const [source, web] = process.argv.slice(2);
const require = createRequire(web + '/package.json');
const compiler = require('vue-template-compiler');
let checks = 0;
function check(value, name) {
  assert.ok(value, name);
  console.log('PASS', name);
  checks++;
}
async function rejects(call, name) {
  await assert.rejects(call);
  console.log('PASS', name);
  checks++;
}
function moduleUrl(value) {
  return 'data:text/javascript;base64,' + Buffer.from(value).toString('base64');
}
const snmp = await import(moduleUrl(readFileSync(source + '/snmpTrapConfig.js', 'utf8')));
const inventorySource = readFileSync(source + '/inventoryCollection.js', 'utf8');
const inventoryUrl = moduleUrl(inventorySource);
const { loadInventoryCollection } = await import(inventoryUrl);
const secrets = {
  AuthenticationPassword: 'Fixture-auth-1234',
  PrivacyPassword: 'Fixture-privacy-5678',
};
const draft = { ...snmp.emptyDestination(), Address: '192.0.2.10', UserName: 'monitor', ...secrets };
const empty = { Revision: '0', Destinations: [] };
const added = snmp.updatePayload(empty, draft, null, false);
check(added.Destinations[0].Version === 'v3' && added.Destinations[0].Port === 162,
  'SNMPv3 authPriv is the default, with UDP 162');
check(added.Destinations[0].AuthenticationPassword === secrets.AuthenticationPassword,
  'new credentials are sent only in the HTTPS body');
check(!Object.hasOwn(draft, 'Id') && empty.Destinations.length === 0,
  'preparing an update does not mutate current form/configuration');
const publicEntry = {
  Id: '0123456789abcdef', Address: '192.0.2.10', Port: 162, Version: 'v3',
  Enabled: true, UserName: 'monitor', AuthenticationConfigured: true, PrivacyConfigured: true,
};
const state = { Revision: 'fixture-revision', Destinations: [publicEntry] };
const edited = snmp.updatePayload(state, { ...snmp.emptyDestination(), ...publicEntry, Port: 2162 }, publicEntry.Id, false);
check(!Object.hasOwn(edited.Destinations[0], 'AuthenticationPassword') &&
  !Object.hasOwn(edited.Destinations[0], 'PrivacyPassword'), 'blank edit credentials remain server-side');
check(!Object.hasOwn(edited.Destinations[0], 'AuthenticationConfigured'), 'GET-only metadata is not PATCHed back as a writable property');
check(edited.Revision === state.Revision, 'optimistic revision is sent with the replacement');
await rejects(async () => snmp.updatePayload(empty, { ...draft, PrivacyPassword: '' }, null, false), 'new v3 destination needs both passwords');
await rejects(async () => snmp.updatePayload(state, { ...publicEntry, UserName: 'newuser' }, publicEntry.Id, false), 'changing username requires fresh credentials');
await rejects(async () => snmp.updatePayload(empty, { ...draft, PrivacyPassword: secrets.AuthenticationPassword }, null, false), 'identical v3 passwords rejected');
for (const value of ['192.0.2.1\nrocommunity public', 'http://192.0.2.1', '0.0.0.0', '224.0.0.1', '255.255.255.255', '::', 'ff02::1', 'fe80::1', 'receiver.example']) {
  await rejects(async () => snmp.normalizeAddress(value), 'unsafe/non-unicast receiver rejected: ' + value.split('\n')[0]);
}
check(snmp.normalizeAddress('2001:db8:0:0::10') === '2001:db8::10', 'IPv6 duplicate comparisons use canonical addresses');
for (const port of [0, -1, 65536, 1.5, 'bad']) {
  await rejects(async () => snmp.destinationRequest({ ...draft, Port: port }), 'invalid Trap port rejected: ' + port);
}
await rejects(async () => snmp.updatePayload(state, draft, null, false), 'duplicate receiver endpoint is not added');
const legacy = { ...snmp.emptyDestination(), Version: 'v2c', Address: '192.0.2.20', Community: 'Fixture-community-1234' };
await rejects(async () => snmp.updatePayload(empty, legacy, null, false), 'v2c needs explicit risk acknowledgement');
const legacyPayload = snmp.updatePayload(empty, legacy, null, true);
check(legacyPayload.AllowInsecure && legacyPayload.Destinations[0].Community === legacy.Community,
  'explicit v2c emits only its community fields');
check(!Object.hasOwn(legacyPayload.Destinations[0], 'UserName'), 'v2c does not send stale v3 fields');
check(snmp.removePayload(state, publicEntry.Id, false).Destinations.length === 0,
  'last destination can be removed without inventing a fallback receiver');
const uri = snmp.networkProtocol + '/Oem/DongShan/SNMPTraps';
const discovered = await snmp.discoverTrapConfiguration({
  get: async (path) => ({ data: path === snmp.networkProtocol ?
    { Oem: { DongShan: { SNMPTraps: { '@odata.id': uri } } } } : state }),
});
check(discovered.uri === uri && discovered.state === state, 'Trap resource is discovered from NetworkProtocol OEM link');
await rejects(() => snmp.discoverTrapConfiguration({ get: async () => ({ data: {} }) }), 'old firmware without configuration backend reports an error');
await rejects(() => snmp.discoverTrapConfiguration({ get: async () => ({ data: {
  Oem: { DongShan: { SNMPTraps: { '@odata.id': 'https://untrusted.invalid/' } } },
} }) }), 'discovery cannot send credentials to an external URL');
const applied = { ...state, Applied: true };
const verified = await snmp.applyTrapConfiguration({ put: async () => ({ data: applied }), get: async () => ({ data: state }) }, uri, edited);
check(verified === state, 'save succeeds only after service confirmation and configuration readback');
await rejects(() => snmp.applyTrapConfiguration({ put: async () => ({ data: state }) }, uri, edited), 'unconfirmed service application is not shown as success');
await rejects(() => snmp.applyTrapConfiguration({ put: async () => ({ data: applied }), get: async () => ({ data: { ...state, Revision: 'changed' } }) }, uri, edited), 'concurrent readback change is reported');
await rejects(() => snmp.applyTrapConfiguration({ put: async () => { throw new Error('denied'); } }, uri, edited), 'permission/application errors propagate to the page');

const collection = '/redfish/v1/Systems/system/Processors';
const cpu = { Id: 'cpu0', Model: 'fixture CPU', TotalCores: 64, TotalThreads: 64, Status: { State: 'Enabled', Health: 'OK' } };
let replies = new Map();
const calls = [];
const api = { get: async (path) => {
  calls.push(path);
  const result = replies.get(path);
  if (result instanceof Error || result === undefined) throw result || new Error('missing fixture');
  return { data: result };
} };
replies = new Map([[collection, { Members: [{ '@odata.id': collection + '/cpu0' }] }], [collection + '/cpu0', cpu]]);
const loaded = await loadInventoryCollection(api, collection);
check(loaded.items[0].data.TotalCores === 64 && loaded.failedCount === 0, 'real collection member values are retained');
replies.set(collection, { Members: [{ '@odata.id': collection + '/cpu0' }, { '@odata.id': collection + '/cpu1' }] });
const partial = await loadInventoryCollection(api, collection);
check(partial.items.length === 1 && partial.failedCount === 1, 'one failed member does not hide available CPUs');
replies.set(collection, { Members: [] });
check((await loadInventoryCollection(api, collection)).items.length === 0, 'empty host inventory remains empty, not fake CPUs');
replies.set(collection, { Members: [{ '@odata.id': 'https://untrusted.invalid/' }] });
const foreign = await loadInventoryCollection(api, collection);
check(foreign.failedCount === 1 && !calls.includes('https://untrusted.invalid/'), 'foreign collection member is not requested');
replies.set(collection, { Members: [{ '@odata.id': collection + '/%2e%2e' }] });
check((await loadInventoryCollection(api, collection)).failedCount === 1 && !calls.includes(collection + '/%2e%2e'),
  'encoded traversal is not followed as an inventory member');
replies.set(collection, { Members: [], 'Members@odata.nextLink': collection + 'Other' });
await rejects(() => loadInventoryCollection(api, collection), 'pagination cannot escape to a similarly named resource');
replies.set(collection, { Members: [], 'Members@odata.nextLink': collection });
await rejects(() => loadInventoryCollection(api, collection), 'cyclic inventory pagination rejected');
replies.set(collection, { Members: [{ '@odata.id': collection + '/cpu0' }], 'Members@odata.nextLink': collection + '?page=2' });
replies.set(collection + '?page=2', { Members: [{ '@odata.id': collection + '/cpu1' }] });
replies.set(collection + '/cpu1', { ...cpu, Id: 'cpu1' });
check((await loadInventoryCollection(api, collection)).items.length === 2, 'paginated inventory includes all reported CPUs');
replies.set(collection, { Members: null });
await rejects(() => loadInventoryCollection(api, collection), 'malformed collection does not silently look empty');

globalThis.dongshanFixtureApi = api;
async function store(name) {
  const code = readFileSync(web + '/src/store/modules/HardwareStatus/' + name + '.js', 'utf8')
    .replace(/import api from ['"]@\/store\/api['"];?/, 'const api = globalThis.dongshanFixtureApi;')
    .replace(/import i18n from ['"]@\/i18n['"];?/, 'const i18n = {t: (value) => value};')
    .replace(/import \{ loadInventoryCollection \} from ['"][^'"]+['"];?/, 'const {loadInventoryCollection} = await import(' + JSON.stringify(inventoryUrl) + ');');
  const { default: module } = await import(moduleUrl(code));
  const state = structuredClone(module.state);
  const commit = (mutation, value) => module.mutations[mutation](state, value);
  return { module, state, commit };
}
const processorStore = await store('ProcessorStore');
replies = new Map([[collection, { Members: [{ '@odata.id': collection + '/cpu0' }] }], [collection + '/cpu0', cpu]]);
await processorStore.module.actions.getProcessorsInfo({ commit: processorStore.commit });
check(processorStore.state.processors[0].model === cpu.Model && processorStore.state.processors[0].totalCores === cpu.TotalCores,
  'production processor store maps CPU model and core count');
replies.set(collection, new Error('unavailable'));
await processorStore.module.actions.getProcessorsInfo({ commit: processorStore.commit });
check(processorStore.state.loadError && processorStore.state.processors.length === 0, 'processor API error is visible and stale records are cleared');
const memoryStore = await store('MemoryStore');
const memoryCollection = '/redfish/v1/Systems/system/Memory';
replies = new Map([
  [memoryCollection, { Members: [{ '@odata.id': memoryCollection + '/dimm0' }] }],
  [memoryCollection + '/dimm0', { Id: 'dimm0', CapacityMiB: 65536, OperatingSpeedMhz: 3200,
    MemoryType: 'DRAM', MemoryDeviceType: 'DDR4', Manufacturer: 'fixture vendor', Model: 'fixture DIMM',
    Status: { State: 'Enabled', Health: 'OK' } }],
]);
await memoryStore.module.actions.getDimms({ commit: memoryStore.commit });
check(memoryStore.state.dimms[0].capacityMiB === 65536 && memoryStore.state.dimms[0].operatingSpeedMhz === 3200,
  'production memory store preserves MiB capacity and MHz speed');
check(memoryStore.state.dimms[0].memoryDeviceType === 'DDR4' && memoryStore.state.dimms[0].model === 'fixture DIMM',
  'production memory store exposes DIMM technology, manufacturer and model');
replies.set(memoryCollection, { Members: [] });
await memoryStore.module.actions.getDimms({ commit: memoryStore.commit });
check(memoryStore.state.dimms.length === 0 && !memoryStore.state.loadError, 'no host DIMMs differs from an API failure');
replies.set(memoryCollection, new Error('permission denied'));
await memoryStore.module.actions.getDimms({ commit: memoryStore.commit });
check(memoryStore.state.loadError, 'memory API denial is not swallowed as a successful empty collection');

for (const file of [source + '/SnmpTraps.vue',
  ...['Inventory', 'InventoryTableProcessors', 'InventoryTableDimmSlot'].map((name) => web + '/src/views/HardwareStatus/Inventory/' + name + '.vue')]) {
  const component = compiler.parseComponent(readFileSync(file, 'utf8'));
  check(compiler.compile(component.template.content).errors.length === 0, file.split('/').pop() + ' compiles with Vue 2');
}
const parent = readFileSync(web + '/src/views/HardwareStatus/Inventory/Inventory.vue', 'utf8');
check(/^import TableProcessors/m.test(parent) && /^import TableDimmSlot/m.test(parent), 'CPU and DIMM components are actually registered');
check(!parent.includes('fansTablePromise') && !parent.includes('assemblyTablePromise') && !parent.includes('powerSuppliesTablePromise'),
  'inventory loader no longer waits for disabled child tables');
const page = readFileSync(source + '/SnmpTraps.vue', 'utf8');
check((page.match(/type="password"/g) || []).length === 3, 'authentication, privacy and community inputs are masked');
check(!page.includes('localStorage') && !page.includes('console.log'), 'Trap credentials are not persisted in browser storage or logs');
check(page.includes('this.clearSecrets()') && page.includes('beforeDestroy'), 'form secrets are cleared after operations and on navigation');
console.log(checks + ' checks passed');
