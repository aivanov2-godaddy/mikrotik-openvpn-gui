import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import test from 'node:test';
import vm from 'node:vm';
const source = readFileSync(new URL('../static/bulk-users.js', import.meta.url), 'utf8');
const csv = vm.createContext({});
vm.runInContext(source.slice(0, source.indexOf('(() =>')), csv);
test('CSV accepts reordered headers, BOM, quoted commas and escaped quotes without altering passwords', () => {
  const rows = csv.parseBulkCsv('\uFEFFemail,password,username\r\nuser@example.test,"Long,unique""password",maya\r\n');
  assert.equal(rows[0].username, 'maya');
  assert.equal(rows[0].password, 'Long,unique"password');
});
test('CSV rejects malformed quoting, duplicate/unknown columns, missing cells and oversized batches', () => {
  for (const text of ['username,email,password\na,b,"open', 'username,email,password\na,b,c"d', 'username,email,password\na,b,"c"d', 'username,email,email\na,b,c', 'username,email,password,extra\na,b,c,d', 'username,email,password\na,b', 'username,email,password\n' + 'a,b,c\n'.repeat(26), 'x'.repeat(65537)]) assert.throws(() => csv.parseBulkCsv(text));
});
function node() {
  return { children: [], listeners: {}, value: '', hidden: false, disabled: false, checked: false, files: [], textContent: '', open: false,
    append(...items) {this.children.push(...items);}, prepend(...items) {this.children.unshift(...items);},
    replaceChildren(...items) {this.children = items;}, setAttribute(k,v) {this[k]=v;},
    addEventListener(k,v) {this.listeners[k]=v;}, showModal() {this.open=true;}, close() {this.open=false;}, click() {this.listeners.click?.();},
  };
}
function harness(fetch) {
  const nodes = new Map(); const get = id => { if (!nodes.has(id)) nodes.set(id,node()); return nodes.get(id); };
  get('bulk-action').value='suspend';
  const context = vm.createContext({document:{getElementById:get,createElement:node},window:{},currentRole:'owner',portalGeneration:1,csrfToken:'csrf',messages:{},userList:node(),fetch,responseJson:r=>r.json(),refreshInventory:async()=>{},initializePortal:async()=>{},TextEncoder,AbortController,URL,Blob,setTimeout});
  vm.runInContext(source,context);
  return {context,get,hook:context.window.portalBulkUsers};
}
const flush = () => new Promise(resolve=>setImmediate(resolve));
const ready = names => ({ok:true,status:200,json:async()=>({valid:true,rows:names.map(username=>({username,valid:true,account_id:'id-'+username}))})});
function select(h,names=['maya']) {
  h.hook.inventory(names.map(username=>({username,managed_by_portal:true})),['default']);
  h.get('bulk-select-visible').click();
}
test('a late preview JSON cannot expose owner targets after logout or role change', async () => {
  let resolve; const pending = new Promise(ok=>resolve=ok);
  const h = harness(async()=>({ok:true,status:200,json:()=>pending})); select(h); h.get('bulk-preview').click(); await flush();
  h.context.currentRole='client'; h.context.portalGeneration++; h.hook.reset();
  resolve({valid:true,rows:[{username:'private-owner-target',valid:true,account_id:'private-id'}]}); await flush();
  assert.equal(h.get('bulk-dialog').open,false); assert.equal(h.get('bulk-rows').children.length,0);
});
test('selection changes invalidate an in-flight preview', async () => {
  let resolve; const h=harness(()=>new Promise(ok=>resolve=ok)); select(h); h.get('bulk-preview').click(); await flush();
  h.get('bulk-clear').click(); resolve(ready(['maya'])); await flush();
  assert.equal(h.get('bulk-dialog').open,false); assert.equal(h.get('bulk-apply').disabled,true);
});
test('bulk writes bind immutable account identity, use CSRF and cannot be submitted twice', async () => {
  const calls=[];const h=harness(async(path,options)=>{calls.push({path,options});return path.endsWith('/preview')?ready(['maya']):{ok:true,status:200,json:async()=>({status:'updated'})};});
  select(h);h.get('bulk-preview').click();await flush();h.get('bulk-apply').click();await flush();
  assert.equal(calls.length,2);assert.equal(calls[1].options.headers['x-vpn-account-id'],'id-maya');assert.equal(calls[1].options.headers['x-csrf-token'],'csrf');
  assert.equal(JSON.parse(calls[1].options.body).enabled,false);
  h.get('bulk-apply').click();await flush();assert.equal(calls.length,2);
});
test('authorization failure stops a batch instead of attempting remaining users', async () => {
  const writes=[];const h=harness(async(path)=>{if(path.endsWith('/preview'))return ready(['maya','studio']);writes.push(path);return{ok:false,status:403,json:async()=>({error:'owner_required'})};});
  select(h,['maya','studio']);h.get('bulk-preview').click();await flush();h.get('bulk-apply').click();await flush();
  assert.equal(writes.length,1);assert.equal(h.get('bulk-rows').children[1].children[1].textContent,'Not attempted');
});
test('CSV credentials are sent only for explicit preview/import and never appear in preview markup', async () => {
  const calls=[];const h=harness(async(path,options)=>{calls.push({path,body:JSON.parse(options.body)});return path.endsWith('/preview')?ready(['maya']):{ok:true,status:201,json:async()=>({status:'active'})};});
  h.get('bulk-action').value='import';h.get('bulk-action').listeners.change();
  h.get('bulk-file').files=[{size:100,text:async()=> 'username,email,password\nmaya,maya@example.test,unique-secret-123\n'}];
  h.get('bulk-preview').click();await flush();assert.equal(h.get('bulk-dialog').open,true);
  assert.doesNotMatch(JSON.stringify(h.get('bulk-rows')),/unique-secret-123/);
  h.get('bulk-apply').click();await flush();assert.equal(calls[1].body.password,'unique-secret-123');
  assert.doesNotMatch(JSON.stringify(h.get('bulk-rows')),/unique-secret-123/);
});

test('CSV template cannot create an account with a predictable placeholder password', async () => {
  const h = harness(async()=>{throw new Error('no request expected');});
  let blob; h.context.URL={createObjectURL(value){blob=value;return 'blob:template';},revokeObjectURL(){}};
  h.get('bulk-template').click();
  const rows = csv.parseBulkCsv(await blob.text());
  assert.equal(rows[0].password,'');
});

test('Operator can preview and apply bulk user management but Viewer cannot start a preview', async () => {
  for (const role of ['operator', 'viewer']) {
    const calls = [];
    const h = harness(async (path,options) => { calls.push({path,options}); return path.endsWith('/preview') ? ready(['maya']) : {ok:true,status:200,json:async()=>({status:'updated'})}; });
    h.context.currentRole = role;
    select(h); h.get('bulk-preview').click(); await flush();
    if (role === 'viewer') { assert.equal(calls.length,0); assert.equal(h.get('bulk-dialog').open,false); }
    else { h.get('bulk-apply').click(); await flush(); assert.equal(calls.length,2); assert.equal(calls[1].options.headers['x-csrf-token'],'csrf'); }
  }
});
