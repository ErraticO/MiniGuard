'use strict';
// Run with: node --test tests/test_management_i18n.cjs
const {test}=require('node:test');
const assert=require('node:assert/strict');
const fs=require('node:fs');
const path=require('node:path');
const vm=require('node:vm');
const staticDir=path.join(__dirname,'../src/miniguard/management/static');
const source=fs.readFileSync(path.join(staticDir,'i18n.js'),'utf8');
function load({stored,languages=['en-US'],storageThrows=false}={}) {
  const nodes=[];
  const document={documentElement:{},title:'',querySelectorAll(selector){return nodes.filter(node=>selector==='[data-i18n-bound]'?node.bound:selector==='[data-language-select]'?node.selector:false);},dispatchEvent(){}};
  const window={document,navigator:{languages},localStorage:{getItem(){if(storageThrows)throw Error();return stored;},setItem(key,value){if(storageThrows)throw Error();stored=value;}},addEventListener(){}};
  vm.runInNewContext(source,{window,Event:class{}});
  return {I:window.MiniGuardI18n,nodes,document,get stored(){return stored;}};
}
function node(value='') {return {textContent:'',value,attributes:{},setAttribute(key,value){this.attributes[key]=value;if(key==='data-i18n-bound')this.bound=true;}};}
test('automatic language follows ordered browser preferences and falls back to Chinese',()=>{
  const {I}=load();
  assert.equal(I.resolve('auto',['fr-FR','ja-JP','en-US']),'ja');
  assert.equal(I.resolve('auto',['zh-TW','en']),'zh-CN');
  assert.equal(I.resolve('auto',['de-DE']),'zh-CN');
  assert.equal(I.resolve('ja',['en-US']),'ja');
  assert.equal(load({stored:'bad',languages:[]}).I.locale,'zh-CN');
});
test('all catalogs have identical keys and interpolation parameters',()=>{
  const {I}=load();
  for(const locale of ['en','ja']) {
    assert.deepEqual(Object.keys(I.catalogs[locale]),Object.keys(I.catalogs['zh-CN']));
    for(const [key,value]of Object.entries(I.catalogs[locale])) {
      assert.ok(value,key);
      const params=text=>Array.from(text.matchAll(/\{(\w+)\}/g),match=>match[1]).sort();
      assert.deepEqual(params(value),params(key),`${locale}: ${key}`);
    }
  }
});
test('switching updates marked text and attributes but preserves inputs and opaque content',()=>{
  const state=load();const {I,nodes,document}=state;
  const label=node(),input=node('unsaved 私钥 / 访问密钥'),content=node();
  nodes.push(label,input,content);
  I.bind(label,I.message('名称'));
  I.bind(input,I.message('搜索规则名称'),'placeholder');
  I.bind(content,'私钥 / 访问密钥');
  I.setLanguage('ja');
  assert.equal(label.textContent,'名前');
  assert.equal(input.value,'unsaved 私钥 / 访问密钥');
  assert.equal(input.attributes.placeholder,'ルール名を検索');
  assert.equal(content.textContent,'私钥 / 访问密钥');
  assert.equal(document.documentElement.lang,'ja');
  assert.equal(state.stored,'ja');
  I.setLanguage('en');assert.equal(label.textContent,'Name');
});
test('prose boundary handles exact messages and browser templates, not arbitrary content',()=>{
  const {I}=load();
  assert.match(I.text(I.prose('管理配置已被外部修改，请手动核对。')),/modified externally/);
  assert.match(I.text(I.prose('请在 edge 中手动停用或移除 MiniGuard 扩展。')),/edge/);
  assert.equal(I.prose('unknown backend prose'),'unknown backend prose');
  const unsafe='<img src=x onerror=alert(1)>';
  const target=node();I.bind(target,I.message('{name}保护',{name:unsafe}));
  assert.equal(target.textContent,`Protect ${unsafe}`);
});
test('stable error codes take priority and legacy errors are localized',()=>{
  const {I}=load();
  assert.match(I.text(I.error({error_code:'http_401',error:'internal details'},401)),/Pair again/);
  assert.match(I.text(I.error({error:'CSRF validation failed'},403)),/Request denied/);
  I.setLanguage('ja');assert.match(I.text(I.error({error_code:'operation_failed'},500)),/操作に失敗/);
  assert.doesNotThrow(()=>load({storageThrows:true}).I.setLanguage('en'));
});
// Minimal DOM for exercising the management app without a browser dependency.
function loadRules(locale='en') {
  class Element {
    constructor(tag){this.tagName=tag;this.children=[];this.attributes={};this.value='';this.textContent='';this.style={};this.dataset={};this.hidden=false;}
    append(...children){this.children.push(...children);if(this.tagName==='select'&&!this.value)this.value=children[0]?.value||'';}
    replaceChildren(...children){this.children=children;}
    setAttribute(key,value){this.attributes[key]=value;}
    removeAttribute(key){delete this.attributes[key];}
    addEventListener(key,fn){this['on'+key]=fn;}
    showModal(){this.open=true;}
    close(){this.open=false;}
  }
  const nodes=[],selectors=new Map();
  const document={documentElement:{},createElement(tag){const n=new Element(tag);nodes.push(n);return n;},querySelector(selector){if(!selectors.has(selector))selectors.set(selector,new Element('div'));return selectors.get(selector);},querySelectorAll(selector){return selector==='[data-i18n-bound]'?nodes.filter(n=>Object.hasOwn(n.attributes,'data-i18n-bound')):[];},dispatchEvent(){}};
  const window={document,navigator:{languages:[locale]},localStorage:{getItem(){return locale;},setItem(){}},addEventListener(){}};
  const requests=[],confirmations=[];
  const state={window,document,Node:Element,Event:class{},setInterval(){},setTimeout(){},clearTimeout(){},confirm(text){confirmations.push(text);return state.confirmResult;},confirmResult:true,requests,confirmations};
  state.fetch=async(url,options={})=>{
    if(url==='/api/session')return {ok:false,status:401,json:async()=>({})};
    if(url.startsWith('/api/dictionaries/'))return {ok:true,json:async()=>({items:[]})};
    const body=JSON.parse(options.body);requests.push(body);
    if(state.failure)return {ok:false,status:409,json:async()=>({error_code:'configuration_conflict'})};
    state.data={...state.data,...body,version:'v'+(requests.length+1)};
    return {ok:true,json:async()=>state.data};
  };
  vm.createContext(state);vm.runInContext(source,state);
  vm.runInContext(fs.readFileSync(path.join(staticDir,'app.js'),'utf8'),state);
  state.I=window.MiniGuardI18n;
  state.render=async data=>{state.data=data;state.host=new Element('main');vm.runInContext('config=globalThis.data',state);state.host=await vm.runInContext('ruleList(globalThis.host).then(()=>globalThis.host)',state);};
  state.descendants=function walk(parent){return parent.children.flatMap(child=>[child,...walk(child)]);};
  state.switches=()=>state.descendants(state.host).filter(n=>n.attributes.role==='switch');
  state.click=button=>button.onclick({currentTarget:button});
  return state;
}
function rulesConfig(){return {version:'v1',builtin_rules:[
  ...['private_key','anthropic_key','openai_key','github_token','aws_access_key','google_api_key','slack_token','bearer_token'].map(id=>({id:'secret.'+id,name:'后端密钥名称',action:'block',high_risk:true})),
  ...['password.json_field','password.kv_assignment','account.json_field','account.kv_assignment','format.email','format.phone_cn'].map(id=>({id,name:'后端规则名称',action:'mask',high_risk:false}))
],builtin_rule_states:{'format.email':false},rules:[{id:'custom',name:'私钥 / 访问密钥',pattern:'DEMO',enabled:true,action:'mask',entry_types:[]}],exceptions:[],allowed_destinations:[]};}
test('built-in catalog renders individual localized switches; dictionaries are not switches',async()=>{
  const s=loadRules();await s.render(rulesConfig());
  assert.equal(s.switches().length,15);
  assert.equal(s.switches()[0].attributes['aria-checked'],'true');
  assert.equal(s.switches()[12].attributes['aria-checked'],'false');
  assert.match(s.switches()[1].attributes['aria-label'],/Anthropic access key/);
  s.I.setLanguage('ja');assert.match(s.switches()[1].attributes['aria-label'],/Anthropicアクセスキー/);
  s.I.setLanguage('zh-CN');assert.match(s.switches()[1].attributes['aria-label'],/Anthropic 访问密钥/);
  assert.match(s.switches()[14].attributes['aria-label'],/私钥 \/ 访问密钥/); // user names remain opaque
});
test('high-risk cancellation does not save; confirmation sends complete states with expected version',async()=>{
  const s=loadRules();await s.render(rulesConfig());s.confirmResult=false;
  await s.click(s.switches()[0]);assert.equal(s.requests.length,0);assert.equal(s.switches()[0].attributes['aria-checked'],'true');
  assert.match(s.confirmations[0],/without protection/);
  s.confirmResult=true;await s.click(s.switches()[0]);
  const payload=s.requests[0];assert.equal(payload.expected_version,'v1');assert.equal(Object.keys(payload.builtin_rule_states).length,14);
  assert.equal(payload.builtin_rule_states['secret.private_key'],false);assert.equal(payload.builtin_rule_states['secret.anthropic_key'],true);assert.equal(payload.builtin_rule_states['format.email'],false);
  assert.equal(s.switches()[0].attributes['aria-checked'],'false');
  await s.click(s.switches()[0]);assert.equal(s.confirmations.length,2);assert.equal(s.requests[1].expected_version,'v2');
  assert.equal(s.requests[1].builtin_rule_states['secret.private_key'],true);
});
test('ordinary built-ins toggle without confirmation; regex switches preserve other fields and editor enabled',async()=>{
  const s=loadRules();await s.render(rulesConfig());await s.click(s.switches()[12]);
  assert.equal(s.confirmations.length,0);assert.equal(s.requests[0].builtin_rule_states['format.email'],true);
  const before={...s.data.rules[0]};await s.click(s.switches()[14]);
  assert.deepEqual(JSON.parse(JSON.stringify(s.requests[1].rules)),[{...before,enabled:false}]);
  assert.equal(s.requests[1].expected_version,'v2');assert.equal(s.switches()[14].attributes['aria-checked'],'false');
  const edit=s.descendants(s.host).find(n=>n.tagName==='button'&&n.textContent==='Edit');await s.click(edit);
  const checkbox=s.descendants(s.document.querySelector('#drawer-body')).find(n=>n.type==='checkbox');assert.equal(checkbox.checked,false);
});
test('failed versioned save leaves switches unchanged and reports localized conflict',async()=>{
  const s=loadRules();await s.render(rulesConfig());s.failure=true;
  await s.click(s.switches()[12]);assert.equal(s.switches()[12].attributes['aria-checked'],'false');assert.equal(s.switches()[12].disabled,false);
  await s.click(s.switches()[14]);assert.equal(s.switches()[14].attributes['aria-checked'],'true');
  assert.equal(s.requests[1].expected_version,'v1');assert.match(s.document.querySelector('#notice').textContent,/Configuration conflict/);
});
test('every literal UI message key exists, content samples remain untranslated',()=>{
  const {I}=load();const app=fs.readFileSync(path.join(staticDir,'app.js'),'utf8');
  for(const match of app.matchAll(/\bm\('([^']+)'/g))assert.ok(Object.hasOwn(I.catalogs.en,match[1]),match[1]);
  assert.ok(app.includes("'请联系 demo@example.invalid'"));
  assert.ok(app.includes("'请检查 DEMO-2026-001 的状态'"));
  assert.ok(!app.includes('innerHTML'));
});
