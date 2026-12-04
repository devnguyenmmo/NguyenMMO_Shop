// Run the actual rendered product-editor script with 50 visible rows / 20,001 IDs.
const fs=require('node:fs'),vm=require('node:vm'),assert=require('node:assert/strict');
const source=fs.readFileSync(0,'utf8');
const nodes={},classList={add(){},remove(){},toggle(){}};
function node(id){return nodes[id] ||= {value:id==='accountsPerPageSelect'?'50':'',textContent:'',innerHTML:'',disabled:false,
  classList,addEventListener(type,callback){this[type]=callback;},setAttribute(){},querySelectorAll(){return [];}};}
const rows=Array.from({length:50},(_,i)=>{
  const row={dataset:{accountId:String(i+1),uid:`box${i}@example.test`,liveStatus:'pending'},isConnected:true,classList,
    remove(){this.isConnected=false;}};
  const checkbox={value:String(i+1),checked:false,addEventListener(){},closest:()=>row};
  const badge={classList,textContent:'',setAttribute(){},removeAttribute(){},closest:()=>row};
  const cell={querySelector:()=>badge,closest:()=>row};
  row.querySelector=selector=>selector==='.admin-account-checkbox'?checkbox:cell;
  return row;
});
const document={
  getElementById:node,
  addEventListener(type,callback){callback();},
  querySelectorAll(selector){
    if(selector==='.admin-account-row'||selector==='.admin-account-row:not(.d-none)')return rows;
    if(selector==='.admin-account-checkbox')return rows.map(row=>row.querySelector(selector));
    return [];
  },
};
const checked=[];let idPages=0;
let uploadLines=0,settingsSaved=0,uploadRequests=0,redirect='',failUploadAt=null;
class FormDataFixture {
  constructor(){this.fields=new Map([['csrf_token','fixture']]);}
  set(key,value){this.fields.set(key,value);}
  get(key){return this.fields.get(key);}
}
async function fetch(url,options={}){
  if(options.body instanceof FormDataFixture) {
    assert.equal(options.body.get('accounts_text'),'');settingsSaved++;
    return {ok:true,headers:{get:()=>'application/json'},json:async()=>({success:true,redirect:'/admin/catalog#products'})};
  }
  if(url.includes('/accounts/import-batch')) {
    uploadRequests++;
    const raw=JSON.parse(options.body).accounts_text,count=raw.split('\n').length;
    assert(count<=1000 && Buffer.byteLength(raw)<=512*1024);
    if(uploadRequests===failUploadAt) return {ok:false,headers:{get:()=>'application/json'},json:async()=>({success:false,message:'Fixture upload failure'})};
    uploadLines+=count;
    return {ok:true,headers:{get:()=>'application/json'},json:async()=>({success:true,stats:{inserted:count,reused:0,skipped:0}})};
  }
  if(url.includes('/accounts/ids')){
    idPages++;
    const cursor=Number(new URL(url).searchParams.get('after_id'));
    const length=Math.min(5000,20001-cursor);
    const ids=Array.from({length},(_,i)=>cursor+i+1);
    return {ok:true,headers:{get:()=>'application/json'},json:async()=>({ids,next_cursor:length===5000?cursor+length:null})};
  }
  const ids=JSON.parse(options.body).account_ids;
  checked.push(...ids);
  return {ok:true,headers:{get:()=>'application/json'},json:async()=>({
    results:Object.fromEntries(ids.map(id=>[id,'live'])),trashed_ids:[],counts:{ok:ids.length,die:0,error:0,skipped:0},
  })};
}
vm.runInNewContext(source,{document,fetch,URL,performance,AbortController,TextEncoder,FormData:FormDataFixture,setTimeout,clearTimeout,
  window:{location:{origin:'http://example.test',href:'http://example.test/admin/products/edit/1',assign(url){redirect=url;}}},console});
(async()=>{
  await nodes.checkAuthBtn.click();
  assert.match(nodes.checkAuthStats.textContent,/Hoàn tất/,nodes.checkAuthStats.textContent);
  assert.equal(idPages,5);
  assert.equal(checked.length,20001);
  assert.equal(new Set(checked).size,20001);
  assert.match(nodes.checkAuthStats.textContent,/20001\/20001/);
  assert.equal(nodes.checkAuthBtn.disabled,false);
  const textarea={value:Array.from({length:20001},(_,i)=>`upload${i}@example.test|`+'r'.repeat(700)).join('\n'),disabled:false};
  nodes.productEditForm.querySelector=()=>textarea;
  let prevented=false;
  await nodes.productEditForm.submit({preventDefault(){prevented=true;}});
  assert(prevented && uploadRequests>20);
  assert.equal(settingsSaved,1);
  assert.equal(uploadLines,20001);
  assert.equal(redirect,'/admin/catalog#products');
  assert.equal(nodes.productSaveButton.disabled,false);
  assert.equal(textarea.disabled,false);
  uploadRequests=0;uploadLines=0;redirect='';failUploadAt=2;
  await nodes.productEditForm.submit({preventDefault(){}});
  assert.equal(uploadRequests,2);
  assert(uploadLines>0 && uploadLines<20001);
  assert.equal(redirect,'');
  assert.match(nodes.inventoryImportProgress.textContent,/Fixture upload failure/);
  assert.match(nodes.inventoryImportProgress.textContent,/Các nhóm đã lưu được giữ lại/);
  assert.equal(nodes.productSaveButton.disabled,false);
  assert.equal(textarea.disabled,false);
  console.log('Product editor: whole-inventory check covers 20,001 IDs with only 50 rendered rows.');
  console.log('Product editor: 20,001-line upload sends bounded chunks after saving settings.');
})().catch(error=>{console.error(error);process.exitCode=1;});
