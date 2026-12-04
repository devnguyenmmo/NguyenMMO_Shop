// Exercise the actual stream reader and UI before the final response arrives.
const assert = require('node:assert/strict');
const fs = require('node:fs');
const vm = require('node:vm');
const path = require('node:path');
const source = fs.readFileSync(path.join(__dirname, '../templates/tools/check_email.html'), 'utf8').match(/<script>([\s\S]*?)<\/script>/)[1];
const frame = event => `data: ${JSON.stringify(event)}\n\n`;

function streamResponse(chunks, beforeRead = () => {}) {
  let index=0;
  return {ok:true,headers:{get:()=>'text/event-stream'},body:{getReader:()=>({
    async read() {
      beforeRead(index);
      return index<chunks.length ? {value:new TextEncoder().encode(chunks[index++]),done:false} : {done:true};
    },
  })}};
}

async function run(lines, fetchImpl, clipboard = {writeText:async()=>{}}) {
  const nodes = {};
  const document = {
    getElementById(id) { return nodes[id] ||= {value:'',textContent:'',disabled:false,
      append(text) { this.textContent+=text; }}; },
    querySelector() { return {content:'csrf-fixture'}; },
  };
  vm.runInNewContext(source,{document,fetch:(...args)=>fetchImpl(...args,nodes),navigator:{clipboard},
    TextEncoder,TextDecoder,Uint8Array,AbortController,setTimeout,clearTimeout});
  nodes['email-input'].value=lines.join('\n');
  await nodes['check-btn'].onclick();
  return nodes;
}

(async () => {
  const lines=Array.from({length:5000},(_,i)=>`box${i%50}@example.test|password|refresh|client|extra`);
  let requests=0;
  let nodes=await run(lines,async (url,request,dom)=>{
    requests++;
    assert.equal(url,'/tools/api/check-email');
    assert.equal(request.headers.Accept,'text/event-stream');
    assert.equal(request.headers['X-CSRFToken'],'csrf-fixture');
    assert.deepEqual(JSON.parse(request.body).lines,lines);
    return streamResponse([
      frame({type:'start',total:5000})+frame({type:'result',index:0,status:'live'}),
      lines.slice(1).map((_,i)=>frame({type:'result',index:i+1,status:'live'})).join('')+frame({type:'done'}),
    ],index=>{
      if(index===1) {
        assert.equal(dom.progress.textContent,'1 / 5000');
        assert.equal(dom['live-count'].textContent,1);
        assert.equal(dom.results.textContent,`LIVE\t${lines[0]}\n`);
        assert.equal(dom['check-btn'].disabled,true);
      }
    });
  });
  assert.equal(requests,1);
  assert.equal(nodes.progress.textContent,'5000 / 5000');
  assert.equal(nodes['live-count'].textContent,5000);
  assert.equal(nodes['email-input'].disabled,false);
  assert.equal(nodes.results.textContent,lines.map(x=>`LIVE\t${x}\n`).join(''));

  let copied='';
  const short=['first@example.test|pw|rt|client','second@example.test|pw|rt|client'];
  nodes=await run(short,async()=>{
    const wire=frame({type:'result',index:1,status:'die'})+frame({type:'result',index:1,status:'die'})+
      frame({type:'result',index:0,status:'live'})+frame({type:'done'});
    return streamResponse(Array.from({length:Math.ceil(wire.length/7)},(_,i)=>wire.slice(i*7,i*7+7)));
  },{writeText:async text=>{copied=text;}});
  assert.equal(nodes['die-count'].textContent,1);
  await nodes['copy-btn'].onclick();
  assert.equal(copied,`LIVE\t${short[0]}\nDIE\t${short[1]}`);

  nodes=await run(short,async()=>streamResponse([
    frame({type:'result',index:0,status:'live'}),frame({type:'error',message:'Interrupted'}),
  ]),{writeText:async text=>{copied=text;}});
  assert.equal(nodes.progress.textContent,'1 / 2 · Chưa hoàn tất');
  assert.equal(nodes['live-count'].textContent,1);
  assert.equal(nodes['unknown-count'].textContent,0);
  assert.match(nodes['check-error'].textContent,/Interrupted/);
  await nodes['copy-btn'].onclick();
  assert.equal(copied,`LIVE\t${short[0]}\nUNCHECKED\t${short[1]}`);

  nodes=await run(lines,async()=>({ok:false,json:async()=>({message:'Service unavailable'})}));
  assert.equal(nodes['live-count'].textContent,0);
  assert.match(nodes['check-error'].textContent,/Service unavailable/);
  let overflowRequests=0;
  nodes=await run([...lines,lines[0]],async()=>{overflowRequests++;});
  assert.equal(overflowRequests,0);
  assert.match(nodes['check-error'].textContent,/5.000/);
  console.log('Check Email UI: incremental results before completion, fragmented streams, counters, ordered export, interrupted streams, single 5000-line request and limits passed.');
})().catch(error=>{console.error(error);process.exitCode=1;});
