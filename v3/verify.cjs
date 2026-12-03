// ASI Receiver v3 deterministic offline verifier. No networking or repository writes.
// This is not an authenticity verifier. Inputs must be independently acquired and retained.
function normalize(day,pulses,step=1){
  if(!/^\d{4}-\d{2}-\d{2}$/.test(day)||![1,60].includes(step))throw Error("invalid day/step");
  const start=Date.parse(day+"T00:00:00Z");
  if(!Number.isFinite(start)||new Date(start).toISOString().slice(0,10)!==day)throw Error("invalid day");
  const slots=Array(1440/step).fill(null),blocked=new Set(),seen=new Map(),issues=[];
  for(const p of pulses){
    if(typeof p?.timeStamp!=="string"||!/^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.000)?Z$/.test(p.timeStamp)){issues.push("invalid timestamp");continue}
    const m=(Date.parse(p.timeStamp)-start)/60000;
    if(!Number.isInteger(m)||m<0||m>=1440||m%step){issues.push("unexpected timestamp");continue}
    const i=m/step;
    if(blocked.has(i))continue;
    if(p.statusCode!==0||typeof p.localRandomValue!=="string"||!/^[0-9a-f]{128}$/i.test(p.localRandomValue)||!Number.isSafeInteger(p.chainIndex)||p.chainIndex<1||!Number.isSafeInteger(p.pulseIndex)||p.pulseIndex<1){
      blocked.add(i);slots[i]=null;issues.push("invalid pulse slot "+i);continue
    }
    const key=p.chainIndex+":"+p.pulseIndex;
    const x={chainIndex:p.chainIndex,pulseIndex:p.pulseIndex,timeStamp:new Date(start+m*60000).toISOString(),localRandomValue:p.localRandomValue.toUpperCase()};
    if(seen.has(key)&&seen.get(key)!==i){const old=seen.get(key);slots[old]=null;blocked.add(old);slots[i]=null;blocked.add(i);issues.push("duplicate identity");continue}
    seen.set(key,i);
    if(slots[i]&&JSON.stringify(slots[i])!==JSON.stringify(x)){blocked.add(i);slots[i]=null;issues.push("conflicting slot "+i);continue}
    slots[i]=x;
  }
  return {day,step,slots,missing:slots.filter(x=>x===null).length,issues};
}

function matches(a,b){
  if(typeof a!=="string"||typeof b!=="string"||!/^[0-9a-f]{128}$/i.test(a)||!/^[0-9a-f]{128}$/i.test(b))throw Error("invalid 512-bit value");
  let x=BigInt("0x"+a)^BigInt("0x"+b),n=0;
  while(x){x&=x-1n;n++}return 512-n;
}

function compare(a,b,lag=2){
  if(![2,-2].includes(lag)||a.step!==1||![1,60].includes(b.step)||a.slots.length!==1440||b.slots.length!==1440/b.step)throw Error("invalid comparison");
  if(Date.parse(b.day+"T00:00:00Z")-Date.parse(a.day+"T00:00:00Z")!==lag*86400000)throw Error("wrong comparison date");
  let s=0,n=0,exact=0;const rows=[];
  for(let i=0;i<b.slots.length;i++){const x=a.slots[i*b.step],y=b.slots[i];if(!x||!y){rows.push(null);continue}const k=matches(x.localRandomValue,y.localRandomValue);s+=k;n+=512;exact+=Number(k===512);rows.push(k)}
  return {s,n,exact,missing:rows.filter(x=>x===null).length,rows};
}

function bound(s,n){
  if(!Number.isSafeInteger(s)||!Number.isSafeInteger(n)||s<0||n<0||s>n)throw Error("invalid counts");
  if(n===0)return {p:null,candidate:false};
  const logp=Math.min(0,Math.log(2)-2*(s-n/2)**2/n);
  return {p:Math.exp(logp),logp,candidate:logp<=Math.log(0.01/(2*417))};
}

function crc32(bytes){
  let c=0xffffffff;
  for(const b of bytes){c^=b;for(let j=0;j<8;j++)c=(c>>>1)^((c&1)?0xedb88320:0)}
  return (c^0xffffffff)>>>0;
}

function frame(hex){
  if(typeof hex!=="string"||!/^[0-9a-f]{128}$/i.test(hex))throw Error("invalid 512-bit frame");
  if(hex.slice(0,8).toUpperCase()!=="41534933")return null;
  const payload=hex.slice(16).toUpperCase(), bytes=payload.match(/../g).map(x=>parseInt(x,16));
  return crc32(bytes)===parseInt(hex.slice(8,16),16)?{payloadHex:payload}:null;
}

function selftest(){
 const z="0".repeat(128),f="F".repeat(128),p={timeStamp:"2026-12-04T00:00:00Z",chainIndex:1,pulseIndex:1,statusCode:0,localRandomValue:z};
 const checks=[
 ["same",matches(z,z)===512],["opposite",matches(z,f)===0],["one bit",matches(z,z.slice(0,-1)+"1")===511],
 ["missing",normalize("2026-12-04",[p]).missing===1439],
 ["duplicate",normalize("2026-12-04",[p,p]).missing===1439],
 ["conflict",normalize("2026-12-04",[p,{...p,localRandomValue:f}]).missing===1440],
 ["bad status",normalize("2026-12-04",[{...p,statusCode:1}]).missing===1440],
 ["invalid minute",normalize("2026-12-04",[{...p,timeStamp:"2026-12-04T00:00:01Z"}]).missing===1440],
 ["duplicate identity",normalize("2026-12-04",[p,{...p,timeStamp:"2026-12-04T00:01:00Z"}]).missing===1440],
 ["comparison",compare(normalize("2026-12-04",[p]),normalize("2026-12-06",[{...p,timeStamp:"2026-12-06T00:00:00Z"}],60)).n===512],
 ["null result",bound(0,0).p===null],["balanced",bound(256,512).p===1],["extreme",bound(512,512).candidate],
 ["CRC known vector",crc32([49,50,51,52,53,54,55,56,57])===0xcbf43926],
 ["frame",frame("41534933"+crc32(Array(56).fill(0)).toString(16).padStart(8,"0")+z.slice(0,112))!==null],["no frame",frame(z)===null]];
 let reject=false;try{compare(normalize("2026-12-04",[p]),normalize("2026-12-04",[p]))}catch(e){reject=true}checks.push(["reject wrong lag",reject]);for(const [name,ok] of checks)if(!ok)throw Error(name);
 return checks.map(([name])=>name)
}

if(typeof module!=='undefined') module.exports={normalize,matches,compare,bound,crc32,frame,selftest};
