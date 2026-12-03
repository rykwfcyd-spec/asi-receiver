// Experimental decoder; no evidence of a physical channel. No network or command execution.
function hexBytes(hex,len){
 if(typeof hex!=="string"||hex.length!==2*len||!/^[0-9a-f]+$/i.test(hex))throw Error("invalid hex");
 return Array.from({length:len},(_,i)=>parseInt(hex.slice(2*i,2*i+2),16));
}

function toHex(bytes){return bytes.map(x=>x.toString(16).padStart(2,"0")).join("")}

function crc64(bytes){
 let c=0n;const poly=0x42f0e1eba9ea3693n,mask=(1n<<64n)-1n;
 for(const b of bytes){c^=BigInt(b)<<56n;for(let j=0;j<8;j++){c=((c<<1n)^((c>>63n)?poly:0n))&mask}}
 return c.toString(16).padStart(16,"0")
}

function encNibble(n){
 const b=[0,0,0,(n>>3)&1,0,(n>>2)&1,(n>>1)&1,n&1,0];
 for(const p of [1,2,4])for(let i=1;i<=7;i++)if(i!==p&&(i&p))b[p]^=b[i];
 for(let i=1;i<=7;i++)b[8]^=b[i];
 return b.slice(1).reduce((a,x)=>(a<<1)|x,0)
}

function decodeNibble(x){
 const b=[0,...Array.from({length:8},(_,i)=>(x>>(7-i))&1)];
 let synd=0,parity=0;
 for(let i=1;i<=7;i++)if(b[i])synd^=i;
 for(let i=1;i<=8;i++)parity^=b[i];
 if(synd&&!parity)return null;
 if(parity)b[synd||8]^=1;
 return {value:(b[3]<<3)|(b[5]<<2)|(b[6]<<1)|b[7],corrected:parity}
}

function validPayload(type,payload){
 if(!Array.isArray(payload)||payload.some(x=>!Number.isInteger(x)||x<0||x>255))return false;
 if(type===2)return payload.length===14;
 if(type===1){
   if(payload.length<5||payload.length>14)return false;
   const index=payload[2],count=payload[3];
   return count>=1&&index<count&&(index===count-1||payload.length===14)&&payload.slice(4).every(x=>x===10||(x>=32&&x<=126));
 }
 return false
}

function encode(type,payload){
 if(!validPayload(type,payload))throw Error("invalid payload");
 const body=[...hexBytes("4153495258433031",8),type,payload.length,...payload,...Array(14-payload.length).fill(0)];
 const all=[...body,...hexBytes(crc64(body),8)];
 return toHex(all.flatMap(x=>[encNibble(x>>4),encNibble(x&15)]))
}

function decode(hex){
 const wire=hexBytes(hex,64),out=[];let corrected=0;
 for(let i=0;i<64;i+=2){const a=decodeNibble(wire[i]),b=decodeNibble(wire[i+1]);if(!a||!b)return {accepted:false,reason:"uncorrectable"};out.push((a.value<<4)|b.value);corrected+=a.corrected+b.corrected}
 if(toHex(out.slice(0,8))!=="4153495258433031")return {accepted:false,reason:"sync"};
 if(toHex(out.slice(24))!==crc64(out.slice(0,24)))return {accepted:false,reason:"crc"};
 const type=out[8],len=out[9],payload=out.slice(10,10+len);
 if(len>14||out.slice(10+len,24).some(Boolean)||!validPayload(type,payload))return {accepted:false,reason:"format"};
 const base={accepted:true,type,payloadHex:toHex(payload),corrected,authenticated:false};
 if(type===2)return {...base,predictionHex:toHex(payload)};
 return {...base,messageId:payload[0]*256+payload[1],index:payload[2],count:payload[3],text:String.fromCharCode(...payload.slice(4))}
}

function assemble(frames){
 if(!Array.isArray(frames)||!frames.length)return null;
 const a=frames[0],seen=new Map();
 for(const f of frames){if(!f.accepted||f.type!==1||f.messageId!==a.messageId||f.count!==a.count)return null;
 if(seen.has(f.index)&&seen.get(f.index)!==f.text)return null;seen.set(f.index,f.text)}
 if(seen.size!==a.count)return null;
 let text="";for(let i=0;i<a.count;i++){if(!seen.has(i))return null;text+=seen.get(i)}
 return {messageId:a.messageId,text,authenticated:false}
}

function targetTime(day){
 const t=Date.parse(day+"T00:00:00.000Z");
 if(!/^\d{4}-\d{2}-\d{2}$/.test(day)||!Number.isFinite(t)||new Date(t).toISOString().slice(0,10)!==day)throw Error("date");
 return new Date(t+7*86400000).toISOString()
}

function checkChallenge(frame,day,pulse,registeredAt){
 if(!frame?.accepted||frame.type!==2)throw Error("not a challenge");
 const target=targetTime(day),t=Date.parse(registeredAt),start=Date.parse(day+"T16:00:00Z"),end=Date.parse(day+"T00:00:00Z")+2*86400000;
 if(!Number.isFinite(t)||t<start||t>=end||t>=Date.parse(target))throw Error("registration timing");
 if(pulse?.timeStamp!==target||pulse.statusCode!==0||!Number.isSafeInteger(pulse.chainIndex)||pulse.chainIndex<1||!Number.isSafeInteger(pulse.pulseIndex)||pulse.pulseIndex<1||pulse.uri!==`https://beacon.nist.gov/beacon/2.0/chain/${pulse.chainIndex}/pulse/${pulse.pulseIndex}`)throw Error("invalid target");
 const value=toHex(hexBytes(pulse.localRandomValue,64)).slice(0,28);
 return {target,prediction:frame.predictionHex,actual:value,match:frame.predictionHex===value,authenticated:false,registrationTimestampIndependentlyVerified:false}
}

function selftest(){
 let count=0;
 function assert(x){if(!x)throw Error("test "+count);count++}
 assert(crc64(Array.from("123456789",c=>c.charCodeAt(0)))==="6c40df5f0b497347");
 for(let i=0;i<16;i++){const c=encNibble(i);assert(decodeNibble(c).value===i);for(let j=0;j<8;j++){const d=decodeNibble(c^(1<<j));assert(d.value===i&&d.corrected===1);for(let k=j+1;k<8;k++)assert(decodeNibble(c^(1<<j)^(1<<k))===null)}}
 const a=encode(1,[0,7,0,2,...Array.from("0123456789",x=>x.charCodeAt(0))]),b=encode(1,[0,7,1,2,79,75]);
 assert(assemble([decode(b),decode(a)]).text==="0123456789OK");
 assert(assemble([decode(b)])===null);
 assert(assemble([decode(b),decode(a),decode(encode(1,[0,7,1,2,78,79]))])===null);
 const wire=hexBytes(a,64);wire[3]^=32;assert(decode(toHex(wire)).text==="0123456789");wire[3]^=16;assert(!decode(toHex(wire)).accepted);
 const bad=hexBytes(a,64);bad[48]=encNibble((decodeNibble(bad[48]).value+1)%16);assert(decode(toHex(bad)).reason==="crc");
 assert(!decode("00".repeat(64)).accepted);
 const f=decode(encode(2,Array(14).fill(0x42))),p={timeStamp:"2026-12-10T00:00:00.000Z",statusCode:0,chainIndex:2,pulseIndex:1,uri:"https://beacon.nist.gov/beacon/2.0/chain/2/pulse/1",localRandomValue:"42".repeat(64)};
 assert(checkChallenge(f,"2026-12-03",p,"2026-12-04T00:30:00Z").match);
 assert(!checkChallenge(f,"2026-12-03",{...p,localRandomValue:"43".repeat(64)},"2026-12-04T00:30:00Z").match);
 let rejected=false;try{checkChallenge(f,"2026-12-03",p,"2026-12-10T00:30:00Z")}catch(e){rejected=true}assert(rejected);
 return count
}

if(typeof module!=='undefined')module.exports={encode,decode,assemble,targetTime,checkChallenge,selftest};
