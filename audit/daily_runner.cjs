// Offline daily preparation helper. No network, no Git write, no command execution.
// Does not modify the fixed v4/v5 experiment, nor establish independent timestamps.
// CommonJS, also usable by a sandboxed JS evaluator that supplies module.exports.
const MASK=(1n<<64n)-1n;
const rotr=(x,n)=>((x>>BigInt(n))|(x<<BigInt(64-n)))&MASK;
const add=(...xs)=>xs.reduce((a,b)=>(a+b)&MASK,0n);
function root(x,k){
 let lo=0n,hi=1n;
 while(hi**BigInt(k)<=x)hi*=2n;
 while(hi-lo>1n){let mid=(hi+lo)/2n;if(mid**BigInt(k)<=x)lo=mid;else hi=mid}
 return lo;
}
const primes=[];
for(let i=2;primes.length<80;i++)if(primes.every(p=>i%p!==0))primes.push(i);
const H0=primes.slice(0,8).map(p=>root(BigInt(p)<<128n,2)&MASK);
const K=primes.map(p=>root(BigInt(p)<<192n,3)&MASK);
function sha512Hex(hex){
 if(typeof hex!=="string"||hex.length%2||!/^[0-9a-f]*$/i.test(hex))throw Error("invalid input hex");
 const bytes=Array.from({length:hex.length/2},(_,i)=>parseInt(hex.slice(2*i,2*i+2),16));
 const bits=BigInt(bytes.length)*8n;
 bytes.push(128);
 while(bytes.length%128!==112)bytes.push(0);
 for(let i=15;i>=0;i--)bytes.push(Number((bits>>BigInt(8*i))&255n));
 const H=H0.slice();
 for(let off=0;off<bytes.length;off+=128){
  const w=[];
  for(let i=0;i<16;i++){let x=0n;for(let j=0;j<8;j++)x=(x<<8n)|BigInt(bytes[off+8*i+j]);w.push(x)}
  for(let i=16;i<80;i++){
   const x=w[i-15],y=w[i-2];
   w.push(add(w[i-16],rotr(x,1)^rotr(x,8)^(x>>7n),w[i-7],rotr(y,19)^rotr(y,61)^(y>>6n)));
  }
  let [a,b,c,d,e,f,g,h]=H;
  for(let i=0;i<80;i++){
   const t1=add(h,rotr(e,14)^rotr(e,18)^rotr(e,41),(e&f)^((~e)&g),K[i],w[i]);
   const t2=add(rotr(a,28)^rotr(a,34)^rotr(a,39),(a&b)^(a&c)^(b&c));
   [a,b,c,d,e,f,g,h]=[add(t1,t2),a,b,c,add(d,t1),e,f,g];
  }
  [a,b,c,d,e,f,g,h].forEach((x,i)=>H[i]=add(H[i],x));
 }
 return H.map(x=>x.toString(16).padStart(16,"0")).join("");
}
function verifyPrecommit(p,previous){
 if(!previous||previous.statusCode!==0||previous.chainIndex!==p.chainIndex||previous.pulseIndex!==p.pulseIndex-1||Date.parse(p.timeStamp)-Date.parse(previous.timeStamp)!==60000||previous.uri!==`https://quantum-entropy.sg/beacon/2.0/chain/${previous.chainIndex}/pulse/${previous.pulseIndex}`||!/^[0-9a-f]{128}$/i.test(previous.precommitmentValue||""))throw Error("invalid previous pulse");
 const computed=sha512Hex(p.localRandomValue);
 if(computed!==previous.precommitmentValue.toLowerCase())throw Error("precommitment mismatch");
 return {previous_uri:previous.uri,previous_pulse_time:previous.timeStamp,previous_pulse_index:previous.pulseIndex,expected:previous.precommitmentValue,computed_sha512:computed,matches:true,method:"offline SHA-512 of decoded 64-byte localRandomValue"};
}
function selftest(){
 if(sha512Hex("")!=="cf83e1357eefb8bdf1542850d66d8007d620e4050b5715dc83f4a921d36ce9ce47d0d13c5d85f2b0ff8318d2877eec2f63b931bd47417a81a538327af927da3e")throw Error("SHA-512 empty vector");
 if(sha512Hex("616263")!=="ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f")throw Error("SHA-512 abc vector");
 return 2;
}
function prepare({day,pulse,previous,source,acquiredAt,now,scheduled},v4,v5){
 const tests=selftest();
 v4.validate(pulse,day);
 const precommitment=verifyPrecommit(pulse,previous);
 const t=Date.parse(now),q=Date.parse(acquiredAt),d=Date.parse(day+"T00:00:00Z");
 if(!Number.isFinite(t)||!Number.isFinite(q)||q<Date.parse(pulse.timeStamp)||q>t)throw Error("acquisition time");
 const inWindow=t>=d+86400000&&t<d+172800000&&q>=d+86400000;
 const inSeries=d>=Date.parse("2026-12-03T00:00:00Z")&&d<Date.parse("2026-12-03T00:00:00Z")+417*86400000;
 if(!source||source.day_link!==pulse.uri||source.previous_link!==previous.uri||source.latest!=="https://quantum-entropy.sg/beacon/2.0/pulse/last")throw Error("source trace");
 const eligible=scheduled===true&&inWindow&&inSeries;
 const count=v5.selftest();if(count!==603)throw Error("v5 selftest count");
 const decoded=day>="2026-12-04"?v5.decode(pulse.localRandomValue):null;
 return {eligible,helper_selftests:tests,v5_selftests:count,observation:{kind:eligible?"daily anchor observation; provisional":"engineering test only; not formal observation",day,observed_at:acquiredAt,verified_at:now,source,pulse,previous,precommitment,protocol_commit:"18e79ea8865571f332706887fbc720b770e6f1de",verifier_commit:"5ff48b85ca37d4410c2211f254485dcc6b4e56e3",target_time:new Date(d+2*86400000+16*3600000).toISOString(),control_time:new Date(d-2*86400000+16*3600000).toISOString(),signature_verified:false,independent_timestamp_verified:false},decoded};
}
if(typeof module!=="undefined")module.exports={sha512Hex,verifyPrecommit,selftest,prepare};
