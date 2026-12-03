// Offline deterministic daily anchor verifier. Does not fetch or authenticate data.
function validate(p,day){
 const stamp=day+"T16:00:00.000Z";
 if(!/^\d{4}-\d{2}-\d{2}$/.test(day)||!Number.isFinite(Date.parse(stamp))||new Date(stamp).toISOString()!==stamp)throw Error("date");
 if(p.timeStamp!==stamp||p.statusCode!==0||!Number.isSafeInteger(p.chainIndex)||p.chainIndex<1||!Number.isSafeInteger(p.pulseIndex)||p.pulseIndex<1||p.uri!==`https://quantum-entropy.sg/beacon/2.0/chain/${p.chainIndex}/pulse/${p.pulseIndex}`||typeof p.localRandomValue!=="string"||!/^[0-9a-f]{128}$/i.test(p.localRandomValue))throw Error("invalid pulse");
 return p;
}

function compare(a,b,day,lag=2){
 if(![2,-2].includes(lag))throw Error("lag");
 validate(a,day);validate(b,new Date(Date.parse(day+"T00:00:00Z")+lag*86400000).toISOString().slice(0,10));
 let x=BigInt("0x"+a.localRandomValue)^BigInt("0x"+b.localRandomValue),d=0;
 while(x){x&=x-1n;d++}
 return {n:512,s:512-d,exact:d===0};
}

function bound(s,n){
 if(!Number.isSafeInteger(s)||!Number.isSafeInteger(n)||s<0||s>n||n%512!==0||n>417*512)throw Error("counts");
 if(n===0)return {logp:null,p:null,candidate:false};
 const logp=Math.min(0,Math.log(2)-2*(s-n/2)**2/n);
 return {logp,p:Math.exp(logp),candidate:logp<=Math.log(0.01/417)};
}

if(typeof module!=='undefined')module.exports={validate,compare,bound};
