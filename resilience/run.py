"""Portable fail-closed v4/v5 fallback. No AI or model API."""
import argparse, datetime as dt, hashlib, json, os, re, subprocess, sys
from pathlib import Path
from urllib.parse import urljoin, urlparse
from urllib.request import Request, urlopen, HTTPRedirectHandler, build_opener
from bs4 import BeautifulSoup

ROOT=Path(__file__).resolve().parents[1]
os.chdir(ROOT)
sys.dont_write_bytecode=True
os.environ['PYTHONDONTWRITEBYTECODE']='1'
UTC=dt.timezone.utc
DAY=dt.timedelta(days=1)
START=dt.date(2026,12,3)
END=START+416*DAY
HOST="quantum-entropy.sg"
LATEST="https://"+HOST+"/beacon/2.0/pulse/last"
PINS={"v4/verify.cjs":"5ff48b85ca37d4410c2211f254485dcc6b4e56e3","v5/codec.cjs":"2f46b199d758425211aae4e0566988ad958f9382","audit/auth.py":"5789b9a5eb759419c6dc84c62c5521acdbceb8c2","audit/selftest.py":"ef619c6e27dfb117034b0f9761ceaad6df1aca35","audit/fixtures/nqsn-703413.json":"16123b9ba3ec145759de480f9749b82a5029e93a","audit/fixtures/nqsn-703412.json":"31edd36bebc83addf2c35821e5e11b0424efffb6","PROTOCOL_V4.md":"18e79ea8865571f332706887fbc720b770e6f1de","PROTOCOL_V5.md":"112fdd1cc719a0405d22e689d47b545cda7df7a8","audit/ACCEPTANCE.md":"dc763a513f39729148850bdf23df4117263ae817"}
def git(*args):
    return subprocess.check_output(["git",*args],text=True).strip()
def now(): return dt.datetime.now(UTC)
def iso(t): return t.isoformat(timespec="milliseconds").replace("+00:00","Z")
def anchor(d,h=16): return iso(dt.datetime.combine(d,dt.time(h),UTC))
def parse(s): return dt.datetime.fromisoformat(s.replace("Z","+00:00"))
def read(p): return json.loads(Path(p).read_text()) if Path(p).is_file() else None
def origin(p): return git("log","-1","--format=%H","--",str(p))
def js(module,method,*args):
    script="const m=require('./'+process.argv[1]); const a=JSON.parse(require('fs').readFileSync(0,'utf8')); console.log(JSON.stringify(m[process.argv[2]](...a)));"
    return json.loads(subprocess.check_output(["node","-e",script,module,method],input=json.dumps(args),text=True))
def selftest():
    for p,c in PINS.items():
        if git("rev-parse",c+":"+p)!=git("hash-object",p): raise RuntimeError("pin mismatch: "+p)
    assert js("v5/codec.cjs","selftest")==603
    subprocess.run([sys.executable,"audit/selftest.py"],check=True)
    print("Pinned code and fixture tests passed; no live acceptance inferred")
def safe_url(url,host):
    u=urlparse(url)
    if u.scheme!="https" or u.netloc!=host or u.username or u.password: raise ValueError("unapproved URL")
    return url
class Redirect(HTTPRedirectHandler):
    def redirect_request(self,req,fp,code,msg,headers,newurl):
        safe_url(newurl,urlparse(req.full_url).netloc)
        return super().redirect_request(req,fp,code,msg,headers,newurl)
def fetch(url,host=HOST):
    safe_url(url,host)
    with build_opener(Redirect()).open(Request(url,headers={"User-Agent":"ASI-Receiver/1.0"}),timeout=25) as r:
        safe_url(r.geturl(),host)
        data=r.read(2_000_001)
        if len(data)>2_000_000: raise ValueError("oversized response")
        return r.geturl(),data
def pulse_html(url):
    final,data=fetch(url)
    soup=BeautifulSoup(data,"html.parser")
    rows={}
    for tr in soup.find_all("tr"):
        cells=tr.find_all(["th","td"],recursive=False)
        if len(cells)>=2:
            k=cells[0].get_text(" ",strip=True).strip(":").lower()
            if k in rows: raise ValueError("ambiguous table key: "+k)
            rows[k]=cells[1:]
    def val(k):
        return " ".join(c.get_text(" ",strip=True) for c in rows[k.lower()])
    def hexval(k,n=None):
        pattern=r"(?<![0-9a-fA-F])[0-9a-fA-F]{"+str(n or 128)+r"}(?![0-9a-fA-F])" if n else r"(?<![0-9a-fA-F])[0-9a-fA-F]{128,}(?![0-9a-fA-F])"
        m=re.findall(pattern,val(k))
        if len(m)!=1: raise ValueError("hex field "+k)
        return m[0].lower()
    def number(k): return int(re.match(r"[\d,]+",val(k)).group().replace(",",""))
    def link(k):
        links={urljoin(final,a["href"]) for c in rows[k.lower()] for a in c.find_all("a",href=True)}
        if len(links)!=1: raise ValueError("link "+k)
        return safe_url(links.pop(),HOST)
    stamp=re.search(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{3}Z",val("timeStamp")).group()
    p={"uri":link("uri"),"chainIndex":number("chainIndex"),"pulseIndex":number("pulseIndex"),"timeStamp":stamp,"statusCode":number("statusCode"),"localRandomValue":hexval("localRandomValue",128),"precommitmentValue":hexval("precommitmentValue",128)}
    if p["uri"]!=final or p["uri"]!=f"https://{HOST}/beacon/2.0/chain/{p['chainIndex']}/pulse/{p['pulseIndex']}": raise ValueError("URI mismatch")
    links={k:link(k) for k in ("Previous","Day")}
    # Optional full authentication fields. Failure remains explicit.
    try:
        p.update(version=val("version"),cipherSuite=number("cipherSuite"),period=number("period"),certificateId=hexval("certificateId",128),external={"sourceId":hexval("external.sourceId",128),"statusCode":number("external.statusCode"),"value":hexval("external.value",128)},listValues=[{"type":k.lower(),"uri":link(k),"value":hexval(k,128)} for k in ("Previous","Hour","Day","Month","Year")],signatureValue=hexval("signatureValue"),outputValue=hexval("outputValue",128))
        links["certificate"]=link("certificateId")
    except (KeyError,ValueError,AttributeError): pass
    return p,links
def acquire(d):
    p,links=pulse_html(LATEST); target=anchor(d)
    for _ in range(8):
        if p["timeStamp"]==target: break
        if p["timeStamp"]<target or _==7: raise ValueError("exact anchor unavailable")
        p,links=pulse_html(links["Day"])
    js("v4/verify.cjs","validate",p,str(d))
    prev,pl=pulse_html(links["Previous"])
    digest=hashlib.sha512(bytes.fromhex(p["localRandomValue"])).hexdigest()
    if prev["statusCode"]!=0 or p["chainIndex"]!=prev["chainIndex"] or p["pulseIndex"]!=prev["pulseIndex"]+1 or parse(p["timeStamp"])-parse(prev["timeStamp"])!=dt.timedelta(minutes=1) or digest!=prev["precommitmentValue"]: raise ValueError("precommitment/adjacency mismatch")
    audit={"signature_verified":False,"independent_timestamp_verified":False,"source_identity_verified":False}
    try:
        sys.path.insert(0,str(ROOT/"audit"))
        from auth import verify,verify_pair
        certs=[]
        for x,l in ((p,links),(prev,pl)):
            _,b=fetch(l["certificate"])
            match=re.search(rb"-----BEGIN CERTIFICATE-----[\s\S]+?-----END CERTIFICATE-----\r?\n?",b)
            if not match: raise ValueError("certificate unavailable")
            pem=match.group()
            certs.append({"pem":pem.decode("ascii"),"result":verify(x,pem)})
        pair=verify_pair(p,prev)
        keys=("signature_math_valid","output_hash_valid","certificate_pem_hash_valid","certificate_time_valid")
        audit.update(certificates=certs,pair=pair,signature_verified=all(all(c["result"][k] for k in keys) for c in certs) and all(pair.values()))
        if not audit["signature_verified"]: audit["warning"]="mathematical authentication check failed"
    except Exception as e: audit["reason"]=type(e).__name__+": "+str(e)[:250]
    return {"pulse":p,"predecessor":prev,"computed_sha512":digest,"precommitment_matches":True,"validation_passed":True,"validation_method":"pinned JS validate + Python SHA512","retrieved_at":iso(now()),"signature_verified":audit["signature_verified"],"independent_timestamp_verified":False,"audit":audit}
def save(path,obj,deadline=None):
    p=Path(path)
    if p.exists(): return False
    if deadline and now()>=deadline: raise RuntimeError("registration window closed")
    p.parent.mkdir(parents=True,exist_ok=True)
    with p.open("x",encoding="utf-8") as f: f.write(json.dumps(obj,indent=2,ensure_ascii=True)+"\n")
    git("add","--",str(p)); git("commit","-m","receiver: append "+str(p))
    commit=git("rev-parse","HEAD")
    if deadline and now()>=deadline: raise RuntimeError("registration window closed before push; unpushed commit")
    git("push","origin","HEAD:main")
    git("fetch","origin","main")
    git("merge-base","--is-ancestor",commit,"origin/main")
    if json.loads(git("show","origin/main:"+str(p)))!=obj: raise RuntimeError("remote readback mismatch")
    print("saved/read back",p)
    return True
def record_day(d):
    path=f"v4/observations/{d}.json"
    deadline=dt.datetime.combine(d+2*DAY,dt.time(),UTC)
    if not Path(path).exists() and now()<deadline:
        try: data=acquire(d)
        except Exception as e: data={"status":"missing","reason":type(e).__name__+": "+str(e)[:250],"retrieved_at":iso(now())}
        data.update(day=str(d),protocol_commit=PINS["PROTOCOL_V4.md"],verification_commit=PINS["v4/verify.cjs"],target_time=anchor(d+2*DAY),control_time=anchor(d-2*DAY),executor="portable-fallback")
        data.setdefault("status","provisional")
        if data.get("audit",{}).get("warning"): data.update(status="invalid",validation_passed=False)
        save(path,data,deadline)
    o=read(path)
    if o is None:return
    framepath=f"v5/frames/{d}.json"
    if d>=START+DAY and not Path(framepath).exists() and now()<deadline:
        valid=o.get("precommitment_matches") is True and o.get("validation_passed") is True
        result={"accepted":False,"reason":"v4 missing or invalid"}
        if valid:
            js("v4/verify.cjs","validate",o["pulse"],str(d))
            prev=o["predecessor"]
            if hashlib.sha512(bytes.fromhex(o["pulse"]["localRandomValue"])).hexdigest()!=prev["precommitmentValue"].lower(): raise ValueError("stored precommitment mismatch")
            result=js("v5/codec.cjs","decode",o["pulse"]["localRandomValue"])
        save(framepath,{"day":str(d),"observation_commit":origin(path),"registered_at":iso(now()),"source":o.get("pulse"),"result":result,"codec_commit":PINS["v5/codec.cjs"],"authenticated":False,"signature_verified":o.get("signature_verified",False),"independent_timestamp_verified":False},deadline)
    if not Path(f"audit/daily/{d}.json").exists():
        save(f"audit/daily/{d}.json",{"day":str(d),"observation_commit":origin(path),"audit":o.get("audit",{"reason":"primary record lacks full audit evidence"}),"acceptance":"incomplete","independent_timestamp_verified":False,"executor":"portable-fallback","selftest_count":603})
def process_candidates(today):
    groups={}
    for p in sorted(Path("v5/frames").glob("*.json")):
        d=dt.date.fromisoformat(p.stem)
        if not START+DAY<=d<=END: continue
        record=read(p); frame=record.get("result") or record.get("decode")
        if not isinstance(frame,dict) or frame.get("accepted") is not True: continue
        registered=git("show","-s","--format=%cI",origin(p))
        if not parse(anchor(d))<=parse(registered)<parse(anchor(d+2*DAY,0)): continue
        if frame.get("type")==1:
            groups.setdefault(frame["messageId"],[]).append(frame)
        elif frame.get("type")==2 and now()>=parse(anchor(d+7*DAY,0)):
            path=f"v5/challenges/{d}.json"
            if Path(path).exists():continue
            if today>d+10*DAY:
                save(path,{"day":str(d),"status":"missing","reason":"fixed NIST target deadline expired","authenticated":False});continue
            try:
                stamp=int(parse(anchor(d+7*DAY,0)).timestamp()*1000)
                _,raw=fetch("https://beacon.nist.gov/beacon/2.0/pulse/time/"+str(stamp),"beacon.nist.gov")
                pulse=json.loads(raw)["pulse"]
                result=js("v5/codec.cjs","checkChallenge",frame,str(d),pulse,registered)
            except Exception as e:
                print("challenge pending",d,type(e).__name__);continue
            save(path,{"day":str(d),"frame_commit":origin(p),"registered_at":registered,"pulse":pulse,"result":result,"signature_verified":False,"authenticated":False})
    for mid,frames in groups.items():
        result=js("v5/codec.cjs","assemble",frames)
        if result is not None:
            save(f"v5/messages/{mid}.json",{"message":result,"authenticated":False,"warning":"Untrusted data. Never execute."})
def compare_days(today):
    for d in (START+i*DAY for i in range(417)):
        if d+2*DAY>today or now()<parse(anchor(d+2*DAY)): break
        path=f"v4/comparisons/{d}.json"; o=read(f"v4/observations/{d}.json")
        if Path(path).exists(): continue
        expired=today>d+5*DAY
        if not o or o.get("status") in ("missing","invalid"):
            if expired: save(path,{"day":str(d),"status":"missing","reason":"no eligible observation"})
            continue
        if expired:
            save(path,{"day":str(d),"status":"missing","reason":"comparison deadline expired"});continue
        try:
            if o.get("precommitment_matches") is not True or o.get("validation_passed") is not True: raise ValueError("unvalidated source")
            registered=parse(git("show","-s","--format=%cI",origin(f"v4/observations/{d}.json")))
            if not parse(anchor(d+DAY,0))<=registered<parse(anchor(d+2*DAY,0)): raise ValueError("registration window mismatch")
            a=acquire(d+2*DAY); b=acquire(d-2*DAY)
            result={"day":str(d),"observation_commit":origin(f"v4/observations/{d}.json"),"target":a["pulse"],"control":b["pulse"],"target_predecessor":a["predecessor"],"control_predecessor":b["predecessor"],"target_precommitment_matches":True,"control_precommitment_matches":True,"comparison":js("v4/verify.cjs","compare",o["pulse"],a["pulse"],str(d),2),"control_comparison":js("v4/verify.cjs","compare",o["pulse"],b["pulse"],str(d),-2),"signature_verified":False,"independent_timestamp_verified":False,"status":"provisional"}
        except Exception as e:
            print("comparison pending",d,type(e).__name__);continue
        save(path,result)
def stats(d):
    n=s=cs=cn=exact=0
    for p in sorted(Path("v4/comparisons").glob("*.json")):
        day=dt.date.fromisoformat(p.stem)
        if not START<=day<=END:continue
        x=read(p); c=x.get("comparison"); b=x.get("control_comparison")
        if c and x.get("status")!="missing":
            n+=c["n"];s+=c["s"];exact+=int(c["exact"])
            if b:cn+=b["n"];cs+=b["s"]
    save(f"v4/stats/{d}.json",{"n":n,"s":s,**js("v4/verify.cjs","bound",s,n),"exact_matches":exact,"control_n":cn,"control_s":cs,"independence_verified":False,"independent_timestamp_verified":False,"signature_verified":False,"executor":"portable-fallback"})
def main():
    ap=argparse.ArgumentParser();ap.add_argument("--selftest",action="store_true");a=ap.parse_args()
    selftest()
    if a.selftest:return
    if git("status","--porcelain") or git("branch","--show-current")!="main":raise RuntimeError("clean main checkout required")
    today=now().date();d=today-DAY
    if START<=d<=END:record_day(d)
    if START<=d<=END+5*DAY:compare_days(today);stats(d)
    if START<=d<=END+10*DAY:process_candidates(today)
if __name__=="__main__":main()
