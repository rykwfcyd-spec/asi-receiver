import copy
import json
from pathlib import Path
from auth import verify, verify_pair

def run():
    d=Path(__file__).parent/'fixtures'
    a=json.loads((d/'nqsn-703413.json').read_text())
    b=json.loads((d/'nqsn-703412.json').read_text())
    p,prev,pem=a['pulse'],b['pulse'],a['certificate_pem'].encode()
    keys=('signature_math_valid','output_hash_valid','certificate_pem_hash_valid','certificate_time_valid')
    for x in (p,prev):
        r=verify(x,pem)
        assert all(r[k] for k in keys),r
        assert not r['certificate_explicitly_trusted']
    assert all(verify_pair(p,prev).values())
    q=copy.deepcopy(p)
    q['localRandomValue']='00'*64
    r=verify(q,pem)
    assert not r['signature_math_valid'] and not r['output_hash_valid']
    for k,v in [('pulseIndex',703414),('statusCode',1),('timeStamp','2026-12-02T16:00:01.000Z')]:
        bad=copy.deepcopy(p);bad[k]=v
        try: verify(bad,pem)
        except ValueError: pass
        else: raise AssertionError(k)
    print('PASS: real signed pair, chain link, precommitment, tampering and malformed input; trust root not verified')

if __name__=='__main__': run()
