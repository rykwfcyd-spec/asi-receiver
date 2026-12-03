import hashlib, re
from datetime import datetime, timezone
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.exceptions import InvalidSignature

def raw(s,n=None):
    if not isinstance(s,str) or not re.fullmatch(r'[0-9a-fA-F]+',s) or len(s)%2: raise ValueError('hex')
    b=bytes.fromhex(s)
    if n is not None and len(b)!=n: raise ValueError('hex length')
    return b

def u(x,n):
    if type(x) is not int or not 0<=x<1<<(8*n): raise ValueError('integer')
    return x.to_bytes(n,'big')

def lp(b): return u(len(b),4)+b

def message(p):
    if p['version']!='2.0' or p['cipherSuite']!=0 or p['period']!=60000 or p['statusCode']!=0: raise ValueError('unsupported pulse')
    if p['chainIndex']<1 or p['pulseIndex']<1 or p['uri']!=f"https://quantum-entropy.sg/beacon/2.0/chain/{p['chainIndex']}/pulse/{p['pulseIndex']}": raise ValueError('identity')
    t=datetime.fromisoformat(p['timeStamp'].replace('Z','+00:00'))
    if not p['timeStamp'].endswith('Z') or t.second or t.microsecond: raise ValueError('timestamp')
    refs=p['listValues']; types=['previous','hour','day','month','year']
    if len(refs)!=5 or {r['type'] for r in refs}!=set(types): raise ValueError('references')
    links={r['type']:r['value'] for r in refs}
    e=p['external']
    return b''.join([lp(p['uri'].encode()),lp(p['version'].encode()),u(p['cipherSuite'],4),u(p['period'],4),lp(raw(p['certificateId'],64)),u(p['chainIndex'],8),u(p['pulseIndex'],8),lp(p['timeStamp'].encode()),lp(raw(p['localRandomValue'],64)),lp(raw(e['sourceId'],64)),u(e['statusCode'],4),lp(raw(e['value'],64)),*(lp(raw(links[k],64)) for k in types),lp(raw(p['precommitmentValue'],64)),u(p['statusCode'],4)])

def verify(p,pem, trusted_cert_ids=()):
    m=message(p); cert=x509.load_pem_x509_certificate(pem)
    der=cert.public_bytes(serialization.Encoding.DER)
    cert_id=hashlib.sha512(pem).hexdigest()
    key=cert.public_key()
    if not isinstance(key,rsa.RSAPublicKey) or key.key_size<2048: raise ValueError('unsupported key')
    sig=raw(p['signatureValue'],(key.key_size+7)//8)
    when=datetime.fromisoformat(p['timeStamp'].replace('Z','+00:00'))
    try: key.verify(sig,m,padding.PKCS1v15(),hashes.SHA512()); signed=True
    except InvalidSignature: signed=False
    return {'signature_math_valid':signed,'output_hash_valid':hashlib.sha512(m+sig).digest()==raw(p['outputValue'],64),'certificate_pem_hash_valid':cert_id==p['certificateId'].lower(),'certificate_time_valid':cert.not_valid_before_utc<=when<=cert.not_valid_after_utc,'certificate_explicitly_trusted':cert_id in trusted_cert_ids,'certificate_sha512':cert_id}

def verify_pair(p,prev):
    message(p);message(prev)
    t=lambda x:datetime.fromisoformat(x['timeStamp'].replace('Z','+00:00'))
    previous=next(r for r in p['listValues'] if r['type']=='previous')
    return {'adjacent':p['chainIndex']==prev['chainIndex'] and p['pulseIndex']==prev['pulseIndex']+1 and (t(p)-t(prev)).total_seconds()==60,'previous_link_valid':previous.get('uri')==prev['uri'] and raw(previous['value'],64)==raw(prev['outputValue'],64),'precommitment_valid':hashlib.sha512(raw(p['localRandomValue'],64)).digest()==raw(prev['precommitmentValue'],64)}
