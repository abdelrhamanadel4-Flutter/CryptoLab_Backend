"""Compatibility exports for SHA-1 and the legacy textbook DSA demonstration."""
import secrets
from app.algorithms.sha1 import sha1

# Small textbook parameters for classroom calculations only.
P,Q,G = 23,11,4

def dss_keygen():
    x=secrets.randbelow(Q-1)+1
    return {'private_key':x,'public_key':pow(G,x,P),'parameters':{'p':P,'q':Q,'g':G}}

def dss_sign(message, private_key):
    z=int(sha1(message),16)%Q
    while True:
        k=secrets.randbelow(Q-1)+1
        r=pow(G,k,P)%Q
        if not r: continue
        s=(pow(k,-1,Q)*(z+private_key*r))%Q
        if s: return {'r':r,'s':s}

def dss_verify(message, signature, public_key):
    try: r,s=int(signature['r']),int(signature['s'])
    except (KeyError,TypeError,ValueError): return False
    if not (0<r<Q and 0<s<Q): return False
    z=int(sha1(message),16)%Q
    w=pow(s,-1,Q); u1=(z*w)%Q; u2=(r*w)%Q
    v=((pow(G,u1,P)*pow(public_key,u2,P))%P)%Q
    return v==r
