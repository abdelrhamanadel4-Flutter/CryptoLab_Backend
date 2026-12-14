"""Educational SHA-1 and DSA-style DSS demonstration. Tiny DSS parameters are NOT secure."""
import secrets
import struct


def _rol(value, count):
    return ((value << count) | (value >> (32-count))) & 0xffffffff


def sha1(data):
    if isinstance(data, str):
        data = data.encode('utf-8')
    data = bytearray(data)
    bit_length = len(data) * 8
    data.append(0x80)
    while (len(data) * 8) % 512 != 448:
        data.append(0)
    data += struct.pack('>Q', bit_length)
    h0,h1,h2,h3,h4 = 0x67452301,0xEFCDAB89,0x98BADCFE,0x10325476,0xC3D2E1F0
    for offset in range(0,len(data),64):
        w=list(struct.unpack('>16I',data[offset:offset+64]))
        for i in range(16,80):
            w.append(_rol(w[i-3]^w[i-8]^w[i-14]^w[i-16],1))
        a,b,c,d,e=h0,h1,h2,h3,h4
        for i in range(80):
            if i<20: f=(b&c)|((~b)&d); k=0x5A827999
            elif i<40: f=b^c^d; k=0x6ED9EBA1
            elif i<60: f=(b&c)|(b&d)|(c&d); k=0x8F1BBCDC
            else: f=b^c^d; k=0xCA62C1D6
            temp=(_rol(a,5)+f+e+k+w[i])&0xffffffff
            e,d,c,b,a=d,c,_rol(b,30),a,temp
        h0=(h0+a)&0xffffffff; h1=(h1+b)&0xffffffff
        h2=(h2+c)&0xffffffff; h3=(h3+d)&0xffffffff; h4=(h4+e)&0xffffffff
    return ''.join(f'{x:08x}' for x in (h0,h1,h2,h3,h4))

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
