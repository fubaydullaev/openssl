"""Explicit synthetic-profile PKCS#8 and encrypted PKCS#12 interoperability."""
import ctypes
import hashlib
import hmac
from profile_evidence import children, oid, positive_integer, require, single, algorithm
from pki_explicit import matches_algorithm, certificate_fields
from reference_compare import curve_tuple
from profile_evidence import point_mul, bit_payload
from test_profile_evidence import der, seq, encode_oid
from prepare_pki_exchange import integer, alg

PBES2="1.2.840.113549.1.5.13"
PBKDF2="1.2.840.113549.1.5.12"
HMAC_SHA256="1.2.840.113549.2.9"
SHA256="2.16.840.1.101.3.4.2.1"
AES256_CBC="2.16.840.1.101.3.4.1.42"
DATA="1.2.840.113549.1.7.1"
SHROUDED="1.2.840.113549.1.12.10.1.2"
CERT_BAG="1.2.840.113549.1.12.10.1.3"
X509="1.2.840.113549.1.9.22.1"
LOCAL_ID="1.2.840.113549.1.9.21"


def octets(value):
    return der(4,value)


def pkcs8(profile,scalar):
    q=curve_tuple(profile["curve"])[3]
    require(0<scalar<q,"Private scalar outside subgroup")
    return seq(integer(0),alg(profile["pki"]["public_key"]),octets(octets(scalar.to_bytes(32,"little"))))


def read_pkcs8(data,profile):
    fields=children(single(data))
    require(len(fields)==3 and fields[0][:2]==(2,b"\0") and fields[2][0]==4,
            "Expected version-0 PrivateKeyInfo")
    matches_algorithm(algorithm(fields[1]),profile["pki"]["public_key"])
    value=single(fields[2][1])
    require(value[0]==4 and len(value[1])==32,"Expected explicit wrapped little-endian scalar")
    scalar=int.from_bytes(value[1],"little")
    require(0<scalar<curve_tuple(profile["curve"])[3],"Private scalar outside subgroup")
    return scalar


def matches_certificate(scalar,cert,profile):
    p,a,b,q,gx,gy,h=curve_tuple(profile["curve"])
    fields=children(certificate_fields(cert)["spki"])
    matches_algorithm(algorithm(fields[0]),profile["pki"]["public_key"])
    wrapped=single(bit_payload(fields[1]))
    require(wrapped[0]==4 and len(wrapped[1])==64,"Invalid leaf key encoding")
    x,y=point_mul(scalar,(gx,gy),p,a)
    return wrapped[1]==x.to_bytes(32,"little")+y.to_bytes(32,"little")


def aes_backend(library, botan_bridge=False):
    lib=ctypes.CDLL(str(library.resolve()))
    function=lib.botan_test_aes_cbc if botan_bridge else lib.crypto_ozmst270_alg2_crypt
    p=ctypes.c_void_p
    n=ctypes.c_size_t
    function.argtypes=([p,n,p,p,ctypes.c_int,p] if botan_bridge else
                       [ctypes.c_uint,p,p,n,p,n,p,n,ctypes.c_int])
    function.restype=ctypes.c_int
    def aes(data,key,iv,encrypt):
        require(len(data)>0 and len(data)%16==0 and len(key)==32 and len(iv)==16,
                "Invalid AES-CBC arguments")
        out=ctypes.create_string_buffer(len(data))
        args=(data,len(data),key,iv,int(encrypt),out) if botan_bridge else (
            2,out,data,len(data),key,len(key),iv,len(iv),int(encrypt))
        require(function(*args)==1,"Native AES-CBC failed")
        return out.raw
    return aes


def derive(password,salt,iterations):
    require(16<=len(salt)<=64 and 1000<=iterations<=1000000,"Invalid PBE parameters")
    return hashlib.pbkdf2_hmac("sha256",password.encode("utf8"),salt,iterations,32)


def encrypt_pkcs8(data,password,aes,salt,iv,iterations=4096):
    key=derive(password,salt,iterations)
    require(len(iv)==16,"Invalid IV")
    pad=16-len(data)%16
    encrypted=aes(data+bytes([pad])*pad,key,iv,True)
    prf=seq(encode_oid(HMAC_SHA256),der(5,b""))
    kdf=seq(encode_oid(PBKDF2),seq(octets(salt),integer(iterations),integer(32),prf))
    params=seq(kdf,seq(encode_oid(AES256_CBC),octets(iv)))
    return seq(seq(encode_oid(PBES2),params),octets(encrypted))


def decrypt_pkcs8(data,password,aes):
    fields=children(single(data))
    require(len(fields)==2 and fields[1][0]==4,"Malformed EncryptedPrivateKeyInfo")
    alg_fields=children(fields[0])
    require(len(alg_fields)==2 and oid(alg_fields[0])==PBES2,"Expected PBES2")
    params=children(alg_fields[1])
    require(len(params)==2,"Malformed PBES2 parameters")
    kdf,cipher=map(children,params)
    require(len(kdf)==2 and oid(kdf[0])==PBKDF2 and len(cipher)==2 and oid(cipher[0])==AES256_CBC,
            "Unsupported PBES2 suite")
    fields_kdf=children(kdf[1])
    require(len(fields_kdf)==4 and fields_kdf[0][0]==4 and fields_kdf[2][:2]==(2,b"\x20"),
            "Expected explicit PBKDF2 key length")
    matches_algorithm(algorithm(fields_kdf[3]),{"oid":HMAC_SHA256,"parameter_der":"0500"})
    salt=fields_kdf[0][1]; iterations=positive_integer(fields_kdf[1])
    require(cipher[1][0]==4 and len(cipher[1][1])==16,"Malformed AES IV")
    plain=aes(fields[1][1],derive(password,salt,iterations),cipher[1][1],False)
    pad=plain[-1]
    require(1<=pad<=16 and hmac.compare_digest(plain[-pad:],bytes([pad])*pad),"Invalid PKCS8 padding")
    return plain[:-pad]


def mac_key(password,salt,iterations):
    """RFC 7292 SHA-256 PKCS12 KDF diversifier 3, exactly one 32-byte block."""
    require(16<=len(salt)<=64 and 1000<=iterations<=1000000,"Invalid MAC KDF parameters")
    def extend(value):
        size=64*((len(value)+63)//64)
        return (value*((size+len(value)-1)//len(value)))[:size]
    encoded=password.encode("utf-16-be")+b"\0\0"
    value=hashlib.sha256(bytes([3])*64+extend(salt)+extend(encoded)).digest()
    for _ in range(iterations-1):
        value=hashlib.sha256(value).digest()
    return value


def content_info(data):
    return seq(encode_oid(DATA),der(160,octets(data)))


def read_content_info(node):
    fields=children(node)
    require(len(fields)==2 and oid(fields[0])==DATA,"Expected PKCS12 data ContentInfo")
    values=children(fields[1],160)
    require(len(values)==1 and values[0][0]==4,"Malformed PKCS12 content")
    return values[0][1]


def make_pfx(encrypted,chain,password,mac_salt,iterations=4096):
    require(len(chain)>=2,"Expected leaf and issuer certificates")
    # localKeyId is a synthetic deterministic association to the leaf certificate.
    local=hashlib.sha256(chain[0]).digest()[:20]
    attr=der(49,seq(encode_oid(LOCAL_ID),der(49,octets(local))))
    keybag=seq(encode_oid(SHROUDED),der(160,encrypted),attr)
    bags=[keybag]
    for i,cert in enumerate(chain):
        certbag=seq(encode_oid(X509),der(160,octets(cert)))
        bags.append(seq(encode_oid(CERT_BAG),der(160,certbag),attr if i==0 else b""))
    safe=seq(content_info(seq(*bags)))
    digest=hmac.new(mac_key(password,mac_salt,iterations),safe,hashlib.sha256).digest()
    mac=seq(seq(seq(encode_oid(SHA256),der(5,b"")),octets(digest)),octets(mac_salt),integer(iterations))
    return seq(integer(3),content_info(safe),mac)


def read_pfx(data,password,aes,profile):
    fields=children(single(data))
    require(len(fields)==3 and fields[0][:2]==(2,b"\x03"),"Expected MAC-protected PFX v3")
    safe=read_content_info(fields[1])
    mac=children(fields[2])
    require(len(mac)==3 and mac[1][0]==4,"Malformed MacData")
    digestinfo=children(mac[0])
    require(len(digestinfo)==2 and digestinfo[1][0]==4,"Malformed MAC digest")
    matches_algorithm(algorithm(digestinfo[0]),{"oid":SHA256,"parameter_der":"0500"})
    calculated=hmac.new(mac_key(password,mac[1][1],positive_integer(mac[2])),safe,hashlib.sha256).digest()
    require(hmac.compare_digest(calculated,digestinfo[1][1]),"PKCS12 MAC mismatch")
    infos=children(single(safe))
    require(len(infos)==1,"Expected one SafeContents")
    bags=children(single(read_content_info(infos[0])))
    require(3<=len(bags)<=9,"Unexpected bag count")
    encrypted=None; key_id=None; chain=[]; leaf_id=None
    def local_id(node):
        attrs=children(node,49)
        require(len(attrs)==1,"Expected exactly one localKeyId")
        fields=children(attrs[0])
        require(len(fields)==2 and oid(fields[0])==LOCAL_ID,"Invalid bag attribute")
        values=children(fields[1],49)
        require(len(values)==1 and values[0][0]==4,"Invalid localKeyId")
        return values[0][1]
    for bag in bags:
        fields=children(bag)
        require(len(fields) in (2,3),"Malformed SafeBag")
        kind=oid(fields[0])
        values=children(fields[1],160)
        require(len(values)==1,"Malformed bag value")
        if kind==SHROUDED:
            require(encrypted is None and len(fields)==3,"Expected single shrouded key")
            encrypted=values[0][2];key_id=local_id(fields[2])
        elif kind==CERT_BAG:
            cert=children(values[0])
            require(len(cert)==2 and oid(cert[0])==X509,"Expected X509 CertBag")
            certdata=children(cert[1],160)
            require(len(certdata)==1 and certdata[0][0]==4,"Malformed certificate bag")
            if len(fields)==3:
                require(leaf_id is None and not chain,"Only leaf may have localKeyId")
                leaf_id=local_id(fields[2])
            chain.append(certdata[0][1])
        else:
            raise ValueError("Unsupported PKCS12 bag")
    require(encrypted is not None and key_id==leaf_id and len(chain)>=2 and
            key_id==hashlib.sha256(chain[0]).digest()[:20],"Key/certificate association mismatch")
    clear=decrypt_pkcs8(encrypted,password,aes)
    scalar=read_pkcs8(clear,profile)
    require(matches_certificate(scalar,chain[0],profile),"Private key differs from leaf certificate")
    return scalar,chain
