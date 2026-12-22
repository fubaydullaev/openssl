"""Bounded explicit-profile certificate-chain signature and CA checks."""
from datetime import datetime, timezone
from profile_evidence import children, oid, require, single
from pki_explicit import certificate_fields, verify

BASIC = "2.5.29.19"
USAGE = "2.5.29.15"


def certificate_time(node):
    formats = {23: "%y%m%d%H%M%SZ", 24: "%Y%m%d%H%M%SZ"}
    require(node[0] in formats, "Unsupported validity time")
    text = node[1].decode("ascii")
    require(len(text) == (13 if node[0] == 23 else 15) and text.endswith("Z"),
            "Noncanonical validity time")
    result = datetime.strptime(text, formats[node[0]]).replace(tzinfo=timezone.utc)
    if node[0] == 23:
        year = int(text[:2])
        result = result.replace(year=1900+year if year >= 50 else 2000+year)
    return result


def constraints(data, at):
    outer = children(single(data))
    fields = children(outer[0])
    index = int(fields[0][0] == 160)
    validity = children(fields[index+3])
    require(len(validity) == 2 and certificate_time(validity[0]) <= at <= certificate_time(validity[1]),
            "Certificate outside validity interval")
    extensions = {}
    seen_extensions = False
    for field in fields[index+6:]:
        require(field[0] == 163 and not seen_extensions, "Unsupported or duplicate optional certificate field")
        seen_extensions = True
        wrapped = children(field,163)
        require(len(wrapped)==1, "Malformed extensions wrapper")
        for extension in children(wrapped[0]):
            parts = children(extension)
            require(len(parts) in (2,3), "Malformed extension")
            identifier = oid(parts[0])
            require(identifier not in extensions, "Duplicate extension")
            critical = len(parts)==3
            require(not critical or parts[1][:2]==(1,b"\xff"), "Invalid critical flag")
            require(parts[-1][0]==4, "Malformed extension value")
            require(not critical or identifier in (BASIC,USAGE), "Unsupported critical extension")
            extensions[identifier] = (critical,parts[-1][1])
    ca, path_len = False, None
    if BASIC in extensions:
        critical, raw = extensions[BASIC]
        fields = children(single(raw))
        if fields and fields[0][0]==1:
            require(fields[0][:2]==(1,b"\xff"), "Invalid cA boolean")
            ca=True
            fields=fields[1:]
        require(len(fields)<=1, "Malformed BasicConstraints")
        if fields:
            require(ca and fields[0][0]==2, "Unexpected path length")
            raw=fields[0][1]
            require(raw and not raw[0]&128 and (len(raw)==1 or raw[0]!=0 or raw[1]&128),
                    "Invalid path length")
            path_len=int.from_bytes(raw,"big")
        require(not ca or critical,"CA BasicConstraints must be critical")
    can_sign=True
    if USAGE in extensions:
        node=single(extensions[USAGE][1])
        require(node[0]==3 and len(node[1])>=2 and node[1][0]<=7 and
                node[1][-1]&((1<<node[1][0])-1)==0,"Invalid KeyUsage")
        can_sign=bool(node[1][1]&4)
    return ca,path_len,can_sign


def verify_chain(chain, trusted_root, profile, digest_function, at):
    """Verify a leaf-first explicit-profile path with a pinned trusted root.

    Revocation, name constraints, policy processing and heterogeneous profiles
    are outside this bounded test verifier. Unsupported critical extensions fail.
    """
    require(2<=len(chain)<=8 and chain[-1]==trusted_root,"Untrusted or malformed chain")
    require(len(set(chain))==len(chain),"Duplicate certificate in chain")
    require(at.tzinfo is not None,"Use an explicit timezone-aware validation time")
    limits=[constraints(cert,at) for cert in chain]
    require(not limits[0][0],"Expected end-entity leaf")
    for i in range(1,len(chain)):
        ca,path_len,can_sign=limits[i]
        require(ca and can_sign,"Issuer cannot sign certificates")
        subordinate=sum(1 for j in range(1,i)
                        if certificate_fields(chain[j])["issuer"]!=certificate_fields(chain[j])["subject"])
        require(path_len is None or subordinate<=path_len,"CA path length exceeded")
    require(verify(chain[-1],"certificate",profile,digest_function),"Root self-signature invalid")
    for child,parent in zip(chain,chain[1:]):
        require(verify(child,"certificate",profile,digest_function,parent),"Chain signature invalid")
    return True
