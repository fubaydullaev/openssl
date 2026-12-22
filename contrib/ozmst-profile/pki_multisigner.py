"""Explicit-profile embedded CMS and direct full-CRL interoperability."""
from profile_evidence import (algorithm, bit_payload, children, oid, require,
                              single, positive_integer)
from pki_explicit import (DATA, SIGNED_DATA, certificate_fields, matches_algorithm,
                          signer_point, verify_components, verify)
from pki_chain import verify_chain, certificate_time
from test_profile_evidence import der, seq, encode_oid


def sorted_children(node, tag):
    values = children(node, tag)
    require([x[2] for x in values] == sorted(x[2] for x in values),
            "Noncanonical DER SET ordering")
    return values


def issuer_crl_usage(cert):
    outer = children(single(cert))
    fields = children(outer[0])
    i = int(fields[0][0] == 160)
    for field in fields[i+6:]:
        if field[0] != 163:
            continue
        for extension in children(children(field, 163)[0]):
            items = children(extension)
            if oid(items[0]) == "2.5.29.15":
                value = single(items[-1][1])
                require(value[0] == 3 and len(value[1]) >= 2, "Malformed CRL KeyUsage")
                return bool(value[1][1] & 2)
    return True


def parse_crl(data):
    outer = children(single(data))
    require(len(outer)==3,"Malformed CertificateList")
    fields = children(outer[0])
    require(len(fields) in (5,6) and fields[0][:2]==(2,b"\1") and
            fields[1][2]==outer[1][2] and fields[2][0]==48,
            "Expected direct version-2 CRL with nextUpdate")
    this_update,next_update=certificate_time(fields[3]),certificate_time(fields[4])
    require(this_update<next_update,"Invalid CRL validity interval")
    revoked={}
    if len(fields)==6:
        for entry in children(fields[5]):
            items=children(entry)
            require(len(items)==2,"Unsupported CRL entry extensions")
            serial=positive_integer(items[0])
            require(serial not in revoked,"Duplicate revoked serial")
            revoked[serial]=certificate_time(items[1])
    return {"issuer":fields[2][2],"signed":outer[0][2],"algorithm":algorithm(outer[1]),
            "signature":bit_payload(outer[2]),"this_update":this_update,"next_update":next_update,
            "revoked":revoked}


def verify_crl(data, issuer, profile, digest_function, at):
    info=parse_crl(data)
    cert=certificate_fields(issuer)
    require(info["issuer"]==cert["subject"] and info["this_update"]<=at<=info["next_update"],
            "CRL issuer or validity mismatch")
    require(issuer_crl_usage(issuer),"Issuer lacks cRLSign")
    matches_algorithm(info["algorithm"],profile["pki"]["signature"])
    signature=info["signature"]
    require(len(signature)==64,"Malformed CRL signature")
    s,r=(int.from_bytes(signature[i:i+32],"big") for i in (0,32))
    require(verify_components(info["signed"],signer_point(cert["spki"],profile),r,s,profile,digest_function),
            "CRL signature invalid")
    return info


def build_path(leaf, certificates, roots):
    chain=[leaf]
    while chain[-1] not in roots:
        require(len(chain)<8,"Certificate path too long")
        issuer=certificate_fields(chain[-1])["issuer"]
        parents=[c for c in certificates if c not in chain and certificate_fields(c)["subject"]==issuer]
        require(len(parents)==1,"Missing or ambiguous issuer")
        chain.append(parents[0])
    require(len(chain)>=2,"Expected trusted issuer path")
    return chain


def check_revocation(chain, crls, profile, digest_function, at):
    for child,issuer in zip(chain,chain[1:]):
        name=certificate_fields(issuer)["subject"]
        matches=[crl for crl in crls if parse_crl(crl)["issuer"]==name]
        require(len(matches)==1,"Missing or ambiguous direct issuer CRL")
        revocations=verify_crl(matches[0],issuer,profile,digest_function,at)["revoked"]
        serial=positive_integer(single(certificate_fields(child)["serial"]))
        require(serial not in revocations or revocations[serial]>at,"Certificate revoked")


def profile_for(cert, profiles):
    key=algorithm(children(certificate_fields(cert)["spki"])[0])
    candidates=[p for p in profiles if key["oid"]==p["pki"]["public_key"]["oid"] and
                key["parameter_der"]==p["pki"]["public_key"]["parameter_der"]]
    require(len(candidates)==1,"Missing or ambiguous explicit profile")
    return candidates[0]


def unpack(data):
    require(len(data)<=1024*1024,"CMS input too large")
    outer=children(single(data))
    require(len(outer)==2 and oid(outer[0])==SIGNED_DATA,"Expected SignedData")
    wrapped=children(outer[1],160)
    require(len(wrapped)==1,"Malformed SignedData wrapper")
    fields=children(wrapped[0])
    require(len(fields)==6 and fields[0][:2]==(2,b"\1"),"Expected certificates and CRLs in version-1 SignedData")
    digests=sorted_children(fields[1],49)
    certificates=[c[2] for c in sorted_children(fields[3],160)]
    crls=[c[2] for c in sorted_children(fields[4],161)]
    infos=sorted_children(fields[5],49)
    require(1<=len(infos)<=16 and 2<=len(certificates)<=32 and 1<=len(crls)<=32 and
            len(set(certificates))==len(certificates) and len(set(crls))==len(crls),
            "Unexpected or duplicate embedded objects")
    require(all(c[0]==48 for c in children(fields[3],160)+children(fields[4],161)),
            "Unsupported certificate or revocation-info choice")
    return fields,digests,certificates,crls,infos


def verify_signed_data(data, profiles, trusted_roots, digest_function, at, detached_content=None):
    """Require every signer, embedded path and direct CRL to verify.

    Embedded roots never become trusted by their inclusion. Only issuer-and-
    serial SignerIdentifiers, id-data, direct complete CRLs and the explicit
    profiles supplied by the caller are supported.
    """
    fields,digests,certificates,crls,infos=unpack(data)
    available=list(dict.fromkeys(certificates+list(trusted_roots)))
    seen=set()
    for info in infos:
        values=children(info)
        require(len(values) in (5,6),"Malformed SignerInfo")
        sid=children(values[1])
        require(len(sid)==2,"Expected issuer-and-serial SignerIdentifier")
        identity=(sid[0][2],sid[1][2])
        require(identity not in seen,"Duplicate signer identifier")
        seen.add(identity)
        matches=[c for c in certificates if (certificate_fields(c)["issuer"],
                  certificate_fields(c)["serial"])==identity]
        require(len(matches)==1,"Missing or ambiguous embedded signer certificate")
        cert=matches[0]
        profile=profile_for(cert,profiles)
        require(sum(x[2]==values[2][2] for x in digests)==1,"Signer digest absent or duplicated")
        # Reuse the existing strict single-signer CMS parser with the exact
        # original encapsulated content and SignerInfo.
        one=seq(encode_oid(SIGNED_DATA),der(160,seq(fields[0][2],der(49,values[2][2]),
                fields[2][2],der(49,info[2]))))
        require(verify(one,"cms",profile,digest_function,cert,detached_content),"CMS signature invalid")
        chain=build_path(cert,available,trusted_roots)
        verify_chain(chain,chain[-1],profile,digest_function,at)
        check_revocation(chain,crls,profile,digest_function,at)
    return len(seen)
