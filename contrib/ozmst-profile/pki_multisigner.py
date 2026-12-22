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


def extensions(node):
    result = {}
    for extension in children(node):
        parts = children(extension)
        require(len(parts) in (2, 3) and parts[-1][0] == 4, "Malformed CRL extension")
        identifier = oid(parts[0])
        require(identifier not in result, "Duplicate CRL extension")
        critical = len(parts) == 3
        require(not critical or parts[1][:2] == (1, b"\xff"), "Invalid critical flag")
        result[identifier] = (critical, single(parts[-1][1]))
    return result


def crl_number(node):
    require(node[0] == 2 and 1 <= len(node[1]) <= 20 and not node[1][0] & 128,
            "Invalid CRL number")
    require(len(node[1]) == 1 or node[1][0] != 0 or node[1][1] & 128,
            "Non-minimal CRL number")
    return int.from_bytes(node[1], "big")


def parse_crl(data):
    outer = children(single(data))
    require(len(outer) == 3, "Malformed CertificateList")
    fields = children(outer[0])
    version = bool(fields and fields[0][0] == 2)
    if version:
        require(fields[0][:2] == (2, b"\1"), "Unsupported CRL version")
        fields = fields[1:]
    require(4 <= len(fields) <= 6 and fields[0][2] == outer[1][2] and fields[1][0] == 48,
            "Expected complete CRL with nextUpdate")
    this_update, next_update = certificate_time(fields[2]), certificate_time(fields[3])
    require(this_update < next_update, "Invalid CRL validity interval")
    revoked, reasons = {}, {}
    optional = fields[4:]
    if optional and optional[0][0] == 48:
        for entry in children(optional.pop(0)):
            items = children(entry)
            require(len(items) in (2, 3), "Malformed revoked entry")
            serial = positive_integer(items[0])
            require(serial not in revoked, "Duplicate revoked serial")
            revoked[serial] = certificate_time(items[1])
            reason = 0
            if len(items) == 3:
                require(version, "Version 1 CRL cannot contain extensions")
                entry_ext = extensions(items[2])
                require(set(entry_ext) <= {"2.5.29.21", "2.5.29.24"}, "Unsupported CRL entry extension")
                if "2.5.29.21" in entry_ext:
                    critical, node = entry_ext["2.5.29.21"]
                    require(not critical and node[0] == 10 and len(node[1]) == 1 and
                            node[1][0] in (0,1,2,3,4,5,6,8,9,10), "Invalid CRL reason")
                    reason = node[1][0]
                if "2.5.29.24" in entry_ext:
                    critical, node = entry_ext["2.5.29.24"]
                    require(not critical and node[0] == 24, "Invalid invalidity date")
                    certificate_time(node)
            reasons[serial] = reason
    ext = {}
    if optional:
        require(version and len(optional) == 1, "Unexpected CRL extensions")
        wrapped = children(optional[0], 160)
        require(len(wrapped) == 1, "Malformed CRL extensions wrapper")
        ext = extensions(wrapped[0])
    require(set(ext) <= {"2.5.29.20", "2.5.29.27", "2.5.29.35"},
            "Unsupported CRL scope or extension")
    number = base = aki = None
    if "2.5.29.20" in ext:
        critical, node = ext["2.5.29.20"]
        require(not critical, "Unexpected critical CRL number")
        number = crl_number(node)
    if "2.5.29.27" in ext:
        critical, node = ext["2.5.29.27"]
        base = crl_number(node)
        require(critical and number is not None and number > base, "Invalid delta CRL indicator")
    if "2.5.29.35" in ext:
        critical, node = ext["2.5.29.35"]
        parts = children(node)
        require(not critical and len(parts) == 1 and parts[0][0] == 128 and parts[0][1],
                "Unsupported CRL authority key identifier")
        aki = parts[0][1]
    require(base is not None or 8 not in reasons.values(), "removeFromCRL requires a delta CRL")
    return {"issuer": fields[1][2], "signed": outer[0][2], "algorithm": algorithm(outer[1]),
            "signature": bit_payload(outer[2]), "this_update": this_update, "next_update": next_update,
            "revoked": revoked, "reasons": reasons, "number": number, "base": base, "aki": aki}


def merge_crls(complete, delta, at):
    require(complete["base"] is None, "Expected complete CRL")
    revoked = dict(complete["revoked"])
    if delta is None:
        return revoked
    require(delta["base"] is not None and complete["number"] is not None and
            delta["base"] <= complete["number"] < delta["number"] and
            complete["issuer"] == delta["issuer"] and complete["aki"] is not None and
            complete["aki"] == delta["aki"] and complete["this_update"] <= delta["this_update"],
            "Incompatible base and delta CRLs")
    for serial, when in delta["revoked"].items():
        if when > at:
            continue
        if delta["reasons"][serial] == 8:
            require(serial not in revoked or complete["reasons"][serial] == 6,
                    "removeFromCRL cannot clear permanent revocation")
            revoked.pop(serial, None)
        else:
            revoked[serial] = when
    return revoked



def verify_crl(data, issuer, profile, digest_function, at):
    info=parse_crl(data)
    cert=certificate_fields(issuer)
    require(info["issuer"]==cert["subject"] and info["this_update"]<=at<=info["next_update"],
            "CRL issuer or validity mismatch")
    require(issuer_crl_usage(issuer),"Issuer lacks cRLSign")
    # The CRL signature binds the issuer key. If both identifiers are present,
    # also enforce the certificate's subjectKeyIdentifier association.
    if info["aki"] is not None:
        fields = children(children(single(issuer))[0])
        index = int(fields[0][0] == 160)
        for field in fields[index+6:]:
            if field[0] == 163:
                ext = extensions(children(field, 163)[0])
                if "2.5.29.14" in ext:
                    critical, node = ext["2.5.29.14"]
                    require(not critical and node[0] == 4 and node[1] == info["aki"],
                            "CRL authority key identifier mismatch")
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
        infos=[verify_crl(c,issuer,profile,digest_function,at) for c in matches]
        complete=[c for c in infos if c["base"] is None]
        delta=[c for c in infos if c["base"] is not None]
        require(len(complete)==1 and len(delta)<=1,"Missing or ambiguous direct issuer CRL")
        revocations=merge_crls(complete[0],delta[0] if delta else None,at)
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
