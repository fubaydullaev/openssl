"""Verify a narrow test-only PKI profile with explicit numerical parameters."""
from datetime import datetime
from profile_evidence import (Invalid, algorithm, bit_payload, children, inspect, oid,
                              point_add, point_mul, require, single)
from reference_compare import curve_tuple, table_bytes

CONTENT_TYPE = "1.2.840.113549.1.9.3"
MESSAGE_DIGEST = "1.2.840.113549.1.9.4"
SIGNING_TIME = "1.2.840.113549.1.9.5"
DATA = "1.2.840.113549.1.7.1"
SIGNED_DATA = "1.2.840.113549.1.7.2"


def certificate_fields(data):
    inspect(data, "certificate")
    outer = children(single(data))
    fields = children(outer[0])
    start = int(fields[0][0] == 160)
    return {"serial": fields[start][2], "issuer": fields[start+2][2],
            "subject": fields[start+4][2], "spki": fields[start+5],
            "signed": outer[0][2], "sigalg": algorithm(outer[1]),
            "signature": bit_payload(outer[2])}


def matches_algorithm(observed, expected):
    require(observed["oid"] == expected["oid"] and
            observed["parameter_der"] == expected["parameter_der"],
            "AlgorithmIdentifier differs from explicit test profile")


def extract(data, kind, profile, issuer=None, detached_content=None, digest_function=None):
    """Extract signed DER/content, signature and signer SPKI; never establish trust."""
    require(len(data) <= 1024 * 1024, "Public specimen too large")
    require(kind == "cms" or detached_content is None, "Detached data applies only to CMS")
    if kind == "csr":
        inspect(data, "csr")
        outer = children(single(data))
        signed = outer[0][2]
        spki = children(outer[0])[2]
        sigalg, signature = algorithm(outer[1]), bit_payload(outer[2])
    elif kind == "certificate":
        cert = certificate_fields(data)
        signer = certificate_fields(issuer) if issuer is not None else cert
        require(cert["issuer"] == signer["subject"], "Certificate issuer name differs")
        signed, spki = cert["signed"], signer["spki"]
        sigalg, signature = cert["sigalg"], cert["signature"]
    elif kind == "cms":
        require(issuer is not None, "Supply the signer certificate")
        signer = certificate_fields(issuer)
        outer = children(single(data))
        require(len(outer) == 2 and oid(outer[0]) == SIGNED_DATA, "Expected CMS SignedData")
        wrapped = children(outer[1], 160)
        require(len(wrapped) == 1, "Malformed SignedData wrapper")
        fields = children(wrapped[0])
        require(len(fields) == 4 and fields[0][:2] == (2, b"\1"),
                "Expected one simple version-1 SignedData object")
        digests = children(fields[1], 49)
        require(len(digests) == 1, "Exactly one digest algorithm required")
        matches_algorithm(algorithm(digests[0]), profile["pki"]["digest"])
        encapsulated = children(fields[2])
        require(len(encapsulated) in (1, 2) and oid(encapsulated[0]) == DATA,
                "Expected id-data content")
        if len(encapsulated) == 2:
            require(detached_content is None, "Unexpected detached content for attached CMS")
            content = children(encapsulated[1], 160)
            require(len(content) == 1 and content[0][0] == 4, "Expected primitive OCTET STRING")
            signed = content[0][1]
        else:
            require(isinstance(detached_content, bytes), "Detached content is required")
            signed = detached_content
        infos = children(fields[3], 49)
        require(len(infos) == 1, "Exactly one signer required")
        info = children(infos[0])
        require(len(info) in (5, 6) and info[0][:2] == (2, b"\1") and info[-1][0] == 4,
                "Malformed SignerInfo")
        if len(info) == 6:
            require(info[3][0] == 160 and digest_function is not None,
                    "Signed attributes require an explicit digest adapter")
            attrs = children(info[3], 160)
            require([x[2] for x in attrs] == sorted(x[2] for x in attrs),
                    "Non-canonical signed attribute order")
            values = {}
            for attr in attrs:
                fields = children(attr)
                require(len(fields) == 2, "Malformed signed attribute")
                identifier = oid(fields[0])
                require(identifier not in values, "Duplicate signed attribute")
                value = children(fields[1], 49)
                require(len(value) == 1, "Expected one signed attribute value")
                values[identifier] = value[0]
            require(set(values) in ({CONTENT_TYPE, MESSAGE_DIGEST},
                                    {CONTENT_TYPE, MESSAGE_DIGEST, SIGNING_TIME}),
                    "Missing or unsupported signed attribute")
            require(oid(values[CONTENT_TYPE]) == DATA, "Signed content type mismatch")
            digest = digest_function(signed, table_bytes(profile["hash"]))
            require(isinstance(digest, bytes) and len(digest) == 32 and
                    values[MESSAGE_DIGEST][:2] == (4, digest), "Signed content digest mismatch")
            if SIGNING_TIME in values:
                time = values[SIGNING_TIME]
                formats = {23:"%y%m%d%H%M%SZ",24:"%Y%m%d%H%M%SZ"}
                require(time[0] in formats and len(time[1]) == (13 if time[0] == 23 else 15),
                        "Invalid signing time")
                try:
                    datetime.strptime(time[1].decode("ascii"),formats[time[0]])
                except (ValueError,UnicodeError) as exc:
                    raise Invalid("Invalid signing time") from exc
            # CMS signs the universal DER SET encoding, not its context tag.
            signed = bytes([49]) + info[3][2][1:]
        sid = children(info[1])
        require(len(sid) == 2 and sid[0][2] == signer["issuer"] and sid[1][2] == signer["serial"],
                "CMS issuer-and-serial differs from supplied signer")
        matches_algorithm(algorithm(info[2]), profile["pki"]["digest"])
        spki = signer["spki"]
        sigalg, signature = algorithm(info[-2]), info[-1][1]
    else:
        raise Invalid("Unsupported specimen type")
    matches_algorithm(sigalg, profile["pki"]["signature"])
    public = signer_point(spki, profile)
    require(len(signature) == 64 and profile["pki"]["signature"]["encoding"] == "sr_big",
            "Unsupported signature encoding")
    s, r = (int.from_bytes(signature[i:i+32], "big") for i in (0, 32))
    return signed, public, r, s


def signer_point(spki, profile):
    key = children(spki)
    require(len(key) == 2, "Malformed signer SPKI")
    matches_algorithm(algorithm(key[0]), profile["pki"]["public_key"])
    public = bit_payload(key[1])
    if profile["pki"]["public_key"]["encoding"] == "octet_string":
        wrapped = single(public)
        require(wrapped[0] == 4, "Expected wrapped public key")
        public = wrapped[1]
    else:
        require(profile["pki"]["public_key"]["encoding"] == "raw", "Unknown key encoding")
    require(len(public) == 64 and profile["pki"]["public_key"]["byte_order"] == "little",
            "Unsupported public-key encoding")
    return tuple(int.from_bytes(public[i:i+32], "little") for i in (0, 32))


def verify(data, kind, profile, digest_function, issuer=None, detached_content=None):
    signed, public, r, s = extract(data, kind, profile, issuer, detached_content, digest_function)
    return verify_components(signed, public, r, s, profile, digest_function)


def verify_components(signed, public, r, s, profile, digest_function):
    require(profile["pki"]["digest"]["integer_order"] == "little", "Unsupported digest order")
    p, a, b, q, gx, gy, _ = curve_tuple(profile["curve"])
    x, y = public
    require(0 <= x < p and 0 <= y < p and (y*y-x*x*x-a*x-b) % p == 0 and
            point_mul(q, public, p, a) is None, "Signer key outside subgroup")
    if not (0 < r < q and 0 < s < q):
        return False
    digest = digest_function(signed, table_bytes(profile["hash"]))
    require(isinstance(digest, bytes) and len(digest) == 32, "Expected 32-byte digest")
    e = int.from_bytes(digest, "little") % q or 1
    inv = pow(e, -1, q)
    value = point_add(point_mul(s*inv % q, (gx, gy), p, a),
                      point_mul(-r*inv % q, public, p, a), p, a)
    return value is not None and value[0] % q == r
