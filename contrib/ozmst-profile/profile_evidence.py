"""Local Ozmst public certificate/CSR metadata and candidate-profile checks."""
import argparse
import base64
import json
import re
from pathlib import Path

BASE = "1.2.860.3.15.2"
KEY = BASE + ".1.2.1"
SIGNATURE = BASE + ".1.2.2.2"
CURVES = {KEY + "." + str(i) for i in range(1, 8)}
HASH = BASE + ".3.2.1"
CIPHER = BASE + ".2.3.1"
HASH_SETS = {HASH + ".0", HASH + ".1"}
CIPHER_SETS = {CIPHER + ".0", CIPHER + ".1"}
SIGNATURE_SETS = {SIGNATURE + "." + str(i) for i in range(1, 6)}


class Invalid(ValueError):
    pass


def require(condition, message):
    if not condition:
        raise Invalid(message)


def tlv(data, pos=0):
    start = pos
    require(pos + 2 <= len(data), "Truncated DER")
    tag, length = data[pos:pos + 2]
    pos += 2
    require(tag & 31 != 31, "Unsupported high-tag-number DER")
    if length >= 128:
        width = length & 127
        require(1 <= width <= 4 and pos + width <= len(data), "Invalid DER length")
        require(data[pos] != 0, "Non-minimal DER length")
        length = int.from_bytes(data[pos:pos + width], "big")
        require(length >= 128, "Non-minimal DER length")
        pos += width
    end = pos + length
    require(end <= len(data), "Truncated DER value")
    return (tag, data[pos:end], data[start:end]), end


def single(data):
    item, end = tlv(data)
    require(end == len(data), "Trailing DER bytes")
    return item


def children(node, tag=48):
    require(node[0] == tag, "Unexpected DER tag")
    data = node[1]
    items = []
    pos = 0
    while pos != len(data):
        item, pos = tlv(data, pos)
        items.append(item)
    return items


def oid(node):
    require(node[0] == 6 and 1 <= len(node[1]) <= 256, "Missing or oversized OID")
    values, arc, start = [], 0, True
    for byte in node[1]:
        require(not (start and byte == 128), "Non-minimal OID")
        arc = (arc << 7) | (byte & 127)
        start = not bool(byte & 128)
        if start:
            values.append(arc)
            arc = 0
    require(start, "Truncated OID")
    first = values.pop(0)
    root = min(2, first // 40)
    return ".".join(map(str, [root, first - 40 * root] + values))


def algorithm(node):
    fields = children(node)
    require(1 <= len(fields) <= 2, "Malformed AlgorithmIdentifier")
    result = {"oid": oid(fields[0]), "parameter_der": None,
              "parameter_shape": "absent", "parameter_oids": []}
    if len(fields) == 2:
        param = fields[1]
        result["parameter_der"] = param[2].hex()
        if param[0] == 6:
            result["parameter_shape"] = "oid"
            result["parameter_oids"] = [oid(param)]
        elif param[0] == 48:
            result["parameter_shape"] = "sequence"
            result["parameter_oids"] = [oid(x) for x in children(param) if x[0] == 6]
        elif param[0] == 5:
            require(not param[1], "Invalid NULL parameter")
            result["parameter_shape"] = "null"
        else:
            result["parameter_shape"] = "tag-" + format(param[0], "02x")
    return result


def bit_payload(node):
    require(node[0] == 3 and node[1] and node[1][0] == 0,
            "Expected octet-aligned BIT STRING")
    return node[1][1:]


def positive_integer(node):
    value = node[1]
    require(node[0] == 2 and value and not value[0] & 128,
            "Expected positive DER INTEGER")
    require(len(value) == 1 or value[0] != 0 or value[1] & 128,
            "Non-minimal DER INTEGER")
    integer = int.from_bytes(value, "big")
    require(integer > 0, "Zero DER INTEGER")
    return integer


def payload_shape(data):
    result = {"bit_string_bytes": len(data), "octet_string_candidate_bytes": None,
              "integer_pair_candidate_bytes": None}
    # A raw binary value can incidentally have these shapes; never infer encoding.
    try:
        node = single(data)
        if node[0] == 4:
            result["octet_string_candidate_bytes"] = len(node[1])
        elif node[0] == 48:
            pair = children(node)
            if len(pair) == 2:
                result["integer_pair_candidate_bytes"] = [
                    (positive_integer(item).bit_length() + 7) // 8 for item in pair]
    except Invalid:
        pass
    return result


def inspect(data, kind):
    require(len(data) <= 1024 * 1024, "Input too large")
    if data.startswith(b"-----BEGIN"):
        match = re.fullmatch(rb"-----BEGIN ([A-Z ]+)-----\s*([A-Za-z0-9+/=\s]+)-----END \1-----\s*", data)
        require(match is not None, "Malformed PEM")
        labels = (b"CERTIFICATE REQUEST", b"NEW CERTIFICATE REQUEST") if kind == "csr" else (b"CERTIFICATE",)
        require(match[1] in labels, "PEM type does not match requested public sample")
        data = base64.b64decode(re.sub(rb"\s+", b"", match[2]), validate=True)
    outer = children(single(data))
    require(len(outer) == 3, "Malformed public PKI object")
    contents = children(outer[0])
    sigalg = algorithm(outer[1])
    if kind == "csr":
        require(len(contents) == 4 and contents[0][:2] == (2, b"\0") and
                contents[1][0] == 48 and contents[3][0] == 160, "Malformed PKCS#10 request")
        spki = contents[2]
    else:
        index = 0
        if contents and contents[0][0] == 160:
            version = children(contents[0], 160)
            require(len(version) == 1 and version[0][:2] in ((2, b"\0"), (2, b"\1"), (2, b"\2")),
                    "Unsupported certificate version")
            index = 1
        require(len(contents) >= index + 6 and
                [x[0] for x in contents[index:index + 6]] == [2, 48, 48, 48, 48, 48],
                "Malformed TBSCertificate")
        require(contents[index + 1][2] == outer[1][2], "Certificate signature identifiers differ")
        spki = contents[index + 5]
    fields = children(spki)
    require(len(fields) == 2, "Malformed SubjectPublicKeyInfo")
    key = algorithm(fields[0])
    key["payload"] = payload_shape(bit_payload(fields[1]))
    sigalg["payload"] = payload_shape(bit_payload(outer[2]))
    return {"kind": kind, "public_key": key, "signature": sigalg}


def match_encoding(observed, expected, label):
    require(observed["oid"] == expected["oid"], label + " algorithm OID mismatch")
    require(observed["parameter_der"] == expected["parameter_der"], label + " parameters mismatch")
    shape, encoding = observed["payload"], expected["encoding"]
    require(encoding in ("raw", "octet_string", "der_integer_pair"), "Unknown declared payload encoding")
    if encoding == "der_integer_pair":
        sizes = shape["integer_pair_candidate_bytes"]
        width = expected["integer_bytes"]
        require(type(width) is int and 1 <= width <= 32 and sizes is not None and
                all(size <= width for size in sizes), label + " integer pair differs")
    else:
        n = expected["payload_bytes"]
        actual = shape["bit_string_bytes"] if encoding == "raw" else shape["octet_string_candidate_bytes"]
        require(type(n) is int and n > 0 and n == actual, label + " payload size differs")


def probable_prime(n):
    if n < 2:
        return False
    for p in (2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37, 41, 43, 47, 53):
        if n % p == 0:
            return n == p
    d, k = n - 1, 0
    while d % 2 == 0:
        d //= 2
        k += 1
    for a in (2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37, 41, 43, 47, 53):
        x = pow(a, d, n)
        if x in (1, n - 1):
            continue
        for _ in range(k - 1):
            x = x * x % n
            if x == n - 1:
                break
        else:
            return False
    return True


def point_add(left, right, p, a):
    if left is None:
        return right
    if right is None:
        return left
    x, y = left
    u, v = right
    if x == u and (y + v) % p == 0:
        return None
    slope = ((3*x*x+a)*pow(2*y, -1, p) if left == right else
             (v-y)*pow(u-x, -1, p)) % p
    z = (slope*slope-x-u) % p
    return z, (slope*(x-z)-y) % p


def point_mul(k, point, p, a):
    result = None
    while k:
        if k & 1:
            result = point_add(result, point, p, a)
        point = point_add(point, point, p, a)
        k >>= 1
    return result


def hex_integer(value):
    require(isinstance(value, str) and re.fullmatch(r"[0-9a-fA-F]{1,64}", value) is not None,
            "Expected an unsigned <=256-bit hexadecimal integer")
    return int(value, 16)


def curve_check(curve):
    require(curve["oid"] in CURVES, "Unknown Ozmst curve OID")
    p, a, b, q, gx, gy = (hex_integer(curve[k]) for k in ("p","a","b","q","gx","gy"))
    h = curve["h"]
    require(type(h) is int and 1 <= h <= 4 and p.bit_length() == 256 and q.bit_length() in (255,256),
            "Unsupported numerical domain bounds")
    require(0 < a < p and 0 < b < p and 0 <= gx < p and 0 <= gy < p,
            "Invalid curve coefficient or point range")
    require(probable_prime(p) and probable_prime(q), "Composite field/order")
    require((4*a*a*a + 27*b*b) % p != 0, "Singular curve")
    order = h*q
    require(order != p and (p + 1 - order)**2 <= 4*p, "Invalid cardinality candidate")
    require(all(pow(p,i,q) != 1 for i in range(1,32)), "Embedding-degree bound failed")
    require((gy*gy - gx*gx*gx - a*gx - b) % p == 0, "Generator off curve")
    require(point_mul(q,(gx,gy),p,a) is None, "Generator outside subgroup")


def table_check(table, allowed):
    require(table["oid"] in allowed, "Unknown substitution table OID")
    require(isinstance(table["sbox_hex"], str) and
            re.fullmatch(r"[a-fA-F0-9]{256}", table["sbox_hex"]) is not None,
            "Expected 128 explicitly ordered substitution bytes")
    values = bytes.fromhex(table["sbox_hex"])
    require(all(x <= 15 for x in values), "Substitution entry out of range")
    return all(len(set(values[i:i+16])) == 16 for i in range(0,128,16))


def profile_check(profile, observed=None):
    source = profile["source"]
    require(all(isinstance(source[k], str) and source[k].strip()
                for k in ("authority","document","reference")), "Missing caller-supplied provenance")
    curve_check(profile["curve"])
    hash_permutation = table_check(profile["hash"], HASH_SETS)
    cipher_permutation = None
    if "cipher" in profile:
        cipher_permutation = table_check(profile["cipher"], CIPHER_SETS)
    require(profile["signature_profile_oid"] in SIGNATURE_SETS, "Unknown combined profile OID")
    pki = profile["pki"]
    require(pki["public_key"]["oid"] == KEY, "Unknown Ozmst key algorithm")
    require(pki["signature"]["oid"] in ({SIGNATURE} | SIGNATURE_SETS), "Unknown Ozmst signature algorithm")
    if pki["signature"]["oid"] in SIGNATURE_SETS:
        require(pki["signature"]["oid"] == profile["signature_profile_oid"], "Declared named signature profile differs")
    for entry in (pki["public_key"],pki["signature"]):
        der = entry["parameter_der"]
        if der is not None:
            require(isinstance(der,str) and len(der)%2==0 and
                    re.fullmatch(r"[0-9a-f]*",der) is not None, "Invalid declared parameter DER")
            single(bytes.fromhex(der))
        encoding=entry["encoding"]
        require(encoding in ("raw","octet_string","der_integer_pair"), "Invalid declared BIT STRING encoding")
        if encoding=="der_integer_pair":
            require(type(entry["integer_bytes"]) is int and 1<=entry["integer_bytes"]<=32,
                    "Invalid declared integer width")
        else:
            require(type(entry["payload_bytes"]) is int and 1<=entry["payload_bytes"]<=4096,
                    "Invalid declared payload width")
    if observed is not None:
        for field in ("public_key","signature"):
            match_encoding(observed[field],pki[field],field)
    return {"numerical_checks":"passed (bounded probable-prime and group checks)",
            "hash_rows_are_permutations":hash_permutation,
            "cipher_rows_are_permutations":cipher_permutation,
            "sample_encoding_matches":None if observed is None else True,
            "authority_verified":False, "signature_verified":False,
            "production_profile_approved":False}


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--kind",choices=("csr","certificate"))
    parser.add_argument("--sample",type=Path)
    parser.add_argument("--profile",type=Path)
    args=parser.parse_args()
    if args.sample is None and args.profile is None:
        parser.error("Supply a public sample and/or an explicit candidate profile")
    if bool(args.sample)!=bool(args.kind):
        parser.error("--kind and --sample must be supplied together")
    try:
        observed=inspect(args.sample.read_bytes(),args.kind) if args.sample else None
        result={"public_metadata":observed}
        if args.profile:
            result["candidate_profile"]=profile_check(json.loads(args.profile.read_text(encoding="utf8")),observed)
        print(json.dumps(result,indent=2))
    except (ValueError,KeyError,TypeError,OSError) as exc:
        parser.exit(1, f"Profile check failed: {exc}\n")


if __name__=="__main__":
    main()
