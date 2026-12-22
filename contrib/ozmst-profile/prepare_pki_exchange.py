"""Generate public synthetic PKI test templates and wrap backend signatures."""
import argparse
import json
from pathlib import Path
from candidate_pki_search import native_digest
from profile_evidence import BASE, KEY, HASH, SIGNATURE, point_mul
from reference_compare import catalog, curve_tuple, table_bytes
from test_profile_evidence import der, seq, algorithm, encode_oid, bits
from pki_explicit import DATA, SIGNED_DATA, extract


def integer(value):
    raw = value.to_bytes(max(1, (value.bit_length()+7)//8), "big")
    return der(2, (b"\0" if raw[0] & 128 else b"") + raw)


def name(value):
    return seq(der(49, seq(encode_oid("2.5.4.3"), der(12, value.encode("ascii")))))


def profile(refs, i, wrapped=True):
    curve = dict(refs["curves"]["1.2.643.7.1.2.1.1."+str(i)])
    key_params = seq(encode_oid(KEY+"."+str(i)), encode_oid(HASH+".1"))
    return {"name": "synthetic TC26-"+"ABCD"[i-1]+("-wrapped" if wrapped else "-raw"),
            "curve": curve, "hash": refs["hash"]["1.2.643.2.2.30.1"],
            "pki": {"public_key":{"oid":KEY,"parameter_der":key_params.hex(),
                                 "encoding":"octet_string" if wrapped else "raw","byte_order":"little"},
                    "signature":{"oid":SIGNATURE+"."+str(i+1),"parameter_der":None,"encoding":"sr_big"},
                    "digest":{"oid":BASE+".3.2","parameter_der":encode_oid(HASH+".1").hex(),
                              "integer_order":"little"}}}


def alg(entry):
    params = entry["parameter_der"]
    return algorithm(entry["oid"], None if params is None else bytes.fromhex(params))


def spki(profile, public):
    data = b"".join(n.to_bytes(32,"little") for n in public)
    if profile["pki"]["public_key"]["encoding"] == "octet_string":
        data = der(4,data)
    return seq(alg(profile["pki"]["public_key"]),bits(data))


def csr_info(profile, subject, public):
    return seq(integer(0), subject, spki(profile,public),der(160,b""))


def tbs(profile, serial, issuer, subject, public, ca):
    extensions = seq(seq(encode_oid("2.5.29.19"),der(1,b"\xff"),
                         der(4,seq(der(1,b"\xff")) if ca else seq())))
    return seq(der(160,integer(2)),integer(serial),alg(profile["pki"]["signature"]),
               issuer,seq(der(23,b"261201000000Z"),der(23,b"271201000000Z")),
               subject,spki(profile,public),der(163,extensions))


def prepare(out, library):
    refs = catalog(include_tc26=True)
    hash_function = native_digest(library,False)
    rows, templates, profiles = [], [], {}
    def add(i, kind, prof, scalar, signed, issuer_index=None, issuer_name=None, signer_serial=None):
        curve = curve_tuple(prof["curve"])
        p,a,b,q,gx,gy,h = curve
        x,y = point_mul(scalar,(gx,gy),p,a)
        digest = hash_function(signed,table_bytes(prof["hash"]))
        row = (str(len(rows)),"TC26-"+"ABCD"[i-1],*(format(v,"064x") for v in
               (p,a,b,q,h,gx,gy,scalar,x,y,int.from_bytes(digest,"little"))))
        rows.append("|".join(row))
        templates.append({"id":len(rows)-1,"kind":kind,"profile":prof["name"],
                          "signed":signed.hex(),"digest":digest.hex(),"issuer_index":issuer_index,
                          "issuer_name":None if issuer_name is None else issuer_name.hex(),
                          "signer_serial":signer_serial})
        return len(rows)-1
    for i in range(1,5):
        prof = profile(refs,i)
        raw = profile(refs,i,False)
        profiles.update({prof["name"]:prof,raw["name"]:raw})
        p,a,b,q,gx,gy,h = curve_tuple(prof["curve"])
        for j in range(2):
            ca_scalar, leaf_scalar = (1,2) if j==0 else (q-1,3)
            ca_public = point_mul(ca_scalar,(gx,gy),p,a)
            leaf_public = point_mul(leaf_scalar,(gx,gy),p,a)
            issuer_name = name(f"Synthetic CA {i}-{j}")
            leaf_name = name(f"Synthetic leaf {i}-{j}")
            root = add(i,"certificate",prof,ca_scalar,tbs(prof,100+i*10+j,issuer_name,issuer_name,ca_public,True))
            serial = 500+i*10+j
            leaf = add(i,"certificate",prof,ca_scalar,tbs(prof,serial,issuer_name,leaf_name,leaf_public,False),root)
            add(i,"csr",prof,leaf_scalar,csr_info(prof,leaf_name,leaf_public))
            add(i,"cms",prof,leaf_scalar,f"Public synthetic CMS {i}-{j}".encode(),leaf,issuer_name,serial)
        public = point_mul(2,(gx,gy),p,a)
        add(i,"csr",raw,2,csr_info(raw,name(f"Synthetic raw CSR {i}"),public))
    assert len(rows)==36
    (out/"pki-cases.vec").write_text("\n".join(rows)+"\n",encoding="ascii")
    (out/"pki-templates.json").write_text(json.dumps({"profiles":profiles,"templates":templates},indent=2)+"\n")


def assemble(out):
    source = json.loads((out/"pki-templates.json").read_text())
    templates = source["templates"]
    profiles = source["profiles"]
    participants = {}
    for row in (out/"pki-signatures.vec").read_text().splitlines():
        backend,index,r,s = row.split("|")
        participants.setdefault(backend,{})[int(index)] = bytes.fromhex(s+r)
    specimens = []
    for backend, signatures in participants.items():
        signed_objects = {}
        for case in templates:
            i = case["id"]
            prof = profiles[case["profile"]]
            signed = bytes.fromhex(case["signed"])
            signature = signatures[i]
            kind = case["kind"]
            if kind in ("csr","certificate"):
                data = seq(signed,alg(prof["pki"]["signature"]),bits(signature))
            else:
                digest_alg = alg(prof["pki"]["digest"])
                sid = seq(bytes.fromhex(case["issuer_name"]),integer(case["signer_serial"]))
                info = seq(integer(1),sid,digest_alg,alg(prof["pki"]["signature"]),der(4,signature))
                signed_data = seq(integer(1),der(49,digest_alg),
                                  seq(encode_oid(DATA),der(160,der(4,signed))),der(49,info))
                data = seq(encode_oid(SIGNED_DATA),der(160,signed_data))
            issuer = signed_objects.get(case["issuer_index"])
            actual,public,r,s = extract(data,kind,prof,issuer)
            assert actual==signed and signature==s.to_bytes(32,"big")+r.to_bytes(32,"big")
            signed_objects[i] = data
            specimens.append({"backend":backend,"id":i,"kind":kind,"profile":case["profile"],
                              "issuer_index":case["issuer_index"],"der":data.hex(),"digest":case["digest"]})
    assert len(specimens)==180
    (out/"pki-specimens.json").write_text(json.dumps({"profiles":profiles,"specimens":specimens},indent=2)+"\n")


if __name__=="__main__":
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action",choices=("prepare","assemble","export"))
    parser.add_argument("--output",type=Path,required=True)
    parser.add_argument("--libsodium",type=Path)
    args=parser.parse_args()
    if args.action=="prepare":
        if args.libsodium is None: parser.error("Supply native digest library")
        prepare(args.output,args.libsodium)
    elif args.action=="assemble":
        assemble(args.output)
    else:
        source = Path(__file__).resolve().parent / "pki-specimens.json"
        specimens = json.loads(source.read_text(encoding="utf8"))["specimens"]
        args.output.mkdir(parents=True, exist_ok=True)
        (args.output/"pki-der.vec").write_text("\n".join(s["kind"]+"|"+s["der"]
                                                          for s in specimens)+"\n",encoding="ascii")
