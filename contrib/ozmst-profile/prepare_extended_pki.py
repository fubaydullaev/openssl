"""Generate synthetic signed-attribute/detached CMS and protected key-bag fixtures."""
import argparse
import json
import secrets
from datetime import datetime, timezone
from pathlib import Path

from candidate_pki_search import native_digest
from pki_explicit import CONTENT_TYPE, MESSAGE_DIGEST, SIGNING_TIME, DATA, SIGNED_DATA, extract
from pki_chain import verify_chain
from pki_key_containers import pkcs8, encrypt_pkcs8, make_pfx, aes_backend, read_pfx
from prepare_pki_exchange import profile, alg, spki, name, integer
from profile_evidence import point_mul
from reference_compare import catalog, curve_tuple, table_bytes
from test_profile_evidence import seq, der, encode_oid, bits

PASSWORD = "Ozmst-fixture-2026"
AT = datetime(2026,12,22,tzinfo=timezone.utc)


def chain_tbs(prof, serial, issuer, subject, point, ca, path_len=None):
    basic = seq(der(1,b"\xff"),integer(path_len)) if ca else seq()
    extensions = [seq(encode_oid("2.5.29.19"),der(1,b"\xff"),der(4,basic))]
    if ca:
        extensions.append(seq(encode_oid("2.5.29.15"),der(1,b"\xff"),der(4,der(3,b"\1\x06"))))
    return seq(der(160,integer(2)),integer(serial),alg(prof["pki"]["signature"]),issuer,
        seq(der(23,b"261201000000Z"),der(23,b"271201000000Z")),subject,spki(prof,point),
        der(163,seq(*extensions)))


def signed_attrs(content,digest,table,with_time):
    attributes = [
        seq(encode_oid(CONTENT_TYPE),der(49,encode_oid(DATA))),
        seq(encode_oid(MESSAGE_DIGEST),der(49,der(4,digest(content,table))))
    ]
    if with_time:
        attributes.append(seq(encode_oid(SIGNING_TIME),der(49,der(23,b"261222000000Z"))))
    return der(49,b"".join(sorted(attributes)))


def prepare(out,lib):
    refs=catalog(include_tc26=True)
    digest=native_digest(lib,False)
    rows=[]; templates=[]; profiles={}
    for i in range(1,5):
        prof=profile(refs,i)
        profiles[prof["name"]]=prof
        p,a,b,q,gx,gy,h=curve_tuple(prof["curve"])
        root_name=name(f"Synthetic extended root {i}")
        inter_name=name(f"Synthetic extended intermediate {i}")
        leaf_name=name(f"Synthetic extended leaf {i}")
        root,inter,leaf=(point_mul(x,(gx,gy),p,a) for x in (1,2,3))
        group_start=len(rows)
        def add(kind,scalar,signed,**extra):
            x,y=point_mul(scalar,(gx,gy),p,a)
            hash_value=digest(signed,table_bytes(prof["hash"]))
            index=len(rows)
            rows.append("|".join((str(index),"TC26-"+"ABCD"[i-1],*(format(value,"064x") for value in
                (p,a,b,q,h,gx,gy,scalar,x,y,int.from_bytes(hash_value,"little"))))))
            templates.append(dict(id=index,kind=kind,profile=prof["name"],signed=signed.hex(),
                                  digest=hash_value.hex(),**extra))
        add("certificate",1,chain_tbs(prof,100+i,root_name,root_name,root,True,1),issuer_index=None)
        add("certificate",1,chain_tbs(prof,200+i,root_name,inter_name,inter,True,0),issuer_index=group_start)
        add("certificate",2,chain_tbs(prof,300+i,inter_name,leaf_name,leaf,False),issuer_index=group_start+1)
        for j,(detached,attrs,with_time) in enumerate(
            ((False,False,False),(True,False,False),(False,True,False),(True,True,False),
             (False,True,True),(True,True,True))):
            content=f"Public synthetic extended CMS {i}-{j}".encode()
            signed=signed_attrs(content,digest,table_bytes(prof["hash"]),with_time) if attrs else content
            add("cms",3,signed,issuer_index=group_start+2,content=content.hex(),detached=detached,
                attrs=attrs,issuer_name=inter_name.hex(),serial=300+i)
    assert len(rows)==36
    (out/"extended-cases.vec").write_text("\n".join(rows)+"\n",encoding="ascii")
    (out/"extended-templates.json").write_text(json.dumps({"profiles":profiles,"templates":templates},indent=2)+"\n")


def assemble(out,digest_lib,aes_lib):
    inputs=json.loads((out/"extended-templates.json").read_text())
    profiles=inputs["profiles"]
    digest=native_digest(digest_lib,False)
    aes=aes_backend(aes_lib)
    participants={}
    for line in (out/"extended-signatures.vec").read_text().splitlines():
        backend,i,r,s=line.split("|")
        participants.setdefault(backend,{})[int(i)]=bytes.fromhex(s+r)
    specimens=[]; keybags=[]
    for backend,sigs in participants.items():
        objects={}
        for case in inputs["templates"]:
            prof=profiles[case["profile"]]
            i=case["id"]
            signed=bytes.fromhex(case["signed"]); signature=sigs[i]
            if case["kind"]=="certificate":
                data=seq(signed,alg(prof["pki"]["signature"]),bits(signature))
                external=None
            else:
                content=bytes.fromhex(case["content"])
                external=content if case["detached"] else None
                encap=seq(encode_oid(DATA), b"" if external is not None else der(160,der(4,content)))
                da=alg(prof["pki"]["digest"])
                sid=seq(bytes.fromhex(case["issuer_name"]),integer(case["serial"]))
                attrs=bytes([160])+signed[1:] if case["attrs"] else b""
                info=seq(integer(1),sid,da,attrs,alg(prof["pki"]["signature"]),der(4,signature))
                data=seq(encode_oid(SIGNED_DATA),der(160,seq(integer(1),der(49,da),encap,der(49,info))))
            issuer=objects.get(case["issuer_index"])
            actual,public,r,s=extract(data,case["kind"],prof,issuer,external,digest)
            assert actual==signed and signature==s.to_bytes(32,"big")+r.to_bytes(32,"big")
            objects[i]=data
            specimens.append({"backend":backend,"id":i,"kind":case["kind"],"profile":case["profile"],
                "issuer_index":case["issuer_index"],"der":data.hex(),"digest":case["digest"],
                "external":None if external is None else external.hex()})
            if case["kind"]=="certificate" and i%9==2:
                chain=[data,objects[i-1],objects[i-2]]
                assert verify_chain(chain,chain[-1],prof,digest,AT)
                plain=pkcs8(prof,3)
                encrypted=encrypt_pkcs8(plain,PASSWORD,aes,secrets.token_bytes(16),secrets.token_bytes(16))
                pfx=make_pfx(encrypted,chain,PASSWORD,secrets.token_bytes(16))
                assert read_pfx(pfx,PASSWORD,aes,prof)==(3,chain)
                keybags.append({"backend":backend,"leaf_index":i,"profile":case["profile"],
                                "pkcs8":plain.hex(),"encrypted_pkcs8":encrypted.hex(),"pfx":pfx.hex()})
    assert len(specimens)==180 and len(keybags)==20
    (out/"extended-specimens.json").write_text(json.dumps({"profiles":profiles,"specimens":specimens,
        "keybags":keybags,"password":PASSWORD},indent=2)+"\n")
    print("Assembled 180 signed objects, 20 authenticated encrypted PFX / PKCS8 sets")


if __name__=="__main__":
    ap=argparse.ArgumentParser(description=__doc__)
    ap.add_argument("action",choices=("prepare","assemble","export"))
    ap.add_argument("--output",type=Path,required=True)
    ap.add_argument("--digest",type=Path)
    ap.add_argument("--aes",type=Path)
    args=ap.parse_args()
    if args.action=="export":
        manifest=json.loads((Path(__file__).resolve().parent/"extended-specimens.json").read_text())
        args.output.mkdir(parents=True,exist_ok=True)
        (args.output/"extended-der.vec").write_text("\n".join(s["kind"]+"|"+s["der"]
            for s in manifest["specimens"])+"\n",encoding="ascii")
        (args.output/"key-containers.vec").write_text("\n".join("|".join(b[k] for k in
            ("pkcs8","encrypted_pkcs8","pfx")) for b in manifest["keybags"])+"\n",encoding="ascii")
    elif args.action=="prepare":
        if args.digest is None:ap.error("Supply native digest library")
        prepare(args.output,args.digest)
    else:
        if args.digest is None or args.aes is None:ap.error("Supply digest and AES-capable libraries")
        assemble(args.output,args.digest,args.aes)
