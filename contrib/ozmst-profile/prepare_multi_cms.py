"""Prepare and assemble two-signer, embedded-path, direct-CRL test fixtures."""
import argparse
import json
from datetime import datetime, timezone
from pathlib import Path

from candidate_pki_search import native_digest
from pki_explicit import DATA,SIGNED_DATA
from pki_multisigner import verify_signed_data
from prepare_pki_exchange import profile,alg,name,integer
from prepare_extended_pki import chain_tbs,signed_attrs
from profile_evidence import point_mul
from reference_compare import catalog,curve_tuple,table_bytes
from test_profile_evidence import seq,der,encode_oid,bits

AT=datetime(2026,12,22,tzinfo=timezone.utc)


def crl_tbs(profile,issuer,serial=None):
    revoked = b"" if serial is None else seq(seq(integer(serial),der(23,b"261220000000Z")))
    return seq(integer(1),alg(profile["pki"]["signature"]),issuer,
               der(23,b"261221000000Z"),der(23,b"261231000000Z"),revoked)


def prepare(out,lib):
    refs=catalog(include_tc26=True)
    digest=native_digest(lib,False)
    rows=[];templates=[];profiles={}
    for i in range(1,5):
        prof=profile(refs,i)
        profiles[prof["name"]]=prof
        p,a,b,q,gx,gy,h=curve_tuple(prof["curve"])
        root_name=name(f"Public multi root {i}")
        ca_name=name(f"Public multi intermediate {i}")
        subjects=[name(f"Public multi signer {i}-{j}") for j in (1,2)]
        root,ca,leaf1,leaf2=[point_mul(x,(gx,gy),p,a) for x in (1,2,3,4)]
        root_serial,ca_serial,s1,s2=100+i,200+i,300+i,400+i
        content=f"Public two-signer CMS specimen {i}".encode()
        def add(kind,scalar,signed):
            x,y=point_mul(scalar,(gx,gy),p,a)
            hash_value=digest(signed,table_bytes(prof["hash"]))
            index=len(rows)
            rows.append("|".join((str(index),"TC26-"+"ABCD"[i-1],*(format(v,"064x") for v in
                (p,a,b,q,h,gx,gy,scalar,x,y,int.from_bytes(hash_value,"little"))))))
            templates.append({"id":index,"kind":kind,"profile":prof["name"],"signed":signed.hex(),
                "digest":hash_value.hex(),"content":content.hex(),"issuer_name":ca_name.hex(),
                "serials":[s1,s2]})
        add("certificate",1,chain_tbs(prof,root_serial,root_name,root_name,root,True,1))
        add("certificate",1,chain_tbs(prof,ca_serial,root_name,ca_name,ca,True,0))
        add("certificate",2,chain_tbs(prof,s1,ca_name,subjects[0],leaf1,False))
        add("certificate",2,chain_tbs(prof,s2,ca_name,subjects[1],leaf2,False))
        add("crl",1,crl_tbs(prof,root_name))
        add("crl",2,crl_tbs(prof,ca_name))
        add("crl",2,crl_tbs(prof,ca_name,s2))
        for j,scalar in enumerate((3,4)):
            add("signer",scalar,signed_attrs(content,digest,table_bytes(prof["hash"]),j==1))
    assert len(rows)==36
    (out/"multi-cases.vec").write_text("\n".join(rows)+"\n",encoding="ascii")
    (out/"multi-templates.json").write_text(json.dumps({"profiles":profiles,"templates":templates},indent=2)+"\n")


def assemble(out,lib):
    digest=native_digest(lib,False)
    manifest=json.loads((out/"multi-templates.json").read_text())
    profiles=manifest["profiles"];templates=manifest["templates"];participants={}
    for line in (out/"multi-signatures.vec").read_text().splitlines():
        backend,i,r,s=line.split("|")
        participants.setdefault(backend,{})[int(i)]=bytes.fromhex(s+r)
    groups=[]
    for backend,signatures in participants.items():
        for start in range(0,36,9):
            cases=templates[start:start+9]
            prof=profiles[cases[0]["profile"]]
            objects=[]
            for case in cases[:7]:
                i=case["id"]
                objects.append(seq(bytes.fromhex(case["signed"]),alg(prof["pki"]["signature"]),bits(signatures[i])))
            certs=objects[:4]; crls=objects[4:]
            content=bytes.fromhex(cases[0]["content"])
            da=alg(prof["pki"]["digest"])
            infos=[]
            for j,case in enumerate(cases[7:]):
                signed=bytes.fromhex(case["signed"])
                attrs=bytes([160])+signed[1:]
                sid=seq(bytes.fromhex(case["issuer_name"]),integer(case["serials"][j]))
                infos.append(seq(integer(1),sid,da,attrs,alg(prof["pki"]["signature"]),
                                  der(4,signatures[case["id"]])))
            def cms(detached,revoked):
                encap=seq(encode_oid(DATA),b"" if detached else der(160,der(4,content)))
                signed_data=seq(integer(1),der(49,da),encap,der(160,b"".join(sorted(certs))),
                    der(161,b"".join(sorted((crls[0],crls[2] if revoked else crls[1])))),
                    der(49,b"".join(sorted(infos))))
                return seq(encode_oid(SIGNED_DATA),der(160,signed_data))
            attached=cms(False,False);detached=cms(True,False);revoked=cms(False,True)
            assert verify_signed_data(attached,[prof],[certs[0]],digest,AT)==2
            assert verify_signed_data(detached,[prof],[certs[0]],digest,AT,content)==2
            groups.append({"backend":backend,"profile":prof["name"],"start":start,
                           "certs":[c.hex() for c in certs],"crls":[c.hex() for c in crls],
                           "attached":attached.hex(),"detached":detached.hex(),"revoked":revoked.hex(),
                           "content":content.hex()})
    assert len(groups)==20
    (out/"multi-specimens.json").write_text(json.dumps({"profiles":profiles,"groups":groups},indent=2)+"\n")
    print("20 synthetic two-signer groups assembled, all attached/detached paths verified")


if __name__=="__main__":
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action",choices=("prepare","assemble"))
    parser.add_argument("--output",type=Path,required=True)
    parser.add_argument("--digest",type=Path,required=True)
    args=parser.parse_args()
    (prepare if args.action=="prepare" else assemble)(args.output,args.digest)
