/* Public synthetic OZmSt PKIX bridge. All OIDs are registered in this test process only. */
#include <openssl/asn1.h>
#include <openssl/bn.h>
#include <openssl/core_names.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/objects.h>
#include <openssl/param_build.h>
#include <openssl/provider.h>
#include <openssl/x509.h>
#include <openssl/x509_vfy.h>
#include <openssl/x509v3.h>
#ifdef OZMST_BOTAN_BACKEND
#include <botan/internal/ozmst285.h>
#include <botan/internal/ozmst286_alg2.h>
#include <botan/system_rng.h>
#include <botan/bigint.h>
#endif
#include <algorithm>
#include <array>
#include <chrono>
#include <fstream>
#include <iostream>
#include <map>
#include <tuple>
#include <memory>
#include <sstream>
#include <stdexcept>
#include <vector>

using Bytes=std::vector<unsigned char>;
using Row=std::vector<std::string>;
template<typename T,void(*Free)(T*)> using Ptr=std::unique_ptr<T,decltype(Free)>;
static std::array<Row,4> domains;
#ifdef OZMST_NATIVE_FIXTURES
#ifdef OZMST_BOTAN_BACKEND
#error Select only one fixture backend
#endif
// The synthetic provider claims no production security strength.
#include "fixture_algorithm.h"
static constexpr int fixture_level=0;
#else
static constexpr int fixture_level=1;
static int key_nid;
static std::array<int,4> sig_nids,curve_nids;
#ifndef OZMST_BOTAN_BACKEND
static OSSL_LIB_CTX* backend;
#endif
static const char* key_oid="1.2.860.3.15.2.1.2.1";
static const char* hash_oid="1.2.860.3.15.2.3.2.1.1";
static const char* sig_oid="1.2.860.3.15.2.1.2.2.2.";
static const char* sbox_hex="0a040506080103070d0c0e0009020b0f050f0400020d0b09010706030c0e0a08070f0c0e09040100030b0502060a080d040a070c000f02080e0106050d0b09030706040b090c020a0108000e0f0d0305070602040d090f000a01050b080e0c030d0e04010700050a030c080f0602090b01030a09050b040f0806070e0d00020c";

#endif

static void check(bool ok,const char* msg){if(!ok)throw std::runtime_error(msg);}
static Bytes hex(const std::string& value){
    check(value.size()%2==0 && value.find_first_not_of("0123456789abcdefABCDEF")==std::string::npos,"Invalid hex");
    Bytes out(value.size()/2);
    for(size_t i=0;i<out.size();++i)out[i]=static_cast<unsigned char>(std::stoul(value.substr(i*2,2),nullptr,16));
    return out;
}
static Row split(std::string line){
    if(!line.empty()&&line.back()=='\r')line.pop_back();
    Row fields; std::istringstream in(line); std::string field;
    while(std::getline(in,field,'|'))fields.push_back(field);
    return fields;
}
#ifdef OZMST_NATIVE_FIXTURES
static void register_test_profile(){
    for(int i=0;i<4;i++){
        std::string suffix=std::to_string(i+1);
        std::string name="OZMST-FIXTURE-MD-"+suffix;
        std::string oid="1.3.6.1.4.1.55555.999."+suffix;
        int md=OBJ_create(oid.c_str(),name.c_str(),name.c_str());
        check(md && OBJ_add_sigid(NID_id_uz_ozmst_286_with_285_param_a+i,md,
                                  NID_id_uz_ozmst_286_key_alg2)==1,"Fixture signature alias");
    }
}
static X509* certificate(const std::string& value){
    auto bytes=hex(value);
    const unsigned char* cursor=bytes.data();
    Ptr<X509,X509_free> cert(d2i_X509(nullptr,&cursor,bytes.size()),X509_free);
    check(cert&&cursor==bytes.data()+bytes.size(),"Malformed certificate");
    check(fixture_cert_algorithm(cert.get()),"Unexpected synthetic certificate algorithm");
    auto* key=X509_get0_pubkey(cert.get());
    check(key&&EVP_PKEY_is_a(key,"OZMST286-ALG2-EXPLICIT-RAW"),"Decode synthetic SPKI");
    return cert.release();
}

#else
static bool oid_equal(const ASN1_OBJECT* object,const char* expected){
    Ptr<ASN1_OBJECT,ASN1_OBJECT_free> wanted(OBJ_txt2obj(expected,1),ASN1_OBJECT_free);
    return object && wanted && OBJ_cmp(object,wanted.get())==0;
}
struct Key {
    int profile;
    Bytes public_point, encoded_parameters, encoded_public;
#ifdef OZMST_BOTAN_BACKEND
    std::unique_ptr<Botan::OZMST286_Alg2> native;
    Key(int p,Bytes point,std::unique_ptr<Botan::OZMST286_Alg2> k)
        :profile(p),public_point(std::move(point)),native(std::move(k)){}
#else
    Ptr<EVP_PKEY,EVP_PKEY_free> native;
    Key(int p,Bytes point,EVP_PKEY* k):profile(p),public_point(std::move(point)),native(k,EVP_PKEY_free){}
#endif
};
#ifdef OZMST_BOTAN_BACKEND
static std::unique_ptr<Botan::OZMST286_Alg2> import_key(int index,const Bytes& point){
    const auto& f=domains.at(index);
    Botan::EC_Group group(Botan::BigInt("0x"+f[2]),Botan::BigInt("0x"+f[3]),Botan::BigInt("0x"+f[4]),
       Botan::BigInt("0x"+f[7]),Botan::BigInt("0x"+f[8]),Botan::BigInt("0x"+f[5]),Botan::BigInt("0x"+f[6]));
    auto key=std::make_unique<Botan::OZMST286_Alg2>(group,Botan::system_rng());
    if(!key->valid_public_key(point))return nullptr;
    return key;
}
#else
static EVP_PKEY* import_key(int index,const Bytes& point){
    const auto& f=domains.at(index);
    Ptr<OSSL_PARAM_BLD,OSSL_PARAM_BLD_free> builder(OSSL_PARAM_BLD_new(),OSSL_PARAM_BLD_free);
    if(!builder)return nullptr;
    std::vector<Ptr<BIGNUM,BN_free>> numbers;
    const char* names[]={OSSL_PKEY_PARAM_EC_P,OSSL_PKEY_PARAM_EC_A,OSSL_PKEY_PARAM_EC_B,OSSL_PKEY_PARAM_EC_ORDER,OSSL_PKEY_PARAM_EC_COFACTOR};
    for(size_t i=0;i<5;i++){
        BIGNUM* n=nullptr;if(BN_hex2bn(&n,f[i+2].c_str())<=0)return nullptr;
        numbers.emplace_back(n,BN_free);
        if(!OSSL_PARAM_BLD_push_BN(builder.get(),names[i],n))return nullptr;
    }
    Bytes generator{4};auto gx=hex(f[7]),gy=hex(f[8]);
    generator.insert(generator.end(),gx.begin(),gx.end());generator.insert(generator.end(),gy.begin(),gy.end());
    if(!OSSL_PARAM_BLD_push_octet_string(builder.get(),OSSL_PKEY_PARAM_EC_GENERATOR,generator.data(),generator.size()) ||
       !OSSL_PARAM_BLD_push_octet_string(builder.get(),OSSL_PKEY_PARAM_PUB_KEY,point.data(),point.size()))return nullptr;
    Ptr<OSSL_PARAM,OSSL_PARAM_free> params(OSSL_PARAM_BLD_to_param(builder.get()),OSSL_PARAM_free);
    Ptr<EVP_PKEY_CTX,EVP_PKEY_CTX_free> ctx(EVP_PKEY_CTX_new_from_name(backend,"OZMST286-ALG2-EXPLICIT-RAW",nullptr),EVP_PKEY_CTX_free);
    EVP_PKEY* out=nullptr;
    if(!params||!ctx||EVP_PKEY_fromdata_init(ctx.get())!=1||EVP_PKEY_fromdata(ctx.get(),&out,EVP_PKEY_PUBLIC_KEY,params.get())!=1)return nullptr;
    return out;
}
#endif
static Key* get_key(const EVP_PKEY* pk){return static_cast<Key*>(EVP_PKEY_get0(pk));}
static int decode_key(EVP_PKEY* pk,const X509_PUBKEY* pub){
    try {
        ASN1_OBJECT* oid=nullptr; const unsigned char* raw=nullptr;int len=0;X509_ALGOR* algorithm=nullptr;
        if(!X509_PUBKEY_get0_param(&oid,&raw,&len,&algorithm,pub)||!oid_equal(oid,key_oid))return 0;
        int type;const void* value=nullptr;
        X509_ALGOR_get0(nullptr,&type,&value,algorithm);
        if(type!=V_ASN1_SEQUENCE||!value)return 0;
        const ASN1_STRING* seq=static_cast<const ASN1_STRING*>(value);
        const unsigned char* p=ASN1_STRING_get0_data(seq);
        const unsigned char* end=p+ASN1_STRING_length(seq);
        STACK_OF(ASN1_TYPE)* list=d2i_ASN1_SEQUENCE_ANY(nullptr,&p,end-p);
        int index=-1;
        if(list&&p==end&&sk_ASN1_TYPE_num(list)==2){
            auto* c=sk_ASN1_TYPE_value(list,0);auto* h=sk_ASN1_TYPE_value(list,1);
            if(c->type==V_ASN1_OBJECT&&h->type==V_ASN1_OBJECT&&oid_equal(h->value.object,hash_oid)){
                for(int i=0;i<4;i++)if(OBJ_obj2nid(c->value.object)==curve_nids[i])index=i;
            }
        }
        sk_ASN1_TYPE_pop_free(list,ASN1_TYPE_free);
        if(index<0||len<=0)return 0;
        const unsigned char* r=raw;
        Ptr<ASN1_OCTET_STRING,ASN1_OCTET_STRING_free> octets(d2i_ASN1_OCTET_STRING(nullptr,&r,len),ASN1_OCTET_STRING_free);
        if(!octets||r!=raw+len||ASN1_STRING_length(octets.get())!=64)return 0;
        const unsigned char* bytes=ASN1_STRING_get0_data(octets.get());
        Bytes point{4};point.insert(point.end(),std::reverse_iterator(bytes+32),std::reverse_iterator(bytes));
        point.insert(point.end(),std::reverse_iterator(bytes+64),std::reverse_iterator(bytes+32));
        auto native=import_key(index,point);if(!native)return 0;
        auto key=std::make_unique<Key>(index,point,std::move(native));
        key->encoded_parameters.assign(ASN1_STRING_get0_data(seq),end);
        key->encoded_public.assign(raw,raw+len);
        if(!EVP_PKEY_assign(pk,key_nid,key.get()))return 0;
        key.release();return 1;
    }catch(...){return 0;}
}
static int encode_key(X509_PUBKEY* pub,const EVP_PKEY* pk){
    auto* key=get_key(pk);if(!key)return 0;
    auto* oid=OBJ_dup(OBJ_nid2obj(key_nid));
    auto* params=ASN1_STRING_type_new(V_ASN1_SEQUENCE);
    auto* raw=static_cast<unsigned char*>(OPENSSL_memdup(key->encoded_public.data(),key->encoded_public.size()));
    if(!oid||!params||!raw||!ASN1_STRING_set(params,key->encoded_parameters.data(),static_cast<int>(key->encoded_parameters.size()))||
       !X509_PUBKEY_set0_param(pub,oid,V_ASN1_SEQUENCE,params,raw,static_cast<int>(key->encoded_public.size()))){
        ASN1_OBJECT_free(oid);ASN1_STRING_free(params);OPENSSL_free(raw);return 0;
    }
    return 1;
}
static void free_key(EVP_PKEY* pk){delete get_key(pk);}
static int cmp_key(const EVP_PKEY* a,const EVP_PKEY* b){
    auto* x=get_key(a);auto* y=get_key(b);return x&&y&&x->profile==y->profile&&x->public_point==y->public_point;
}
static int key_size(const EVP_PKEY*){return 64;}
static int key_bits(const EVP_PKEY*){return 256;}
static int key_security(const EVP_PKEY*){return 128;}
static int param_missing(const EVP_PKEY* pk){return get_key(pk)==nullptr;}
static int param_cmp(const EVP_PKEY* a,const EVP_PKEY* b){return get_key(a)&&get_key(b)&&get_key(a)->profile==get_key(b)->profile;}
static int item_verify(EVP_MD_CTX*,const ASN1_ITEM* it,const void* data,const X509_ALGOR* alg,const ASN1_BIT_STRING* sig,EVP_PKEY* pk){
    try {
        auto* key=get_key(pk);
        const ASN1_OBJECT* oid=nullptr;int parameter_type;
        X509_ALGOR_get0(&oid,&parameter_type,nullptr,alg);
        if(!key||OBJ_obj2nid(oid)!=sig_nids[key->profile]||parameter_type!=V_ASN1_UNDEF||ASN1_STRING_length(sig)!=64)return 0;
        unsigned char* der=nullptr;int len=ASN1_item_i2d(static_cast<const ASN1_VALUE*>(data),&der,it);
        if(len<=0)return 0;
        Bytes message(der,der+len);OPENSSL_free(der);
        auto table=hex(sbox_hex);
        const unsigned char* raw=ASN1_STRING_get0_data(sig);Bytes signature(raw+32,raw+64);signature.insert(signature.end(),raw,raw+32);
#ifdef OZMST_BOTAN_BACKEND
        Botan::OZMST285_Alg2_Explicit hash(table);
        hash.update(message);
        auto digest=hash.final();
        return key->native->verify_digest(key->public_point,digest,signature);
#else
        OSSL_PARAM params[]={OSSL_PARAM_construct_octet_string("ozmst-sbox",table.data(),table.size()),OSSL_PARAM_construct_end()};
        Ptr<EVP_MD,EVP_MD_free> md(EVP_MD_fetch(backend,"OZMST285-ALG2-EXPLICIT",nullptr),EVP_MD_free);
        Ptr<EVP_MD_CTX,EVP_MD_CTX_free> hash(EVP_MD_CTX_new(),EVP_MD_CTX_free);
        unsigned char digest[32];unsigned int size=0;
        if(!md||!hash||!EVP_DigestInit_ex2(hash.get(),md.get(),params)||!EVP_DigestUpdate(hash.get(),message.data(),message.size())||
           !EVP_DigestFinal_ex(hash.get(),digest,&size)||size!=32)return 0;
        Ptr<EVP_PKEY_CTX,EVP_PKEY_CTX_free> verify(EVP_PKEY_CTX_new_from_pkey(backend,key->native.get(),nullptr),EVP_PKEY_CTX_free);
        return verify&&EVP_PKEY_verify_init(verify.get())==1&&EVP_PKEY_verify(verify.get(),signature.data(),signature.size(),digest,32)==1;
#endif
    }catch(...){return 0;}
}
static int sig_info(X509_SIG_INFO* info,const X509_ALGOR* alg,const ASN1_STRING* signature){
    const ASN1_OBJECT* oid=nullptr;int type;X509_ALGOR_get0(&oid,&type,nullptr,alg);
    if(type!=V_ASN1_UNDEF||ASN1_STRING_length(signature)!=64||
       std::find(sig_nids.begin(),sig_nids.end(),OBJ_obj2nid(oid))==sig_nids.end())return 0;
    X509_SIG_INFO_set(info,NID_undef,key_nid,128,X509_SIG_INFO_VALID);return 1;
}
static void register_test_profile(){
    key_nid=OBJ_create(key_oid,"OZMST-SYNTHETIC-KEY","OZMST synthetic explicit key");
    check(key_nid>0,"Register test key");
    for(int i=0;i<4;i++){
        std::string suffix=std::to_string(i+1),curve=std::string(key_oid)+"."+suffix;
        curve_nids[i]=OBJ_create(curve.c_str(),("OZMST-TEST-CURVE-"+suffix).c_str(),("OZMST test curve "+suffix).c_str());
        std::string sig=std::string(sig_oid)+std::to_string(i+2);
        sig_nids[i]=OBJ_create(sig.c_str(),("OZMST-TEST-SIGN-"+suffix).c_str(),("OZMST test signature "+suffix).c_str());
        check(curve_nids[i]>0&&sig_nids[i]>0&&OBJ_add_sigid(sig_nids[i],NID_undef,key_nid)==1,"Register test signature");
    }
    auto* asn1=EVP_PKEY_asn1_new(key_nid,0,"OZMST-SYNTHETIC-KEY","OZMST test key");
    check(asn1!=nullptr,"Create test ASN1 method");
    EVP_PKEY_asn1_set_public(asn1,decode_key,encode_key,cmp_key,nullptr,key_size,key_bits);
    EVP_PKEY_asn1_set_free(asn1,free_key);
    EVP_PKEY_asn1_set_security_bits(asn1,key_security);
    EVP_PKEY_asn1_set_param(asn1,nullptr,nullptr,param_missing,nullptr,param_cmp,nullptr);
    EVP_PKEY_asn1_set_item(asn1,item_verify,nullptr);
    EVP_PKEY_asn1_set_siginf(asn1,sig_info);
    check(EVP_PKEY_asn1_add0(asn1)==1,"Register test ASN1 method");
    auto* method=EVP_PKEY_meth_new(key_nid,0);
    check(method&&EVP_PKEY_meth_add0(method)==1,"Register test EVP context method");
}
static X509* certificate(const std::string& value){
    auto bytes=hex(value);const unsigned char* p=bytes.data();
    X509* result=d2i_X509(nullptr,&p,bytes.size());check(result&&p==bytes.data()+bytes.size(),"Malformed certificate");
    Ptr<X509,X509_free> owned(result,X509_free);
    // OpenSSL 3.6 disables automatic legacy decoders. Attach the explicitly
    // decoded key only after proving the complete certificate encoding stays
    // byte-for-byte identical, including its signed TBS and signature.
    Ptr<EVP_PKEY,EVP_PKEY_free> key(EVP_PKEY_new(),EVP_PKEY_free);
    check(key&&EVP_PKEY_set_type(key.get(),key_nid)==1&&decode_key(key.get(),X509_get_X509_PUBKEY(result))==1,
        "Explicit public key decoding failed");
    unsigned char* tbs_before=nullptr;int length_before=i2d_re_X509_tbs(result,&tbs_before);
    check(length_before>0,"Encode original TBS");
    Bytes original_tbs(tbs_before,tbs_before+length_before);OPENSSL_free(tbs_before);
    check(X509_set_pubkey(result,key.get())==1,"Attach decoded public key");
    unsigned char* tbs_after=nullptr;int length_after=i2d_re_X509_tbs(result,&tbs_after);
    bool same_tbs=length_after==length_before&&tbs_after&&std::equal(original_tbs.begin(),original_tbs.end(),tbs_after);OPENSSL_free(tbs_after);
    check(same_tbs,"Attaching decoded public key altered TBS");
    unsigned char* encoded=nullptr;int length=i2d_X509(result,&encoded);
    bool same=length==static_cast<int>(bytes.size())&&encoded&&std::equal(bytes.begin(),bytes.end(),encoded);
    OPENSSL_free(encoded);
    check(same,"Attaching decoded public key altered signed certificate");
    return owned.release();
}
#endif
static X509_CRL* crl(const std::string& value){
    auto bytes=hex(value);const unsigned char* p=bytes.data();
    X509_CRL* result=d2i_X509_CRL(nullptr,&p,bytes.size());
    Ptr<X509_CRL,X509_CRL_free> parsed(result,X509_CRL_free);
    check(result&&p==bytes.data()+bytes.size(),"Malformed CRL");
#ifdef OZMST_NATIVE_FIXTURES
    check(fixture_crl_algorithm(result),"Unexpected synthetic CRL algorithm");
#endif
    return parsed.release();
}
static void free_stack(STACK_OF(X509)* s){sk_X509_free(s);}
static void free_crl_stack(STACK_OF(X509_CRL)* s){sk_X509_CRL_pop_free(s,X509_CRL_free);}
static bool validate(const Row& f,std::string& reason,int purpose=0){
    Ptr<X509,X509_free> root(certificate(f[7]),X509_free),ca(certificate(f[8]),X509_free),leaf(certificate(f[9]),X509_free);
    Ptr<X509_STORE,X509_STORE_free> store(X509_STORE_new(),X509_STORE_free);
    Ptr<STACK_OF(X509),free_stack> untrusted(sk_X509_new_null(),free_stack);
    std::vector<Ptr<X509,X509_free>> certs;
    Ptr<STACK_OF(X509_CRL),free_crl_stack> supplied(sk_X509_CRL_new_null(),free_crl_stack);
    check(bool(supplied),"Create CRL collection");
    check(store&&untrusted&&X509_STORE_add_cert(store.get(),root.get())==1&&sk_X509_push(untrusted.get(),ca.get()),"Create trust path");
    for(size_t i=10;i<f.size();i++){
        if(f[i].starts_with("C:")){certs.emplace_back(certificate(f[i].substr(2)),X509_free);check(sk_X509_push(untrusted.get(),certs.back().get())!=0,"Add intermediate");}
        else if(f[i].starts_with("R:")){Ptr<X509_CRL,X509_CRL_free> list(crl(f[i].substr(2)),X509_CRL_free);check(X509_STORE_add_crl(store.get(),list.get())==1 && sk_X509_CRL_push(supplied.get(),list.get())!=0,"Add CRL");list.release();}
        else throw std::runtime_error("Unexpected policy-record type");
    }
    Ptr<X509_STORE_CTX,X509_STORE_CTX_free> ctx(X509_STORE_CTX_new(),X509_STORE_CTX_free);
    check(ctx&&X509_STORE_CTX_init(ctx.get(),store.get(),leaf.get(),untrusted.get())==1,"Initialize path validator");
    X509_STORE_CTX_set0_crls(ctx.get(),supplied.get());
    X509_VERIFY_PARAM* param=X509_STORE_CTX_get0_param(ctx.get());
    X509_VERIFY_PARAM_set_time(param,1797897600);
    X509_VERIFY_PARAM_set_auth_level(param,fixture_level);
    if(purpose!=0)check(X509_VERIFY_PARAM_set_purpose(param,purpose)==1,"Set target purpose");
    unsigned long flags=X509_V_FLAG_POLICY_CHECK;
    if(f[2]=="true")flags|=X509_V_FLAG_EXPLICIT_POLICY;
    if(f[3]=="true")flags|=X509_V_FLAG_INHIBIT_MAP;
    if(f[4]=="true")flags|=X509_V_FLAG_INHIBIT_ANY;
    if(f[5]=="true")flags|=X509_V_FLAG_CRL_CHECK|X509_V_FLAG_CRL_CHECK_ALL|X509_V_FLAG_EXTENDED_CRL_SUPPORT;
    if(f[6]=="true")flags|=X509_V_FLAG_USE_DELTAS;
    check(X509_VERIFY_PARAM_set_flags(param,flags)==1&&X509_VERIFY_PARAM_add0_policy(param,OBJ_txt2obj("1.3.6.1.4.1.32473.1",1))==1,"Policy configuration");
    bool result=X509_verify_cert(ctx.get())==1;
    reason=X509_verify_cert_error_string(X509_STORE_CTX_get_error(ctx.get()));
    ERR_clear_error();return result;
}
// Evidence order: original, replacement, link, previous and current leaves,
// independent CA and leaf, then initial, pre/post-revocation and foreign CRLs.
// Only the selected anchor is trusted. Other certificates are untrusted inputs.
static int rotation(const std::string& file) {
    std::ifstream input(file);
    std::string line;
    check(bool(std::getline(input,line)),"Read rotation evidence");
    auto fields=split(line);
    check(fields.size()==11,"Expected seven certificates and four complete CRLs");
    std::vector<Ptr<X509,X509_free>> certs;
    std::vector<Ptr<X509_CRL,X509_CRL_free>> lists;
    for(size_t i=0;i<7;++i) certs.emplace_back(certificate(fields[i]),X509_free);
    for(size_t i=7;i<11;++i) lists.emplace_back(crl(fields[i]),X509_CRL_free);
    check(X509_NAME_cmp(X509_get_subject_name(certs[0].get()),X509_get_subject_name(certs[5].get()))==0 &&
          X509_cmp(certs[0].get(),certs[5].get())!=0 && X509_cmp(certs[1].get(),certs[5].get())!=0,
          "Expected a distinct same-name CA");
    struct tm instant{};
    check(ASN1_TIME_to_tm(X509_CRL_get0_lastUpdate(lists[2].get()),&instant)==1,"Invalid evidence time");
    auto when=std::chrono::sys_days(std::chrono::year(instant.tm_year+1900)/unsigned(instant.tm_mon+1)/unsigned(instant.tm_mday))
        +std::chrono::hours(instant.tm_hour)+std::chrono::minutes(instant.tm_min)+std::chrono::seconds(instant.tm_sec);
    auto flip=[](std::string der){der.back()=der.back()=='0'?'1':'0';return der;};
    certs.emplace_back(certificate(flip(fields[2])),X509_free);
    lists.emplace_back(crl(flip(fields[8])),X509_CRL_free);
    auto validate_case=[&](const char* label,int anchor,int leaf,int list,std::initializer_list<int> candidates, int expected){
        Ptr<X509_STORE,X509_STORE_free> store(X509_STORE_new(),X509_STORE_free);
        Ptr<STACK_OF(X509),free_stack> untrusted(sk_X509_new_null(),free_stack);
        check(store&&untrusted&&X509_STORE_add_cert(store.get(),certs[anchor].get())==1,"Set rotation anchor");
        for(int index:candidates) check(sk_X509_push(untrusted.get(),certs[index].get())>0,"Add rollover certificate");
        check(X509_STORE_add_crl(store.get(),lists[list].get())==1,"Supply CRL");
        Ptr<X509_STORE_CTX,X509_STORE_CTX_free> ctx(X509_STORE_CTX_new(),X509_STORE_CTX_free);
        check(ctx&&X509_STORE_CTX_init(ctx.get(),store.get(),certs[leaf].get(),untrusted.get())==1,"Initialize rotation path");
        X509_VERIFY_PARAM* param=X509_STORE_CTX_get0_param(ctx.get());
        X509_VERIFY_PARAM_set_time(param,std::chrono::system_clock::to_time_t(when));
        X509_VERIFY_PARAM_set_auth_level(param,fixture_level);
        check(X509_VERIFY_PARAM_set_flags(param,X509_V_FLAG_CRL_CHECK|X509_V_FLAG_EXTENDED_CRL_SUPPORT)==1,"Enable CRL checks");
        const int ok=X509_verify_cert(ctx.get());
        const int error=X509_STORE_CTX_get_error(ctx.get());
        std::cout<<label<<": "<<ok<<" "<<error<<" "<<X509_verify_cert_error_string(error)<<"\n";
        check(ok>=0 && ok==(expected==X509_V_OK ? 1 : 0) && error==expected,"Unexpected OpenSSL rollover result");
        ERR_clear_error();
    };
    validate_case("initial",0,3,0,{},X509_V_OK);
    validate_case("current",1,4,1,{},X509_V_OK);
    validate_case("current after",1,4,2,{},X509_V_OK);
    validate_case("other",5,6,3,{},X509_V_OK);
    validate_case("no link",0,3,1,{1},X509_V_ERR_CRL_PATH_VALIDATION_ERROR);
    validate_case("linked",0,3,1,{2},X509_V_OK);
    validate_case("revoked",0,3,2,{2},X509_V_ERR_CERT_REVOKED);
    validate_case("foreign",0,3,3,{2,5},X509_V_ERR_CRL_PATH_VALIDATION_ERROR);
    validate_case("broken link",0,3,1,{7},X509_V_ERR_CRL_PATH_VALIDATION_ERROR);
    validate_case("broken CRL",0,3,4,{2},X509_V_ERR_CRL_SIGNATURE_FAILURE);
    return 0;
}

// A native target-only check does not query the untrusted link as a target.
// Validate both certificates under the original anchor. Keep lists from
// different signing keys separate even when both CA names are identical.
static int linked_lists(const std::string& file) {
    std::ifstream input(file);
    std::string line;
    size_t profiles=0;
    while(std::getline(input,line)){
        auto fields=split(line);
        check(fields.size()==37,"Expected three certificates and 34 CRLs");
        std::vector<Ptr<X509,X509_free>> certs;
        std::vector<Ptr<X509_CRL,X509_CRL_free>> lists;
        for(size_t i=0;i<3;++i) certs.emplace_back(certificate(fields[i]),X509_free);
        for(size_t i=3;i<37;++i) lists.emplace_back(crl(fields[i]),X509_CRL_free);
        struct tm instant{};
        check(ASN1_TIME_to_tm(X509_CRL_get0_lastUpdate(lists[0].get()),&instant)==1,"Invalid evidence time");
        auto when=std::chrono::sys_days(std::chrono::year(instant.tm_year+1900)/unsigned(instant.tm_mon+1)/unsigned(instant.tm_mday))
            +std::chrono::hours(instant.tm_hour)+std::chrono::minutes(instant.tm_min)+std::chrono::seconds(instant.tm_sec);
        auto validate_case=[&](int target,const std::vector<int>& supplied,bool linked){
            Ptr<X509_STORE,X509_STORE_free> store(X509_STORE_new(),X509_STORE_free);
            Ptr<STACK_OF(X509),free_stack> untrusted(sk_X509_new_null(),free_stack);
            check(store&&untrusted&&X509_STORE_add_cert(store.get(),certs[0].get())==1,"Set rotation anchor");
            if(linked) check(sk_X509_push(untrusted.get(),certs[1].get())>0,"Add rollover certificate");
            for(auto list:supplied) check(X509_STORE_add_crl(store.get(),lists[list-3].get())==1,"Supply CRL");
            Ptr<X509_STORE_CTX,X509_STORE_CTX_free> ctx(X509_STORE_CTX_new(),X509_STORE_CTX_free);
            check(ctx&&X509_STORE_CTX_init(ctx.get(),store.get(),certs[target].get(),untrusted.get())==1,"Initialize rotation path");
            X509_VERIFY_PARAM* param=X509_STORE_CTX_get0_param(ctx.get());
            X509_VERIFY_PARAM_set_time(param,std::chrono::system_clock::to_time_t(when));
            X509_VERIFY_PARAM_set_auth_level(param,fixture_level);
            check(X509_VERIFY_PARAM_set_flags(param,X509_V_FLAG_CRL_CHECK|X509_V_FLAG_EXTENDED_CRL_SUPPORT|X509_V_FLAG_USE_DELTAS)==1,"Enable CRL checks");
            const int ok=X509_verify_cert(ctx.get());
            const int error=X509_STORE_CTX_get_error(ctx.get());
            check(ok>=0 && ((ok==1)==(error==X509_V_OK)),"Internal PKIX error");
            ERR_clear_error();
            return error;
        };
        auto extension=[](X509_CRL* list,int nid) {
            const int index=X509_CRL_get_ext_by_NID(list,nid,-1);
            if(index<0) return Bytes{};
            const ASN1_OCTET_STRING* value=X509_EXTENSION_get_data(X509_CRL_get_ext(list,index));
            const unsigned char* start=ASN1_STRING_get0_data(value);
            check(start&&ASN1_STRING_length(value)>0,"Empty CRL scope identifier");
            return Bytes(start,start+ASN1_STRING_length(value));
        };
        auto reason=[](X509_CRL* list,X509* target) {
            X509_REVOKED* entry=nullptr;
            if(!X509_CRL_get0_by_cert(list,&entry,target)) return -1L;
            Ptr<ASN1_ENUMERATED,ASN1_ENUMERATED_free> value(
                static_cast<ASN1_ENUMERATED*>(X509_REVOKED_get_ext_d2i(entry,NID_crl_reason,nullptr,nullptr)),ASN1_ENUMERATED_free);
            check(bool(value),"Missing fixture revocation reason");
            return ASN1_ENUMERATED_get(value.get());
        };
        // Compare authenticated evidence before the store chooses a single
        // list. The synthetic profile has one direct rollover certificate.
        auto conflicts=[&](const std::vector<int>& ids,bool linked) {
            std::map<std::tuple<int,Bytes,Bytes,bool>,Bytes> seen;
            for(int index:ids){
                auto* list=lists.at(index-3).get();
                auto number=extension(list,NID_crl_number);
                if(number.empty()) continue;
                int verified_signer=-1;
                for(int signer=0;signer<=(linked?1:0);++signer){
                    auto* ca=certs[signer].get();
                    if(X509_NAME_cmp(X509_CRL_get_issuer(list),X509_get_subject_name(ca))!=0 ||
                       !(X509_get_key_usage(ca)&KU_CRL_SIGN)) continue;
                    if(signer==1 && X509_verify(ca,X509_get0_pubkey(certs[0].get()))!=1) continue;
                    if(X509_CRL_verify(list,X509_get0_pubkey(ca))==1){
                        verified_signer=signer;
                        break;
                    }
                    ERR_clear_error();
                }
                if(verified_signer<0) continue;
                Ptr<X509_CRL,X509_CRL_free> copy(X509_CRL_dup(list),X509_CRL_free);
                check(bool(copy),"Copy signed list");
                int length=i2d_re_X509_CRL_tbs(copy.get(),nullptr);
                check(length>0,"Measure signed contents");
                Bytes body(length);
                unsigned char* cursor=body.data();
                check(i2d_re_X509_CRL_tbs(copy.get(),&cursor)==length,"Encode signed contents");
                auto scope=std::make_tuple(verified_signer,number,extension(list,NID_issuing_distribution_point),
                                           X509_CRL_get_ext_by_NID(list,NID_delta_crl,-1)>=0);
                auto [entry,inserted]=seen.emplace(scope,body);
                if(!inserted && entry->second!=body) return true;
            }
            return false;
        };
        auto check_pair=[&](const char* label,std::vector<int> supplied,int expected,bool linked=true,int failed=0) {
            std::map<Bytes,std::vector<int>> groups;
            for(int index:supplied){
                auto aki=extension(lists.at(index-3).get(),NID_authority_key_identifier);
                check(!aki.empty(),"Missing test authority identifier");
                auto& group=groups[aki];
                if(std::find(group.begin(),group.end(),index)==group.end()) group.push_back(index);
            }
            int outcome=X509_V_OK;
            int failed_target=0;
            for(const auto& group:groups){
                const auto& ids=group.second;
                if(conflicts(ids,linked)){
                    outcome=X509_V_ERR_APPLICATION_VERIFICATION;
                    failed_target=0;
                    break;
                }
                // The generated inventory supplies a single base per IDP
                // in a key group. OpenSSL handles CRL numbers and signatures.
                std::vector<int> bound;
                std::vector<std::pair<X509_CRL*,X509_CRL*>> pairs;
                bool missing_base=false;
                for(int idx:ids){
                    auto* list=lists.at(idx-3).get();
                    if(X509_CRL_get_ext_by_NID(list,NID_delta_crl,-1)<0){
                        bound.push_back(idx);
                        continue;
                    }
                    X509_CRL* matched=nullptr;
                    for(int candidate:ids){
                        auto* base=lists.at(candidate-3).get();
                        if(X509_CRL_get_ext_by_NID(base,NID_delta_crl,-1)>=0 ||
                           extension(base,NID_issuing_distribution_point)!=extension(list,NID_issuing_distribution_point)) continue;
                        check(matched==nullptr,"Ambiguous base in synthetic profile");
                        matched=base;
                    }
                    if(matched){
                        pairs.emplace_back(matched,list);
                        bound.push_back(idx);
                    }else{
                        missing_base=true;
                    }
                }
                for(int target:{1,2}){
                    if(!linked && target==1) continue;
                    int status=validate_case(target,bound,linked);
                    if(status==X509_V_OK && missing_base) status=X509_V_ERR_UNABLE_TO_GET_CRL;
                    // In this bounded profile a permanent revocation is
                    // never cleared by the delta's removeFromCRL entry.
                    for(const auto& [base,delta]:pairs){
                        if(status==X509_V_OK && reason(delta,certs[target].get())==CRL_REASON_REMOVE_FROM_CRL &&
                           reason(base,certs[target].get())!=CRL_REASON_CERTIFICATE_HOLD) {
                            status=X509_V_ERR_INVALID_EXTENSION;
                        }
                    }
                    if(status!=X509_V_OK && (outcome==X509_V_OK || status==X509_V_ERR_CERT_REVOKED)) {
                        outcome=status;
                        failed_target=target;
                    }
                }
            }
            if(outcome!=expected || (failed!=0 && failed_target!=failed)){
                throw std::runtime_error(std::string(label)+": "+X509_verify_cert_error_string(outcome)+
                                         " at target "+std::to_string(failed_target));
            }
        };
        auto both=[&](const char* label,std::vector<int> ids,int expected){
            check_pair(label,ids,expected);
            std::reverse(ids.begin(),ids.end());
            check_pair(label,ids,expected);
        };
        check(!conflicts({4,16},true) && !conflicts({16,4},true),"Wrong key established a conflict");
        check(!conflicts({4,17},true) && !conflicts({17,4},true),"Different signers established a conflict");
        both("Complete conflict",{9,10,11},X509_V_ERR_APPLICATION_VERIFICATION);
        both("Delta conflict",{3,4,5},X509_V_ERR_APPLICATION_VERIFICATION);
        both("Partition delta conflict",{9,10,14,15},X509_V_ERR_APPLICATION_VERIFICATION);
        both("Duplicate partition",{9,9,10},X509_V_OK);
        both("Duplicate release",{35,36,36},X509_V_OK);
        check_pair("Original issuer", {18}, X509_V_OK, false);
        check_pair("Missing rollover certificate", {3}, X509_V_ERR_UNABLE_TO_GET_CRL, false);
        check_pair("Replacement complete list", {3}, X509_V_OK);
        check_pair("Replacement delta revocation", {3,4}, X509_V_ERR_CERT_REVOKED,true,2);
        check_pair("Replacement delta revokes signer", {3,5}, X509_V_ERR_CERT_REVOKED,true,1);
        check_pair("Complete list revokes signer", {6}, X509_V_ERR_CERT_REVOKED,true,1);
        check_pair("Replacement hold release", {7,8}, X509_V_OK);
        check_pair("Replacement hold", {7}, X509_V_ERR_CERT_REVOKED,true,2);
        check_pair("Wrong signing key", {3,16}, X509_V_ERR_CRL_SIGNATURE_FAILURE);
        check_pair("Old-key delta cannot clear hold", {7,17}, X509_V_ERR_CERT_REVOKED,true,2);
        check_pair("Complementary replacement lists", {9,10}, X509_V_OK);
        check_pair("Incomplete reasons", {9}, X509_V_ERR_UNABLE_TO_GET_CRL);
        check_pair("Partitioned leaf revocation", {11,10}, X509_V_ERR_CERT_REVOKED,true,2);
        check_pair("Partitioned signer revocation", {12,10}, X509_V_ERR_CERT_REVOKED,true,1);
        check_pair("Partitioned delta leaf", {9,10,14}, X509_V_ERR_CERT_REVOKED,true,2);
        check_pair("Partitioned delta signer", {9,10,15}, X509_V_ERR_CERT_REVOKED,true,1);
        check_pair("No stale fallback for revoked link", {18,6}, X509_V_ERR_CERT_REVOKED,true,1);
        check_pair("No stale fallback for delta-revoked link", {18,3,5}, X509_V_ERR_CERT_REVOKED,true,1);
        check_pair("Older complete list plus new delta", {18,3,4}, X509_V_ERR_CERT_REVOKED,true,2);
        check_pair("Other partition delta", {9,10,13}, X509_V_ERR_CERT_REVOKED,true,2);
        check_pair("Original CA revokes signer", {3,19}, X509_V_ERR_CERT_REVOKED,true,1);
        check_pair("Original delta revokes signer", {3,18,20}, X509_V_ERR_CERT_REVOKED,true,1);
        check_pair("User-only scope lacks signer coverage", {21}, X509_V_ERR_DIFFERENT_CRL_SCOPE);
        check_pair("CA-only scope excludes leaf", {22}, X509_V_ERR_DIFFERENT_CRL_SCOPE);
        check_pair("Wrong key release", {7,23}, X509_V_ERR_CRL_SIGNATURE_FAILURE);
        check_pair("Other partition cannot clear hold", {7,24}, X509_V_ERR_CERT_REVOKED,true,2);
        check_pair("Wrong authority cannot release hold", {7,25}, X509_V_ERR_CERT_REVOKED,true,2);
        check_pair("Permanent revocation cannot be removed", {6,26}, X509_V_ERR_CERT_REVOKED,true,1);
        check_pair("Partitioned delta alone", {9,27}, X509_V_ERR_UNABLE_TO_GET_CRL);
        check_pair("Earlier original signer revocation", {3,28}, X509_V_ERR_CERT_REVOKED,true,1);
        check_pair("Permanent leaf revocation cannot be cleared", {29,26}, X509_V_ERR_INVALID_EXTENSION);
        check_pair("Partitioned hold release", {9,31,30}, X509_V_OK);
        check_pair("Cross-key partitioned hold release", {9,31,32}, X509_V_ERR_CRL_SIGNATURE_FAILURE);
        check_pair("Second partition signer on hold", {9,10,34}, X509_V_ERR_CERT_REVOKED,true,1);
        check_pair("Complete signer hold", {35}, X509_V_ERR_CERT_REVOKED,true,1);
        check_pair("Signer hold release", {35,36}, X509_V_OK);
        check_pair("Original list cannot mask failed delta", {18,3,16}, X509_V_ERR_CRL_SIGNATURE_FAILURE);
        check_pair("Second partition CA revocation", {9,10,33}, X509_V_ERR_CERT_REVOKED,true,1);
        ++profiles;
    }
    check(profiles==20,"Expected 20 explicit rollover profiles");
    std::cout<<profiles<<" profiles passed 48 OpenSSL dual-target rollover checks each\n";
    return 0;
}


// Inspect the signed entry order before any lookup can sort the list by serial.
// This offline profile requires one directoryName per issuer transition.
static bool valid_entry_issuers(X509_CRL* list) {
    auto* entries = X509_CRL_get_REVOKED(list);
    const X509_NAME* issuer = X509_CRL_get_issuer(list);
    Ptr<ISSUING_DIST_POINT,ISSUING_DIST_POINT_free> scope(
        static_cast<ISSUING_DIST_POINT*>(X509_CRL_get_ext_d2i(list,NID_issuing_distribution_point,nullptr,nullptr)),
        ISSUING_DIST_POINT_free);
    std::vector<Ptr<GENERAL_NAMES,GENERAL_NAMES_free>> issuers;
    std::map<Bytes, std::vector<const X509_NAME*>> seen;
    for(int i = 0; i < sk_X509_REVOKED_num(entries); ++i) {
        auto* entry = sk_X509_REVOKED_value(entries, i);
        for(int j = 0; j < X509_REVOKED_get_ext_count(entry); ++j) {
            auto* ext = X509_REVOKED_get_ext(entry, j);
            if(X509_EXTENSION_get_critical(ext) && OBJ_obj2nid(X509_EXTENSION_get_object(ext)) != NID_certificate_issuer)
                return false;
        }
        int critical = -1;
        Ptr<GENERAL_NAMES,GENERAL_NAMES_free> names(
            static_cast<GENERAL_NAMES*>(X509_REVOKED_get_ext_d2i(entry,NID_certificate_issuer,&critical,nullptr)),
            GENERAL_NAMES_free);
        if(critical != -1 || X509_REVOKED_get_ext_by_NID(entry,NID_certificate_issuer,-1) >= 0) {
            if(!scope || !scope->indirectCRL || critical != 1 || !names) return false;
            X509_NAME* current = nullptr;
            for(int n = 0; n < sk_GENERAL_NAME_num(names.get()); ++n) {
                auto* name = sk_GENERAL_NAME_value(names.get(), n);
                if(name->type == GEN_DIRNAME) {
                    if(current) return false;
                    current = name->d.directoryName;
                }
            }
            if(!current || X509_NAME_entry_count(current) == 0) return false;
            issuer = current;
            issuers.push_back(std::move(names));
        }
        const auto* serial = X509_REVOKED_get0_serialNumber(entry);
        const auto* data = ASN1_STRING_get0_data(serial);
        auto& prior = seen[Bytes(data, data + ASN1_STRING_length(serial))];
        for(auto* other : prior) {
            if(X509_NAME_cmp(other, issuer) == 0) return false;
        }
        prior.push_back(issuer);
    }
    return true;
}

static int named_rollover(const std::string& file, bool controls) {
    std::ifstream input(file);
    std::string line;
    size_t profiles=0,checks=0;
    while(std::getline(input,line)){
        auto fields=split(line);
        check(fields.size()==(controls ? 21 : 40),"Invalid named inventory");
        std::vector<Ptr<X509,X509_free>> certs;
        std::vector<Ptr<X509_CRL,X509_CRL_free>> lists;
        for(size_t i=0;i<7;++i) certs.emplace_back(certificate(fields[i]),X509_free);
        for(size_t i=7;i<fields.size();++i) lists.emplace_back(crl(fields[i]),X509_CRL_free);
        struct tm instant{};
        check(ASN1_TIME_to_tm(X509_CRL_get0_lastUpdate(lists[0].get()),&instant)==1,"Invalid evidence time");
        auto when=std::chrono::sys_days(std::chrono::year(instant.tm_year+1900)/unsigned(instant.tm_mon+1)/unsigned(instant.tm_mday))
            +std::chrono::hours(instant.tm_hour)+std::chrono::minutes(instant.tm_min)+std::chrono::seconds(instant.tm_sec);
        // Validate every supplied list before OpenSSL can reorder its entries.
        std::vector<bool> well_formed;
        for(const auto& list : lists) well_formed.push_back(valid_entry_issuers(list.get()));
        auto validate_case=[&](int target,const std::vector<int>& supplied,std::initializer_list<int> candidates,
                               int level=fixture_level)->int{

            for(int index : supplied) {
                if(!well_formed.at(index-7)) return X509_V_ERR_INVALID_EXTENSION;
            }
            Ptr<X509_STORE,X509_STORE_free> store(X509_STORE_new(),X509_STORE_free);
            Ptr<STACK_OF(X509),free_stack> untrusted(sk_X509_new_null(),free_stack);
            check(store&&untrusted&&X509_STORE_add_cert(store.get(),certs[0].get())==1,"Set rotation anchor");
            for(int index:candidates) check(sk_X509_push(untrusted.get(),certs.at(index).get())>0,"Add rollover certificate");
            Ptr<STACK_OF(X509_CRL),free_crl_stack> evidence(sk_X509_CRL_new_null(),free_crl_stack);
            check(bool(evidence),"Allocate named CRL evidence");
            for(auto index:supplied){
                auto* list=lists.at(index-7).get();
                check(list && X509_CRL_up_ref(list)==1,"Reference evidence");
                if(sk_X509_CRL_push(evidence.get(),list)<=0){
                    X509_CRL_free(list);
                    throw std::runtime_error("Supply named list");
                }
            }
            Ptr<X509_STORE_CTX,X509_STORE_CTX_free> ctx(X509_STORE_CTX_new(),X509_STORE_CTX_free);
            check(ctx&&X509_STORE_CTX_init(ctx.get(),store.get(),certs[target].get(),untrusted.get())==1,"Initialize rotation path");
            X509_STORE_CTX_set0_crls(ctx.get(),evidence.get());
            X509_VERIFY_PARAM* param=X509_STORE_CTX_get0_param(ctx.get());
            X509_VERIFY_PARAM_set_time(param,std::chrono::system_clock::to_time_t(when));
            X509_VERIFY_PARAM_set_auth_level(param,level);
            check(X509_VERIFY_PARAM_set_flags(param,X509_V_FLAG_CRL_CHECK|X509_V_FLAG_EXTENDED_CRL_SUPPORT|X509_V_FLAG_USE_DELTAS)==1,"Enable CRL checks");
            const int ok=X509_verify_cert(ctx.get());
            const int error=X509_STORE_CTX_get_error(ctx.get());
            check(ok>=0 && ((ok==1)==(error==X509_V_OK)),"Internal PKIX error");
            ERR_clear_error();
            return error;
        };
        // The store's default lookup is indexed by the certificate's issuer.
        // Pass signed lists explicitly to include distinct delegated issuers.
        // Each supplied signer remains untrusted and has its own status check.
        auto expect=[&](const char* label,int target,std::initializer_list<int> candidates,
                        std::initializer_list<int> supplied,int expected,int expected_target) {
            int result=X509_V_OK;
            int failed=target;
            for(int index:candidates){
                result=validate_case(index,supplied,candidates);
                if(result!=X509_V_OK){failed=index;break;}
            }
            if(result==X509_V_OK) result=validate_case(target,supplied,candidates);
            if(result!=expected || failed!=expected_target){
                throw std::runtime_error(std::string(label)+" target "+std::to_string(failed)+": "+
                                         X509_verify_cert_error_string(result));
            }
            ++checks;
        };
        if(controls){
            for(int i=9;i<=20;++i){
                const auto supplied=i==20 ? std::initializer_list<int>{7,8,19,20} : std::initializer_list<int>{7,8,i};
                for(int signer:{1,4}) check(validate_case(signer,{7,8},{1,4})==X509_V_OK,"Invalid supporting signer");
                const int result=validate_case(3,supplied,{1,4});
                const bool malformed = i <= 13 || i == 15 || i == 16 || i == 20;
                const int expected = (i == 14 || i == 18) ? X509_V_ERR_CERT_REVOKED : X509_V_OK;
                if(malformed) check(result == X509_V_ERR_INVALID_EXTENSION, "Malformed indirect CRL accepted");
                if(!malformed) check(result == expected, "Incorrect indirect issuer result");
                ++checks;
            }
            ++profiles;
            continue;
        }
        expect("Named complete", 2, {1}, {7,11}, X509_V_OK, 2);
        expect("Named complete revoked", 2, {1}, {7,12}, X509_V_ERR_CERT_REVOKED, 2);
        expect("Named delta revoked", 2, {1}, {7,11,13}, X509_V_ERR_CERT_REVOKED, 2);
        expect("Named replacement reasons", 2, {1}, {7,14,15}, X509_V_OK, 2);
        expect("Only one partition", 2, {1}, {7,14}, X509_V_ERR_DIFFERENT_CRL_SCOPE, 2);
        expect("Missing signer status", 2, {1}, {11}, X509_V_ERR_DIFFERENT_CRL_SCOPE, 1);
        expect("Signer status wrong DP", 2, {1}, {17,11}, X509_V_ERR_DIFFERENT_CRL_SCOPE, 1);
        expect("Leaf wrong DP", 2, {1}, {7,16}, X509_V_ERR_DIFFERENT_CRL_SCOPE, 2);
        expect("No replacement", 2, {}, {7,11}, X509_V_ERR_DIFFERENT_CRL_SCOPE, 2);
        expect("Revoked replacement", 2, {1}, {8,11}, X509_V_ERR_CERT_REVOKED, 1);
        expect("Delta revoked replacement", 2, {1}, {7,29,11}, X509_V_ERR_CERT_REVOKED, 1);
        auto indirect=[&](const char* label,std::initializer_list<int> evidence,bool conflict){
            // Only the pinned test chain may authorize this delegated signer.
            for(int signer:{1,4}){
                check(validate_case(signer,{7,9},{1,4})==X509_V_OK,"Invalid delegated path");
            }
            X509* delegate=certs.at(4).get();
            check((X509_get_key_usage(delegate)&KU_CRL_SIGN)!=0,"Unauthorized delegate");
            std::map<std::tuple<Bytes,Bytes,Bytes,bool>,Bytes> seen;
            bool contradiction=false;
            std::vector<int> authenticated{7,9};
            auto at=std::chrono::system_clock::to_time_t(when);
            for(int id:evidence){
                if(id==7 || id==9) continue;
                auto* list=lists.at(id-7).get();
                check(well_formed.at(id-7) && X509_NAME_cmp(X509_CRL_get_issuer(list),
                      X509_get_subject_name(delegate))==0,"Invalid delegated evidence");
                int signature=X509_CRL_verify(list,X509_get0_pubkey(delegate));
                check(signature>=0,"Delegated verification failed internally");
                if(signature==0){
                    ERR_clear_error();
                    continue;
                }
                check(X509_cmp_time(X509_CRL_get0_lastUpdate(list),&at)==-1 &&
                      X509_CRL_get0_nextUpdate(list) && X509_cmp_time(X509_CRL_get0_nextUpdate(list),&at)==1,
                      "Out-of-date delegated evidence");
                authenticated.push_back(id);
                auto ext=[&](int nid){
                    int pos=X509_CRL_get_ext_by_NID(list,nid,-1);
                    if(pos<0) return Bytes{};
                    auto* data=X509_EXTENSION_get_data(X509_CRL_get_ext(list,pos));
                    auto* first=ASN1_STRING_get0_data(data);
                    return Bytes(first,first+ASN1_STRING_length(data));
                };
                auto number=ext(NID_crl_number);
                check(!number.empty(),"Missing delegated number");
                auto key=std::make_tuple(number,ext(NID_authority_key_identifier),
                                         ext(NID_issuing_distribution_point),!ext(NID_delta_crl).empty());
                Ptr<X509_CRL,X509_CRL_free> copy(X509_CRL_dup(list),X509_CRL_free);
                check(bool(copy),"Copy delegated CRL");
                int len=i2d_re_X509_CRL_tbs(copy.get(),nullptr);
                check(len>0,"Measure delegated list");
                Bytes body(len);
                auto* ptr=body.data();
                check(i2d_re_X509_CRL_tbs(copy.get(),&ptr)==len,"Encode delegated list");
                auto [it,added]=seen.emplace(key,body);
                if(!added && it->second!=body) contradiction=true;
            }
            check(!seen.empty() && contradiction==conflict,label);
            if(!conflict) check(validate_case(3,authenticated,{1,4})==X509_V_OK,label);
            ++checks;
        };
        indirect("Indirect conflict",{7,9,18,19},true);
        indirect("Reverse indirect conflict",{19,18,9,7},true);
        indirect("Delta conflict",{7,9,18,21,22},true);
        indirect("Reverse delta conflict",{22,21,18,9,7},true);
        indirect("Partition conflict",{7,9,25,26,27},true);
        indirect("Reverse partition conflict",{27,26,25,9,7},true);
        indirect("Duplicate",{7,9,18,18},false);
        indirect("Reverse duplicate",{18,18,9,7},false);
        indirect("Wrong key alternative",{7,9,18,28},false);
        indirect("Reverse wrong key alternative",{28,18,9,7},false);
#ifdef OZMST_NATIVE_FIXTURES
        check(validate_case(1,{7},{1,4},1)==X509_V_ERR_EE_KEY_TOO_SMALL,
              "Synthetic fixture must fail the level-one key floor");
#endif
        expect("Indirect complete", 3, {1,4}, {7,9,18}, X509_V_OK, 3);
        expect("Indirect complete revoked", 3, {1,4}, {7,9,19}, X509_V_ERR_CERT_REVOKED, 3);
        expect("Other issuer serial collision", 3, {1,4}, {7,9,20}, X509_V_OK, 3);
        expect("Indirect delta revoked", 3, {1,4}, {7,9,18,21}, X509_V_ERR_CERT_REVOKED, 3);
        expect("Other issuer delta collision", 3, {1,4}, {7,9,18,22}, X509_V_OK, 3);
        expect("Indirect partitioned", 3, {1,4}, {7,9,25,26}, X509_V_OK, 3);
        expect("Indirect partitioned revoked", 3, {1,4}, {7,9,27,26}, X509_V_ERR_CERT_REVOKED, 3);
        expect("Indirect missing coverage", 3, {1,4}, {7,9,25}, X509_V_ERR_DIFFERENT_CRL_SCOPE, 3);
        expect("No indirect flag", 3, {1,4}, {7,9,23}, X509_V_ERR_DIFFERENT_CRL_SCOPE, 3);
        expect("Wrong delegate name", 6, {1,4}, {7,9,18}, X509_V_ERR_DIFFERENT_CRL_SCOPE, 6);
        expect("Wrong indirect DP", 3, {1,4}, {7,9,24}, X509_V_ERR_DIFFERENT_CRL_SCOPE, 3);
        expect("Missing delegate", 3, {1}, {7,9,18}, X509_V_ERR_DIFFERENT_CRL_SCOPE, 3);
        expect("Missing link for delegate", 3, {4}, {7,9,18}, X509_V_ERR_UNABLE_TO_GET_ISSUER_CERT_LOCALLY, 4);
        expect("Unauthorized key usage", 3, {1,5}, {7,9,18}, X509_V_ERR_KEYUSAGE_NO_CRL_SIGN, 3);
        expect("Missing delegate status", 3, {1,4}, {7,18}, X509_V_ERR_DIFFERENT_CRL_SCOPE, 4);
        expect("Missing CA link status", 3, {1,4}, {9,18}, X509_V_ERR_DIFFERENT_CRL_SCOPE, 1);
        expect("Revoked delegate", 3, {1,4}, {7,10,18}, X509_V_ERR_CERT_REVOKED, 4);
        expect("Delta revoked delegate", 3, {1,4}, {7,9,30,18}, X509_V_ERR_CERT_REVOKED, 4);
        expect("Revoked CA above delegate", 3, {1,4}, {8,9,18}, X509_V_ERR_CERT_REVOKED, 1);
        expect("Wrong indirect key", 3, {1,4}, {7,9,28}, X509_V_ERR_CRL_SIGNATURE_FAILURE, 3);
        expect("No certificateIssuer defaults to list issuer", 3, {1,4}, {7,9,31}, X509_V_OK, 3);
        expect("User scope with independent link status", 2, {1}, {7,32}, X509_V_OK, 2);
        expect("User scope missing link coverage", 2, {1}, {32}, X509_V_ERR_DIFFERENT_CRL_SCOPE, 1);
        expect("CA scope excludes leaf", 2, {1}, {7,33}, X509_V_ERR_DIFFERENT_CRL_SCOPE, 2);
        expect("Inherited matching issuer", 3, {1,4}, {7,9,34}, X509_V_ERR_CERT_REVOKED, 3);
        expect("Inherited unrelated issuer", 3, {1,4}, {7,9,35}, X509_V_OK, 3);
        expect("Inherited matching delta issuer", 3, {1,4}, {7,9,18,36}, X509_V_ERR_CERT_REVOKED, 3);
        expect("Inherited unrelated delta issuer", 3, {1,4}, {7,9,18,37}, X509_V_OK, 3);
        expect("Other indirect endpoint delta", 3, {1,4}, {7,9,18,38}, X509_V_OK, 3);
        expect("Other replacement endpoint delta", 2, {1}, {7,11,39}, X509_V_OK, 2);
        ++profiles;
    }
    check(profiles==20 && checks==(controls ? 240 : 1020),"Unexpected scoped signer test inventory");
    std::cout<<checks<<" OpenSSL named rollover checks passed\n";
    return 0;
}

int main(int argc,char** argv){
    try{
        check(argc==4 || (argc==5 && (std::string(argv[3])=="--rotation" || std::string(argv[3])=="--linked-lists" || std::string(argv[3])=="--named-rollover" || std::string(argv[3])=="--issuer-controls")),"Usage: module-dir multi-cases.vec (policy-cases.vec | --rotation rotation.vec | --linked-lists linked-lists.vec | --named-rollover named-lists.vec | --issuer-controls issuer-controls.vec)");
        std::ifstream domains_file(argv[2]);std::string line;
        while(std::getline(domains_file,line)){auto f=split(line);check(f.size()==13,"Invalid curve record");int i=std::stoi(f[0]);if(i%9==0)domains.at(i/9)=f;}
        for(const auto& f:domains)check(f.size()==13,"Missing curve");
#ifndef OZMST_BOTAN_BACKEND
#ifdef OZMST_NATIVE_FIXTURES
        // d2i_X509 uses the process default context in this standalone runner.
        OSSL_LIB_CTX* backend=nullptr;
        check(OSSL_PROVIDER_set_default_search_path(backend,argv[1])==1,"Fixture module path");
#else
        Ptr<OSSL_LIB_CTX,OSSL_LIB_CTX_free> native(OSSL_LIB_CTX_new(),OSSL_LIB_CTX_free);
        backend=native.get();
        check(backend&&OSSL_PROVIDER_set_default_search_path(backend,argv[1])==1,"Provider search directory");
#endif
        std::unique_ptr<OSSL_PROVIDER,decltype(&OSSL_PROVIDER_unload)> def(OSSL_PROVIDER_load(backend,"default"),OSSL_PROVIDER_unload);
        std::unique_ptr<OSSL_PROVIDER,decltype(&OSSL_PROVIDER_unload)> prov(OSSL_PROVIDER_load(backend,"ozmstprov"),OSSL_PROVIDER_unload);
        check(def&&prov,"Load providers");
#endif
        register_test_profile();
        if(argc==5 && (std::string(argv[3])=="--named-rollover" || std::string(argv[3])=="--issuer-controls")) return named_rollover(argv[4],std::string(argv[3])=="--issuer-controls");
        if(argc==5 && std::string(argv[3])=="--linked-lists") return linked_lists(argv[4]);
        if(argc==5) return rotation(argv[4]);
        std::ifstream input(argv[3]);check(bool(input),"Open policy corpus");
        int good=0,bad=0,mismatches=0,extra_good=0,extra_bad=0;std::map<std::string,int> mismatched;
        while(std::getline(input,line)){
            auto f=split(line);check(f.size()>=10,"Invalid policy case");
            std::string reason;bool actual=validate(f,reason),expected=f[1]=="true";
            if(actual!=expected){mismatches++;if(++mismatched[f[0]]==1)std::cerr<<f[0]<<": "<<reason<<" expected "<<expected<<"\n";}
            else if(actual)good++;else bad++;
            if(actual && f[0]=="complete CRL"){
                check(validate(f,reason,X509_PURPOSE_SMIME_SIGN),"Email signing EKU rejected");
                extra_good++;
                check(!validate(f,reason,X509_PURPOSE_SSL_SERVER),"Wrong EKU accepted");
                Row wrong=f;
                wrong[7]=f[9];check(!validate(wrong,reason),"Wrong trust accepted");
                auto flip=[](std::string value){value.back()=value.back()=='0'?'1':'0';return value;};
                wrong=f;wrong[9]=flip(f[9]);check(!validate(wrong,reason),"Tampered certificate accepted");
                wrong=f;wrong[11]=flip(f[11]);check(!validate(wrong,reason),"Tampered CRL accepted");
                extra_bad+=4;
            }
            if(!actual&&(f[0]=="revoked by delta"||f[0]=="indirect own issuer serial"||f[0]=="delegated indirect revoked"))
                check(reason=="certificate revoked","Revocation case failed for unrelated reason");
        }
#ifdef OZMST_BOTAN_BACKEND
        std::cout<<"Botan cryptography + ";
#endif
        std::cout<<"OpenSSL PKIX: "<<good<<" accepted, "<<bad<<" rejected, "<<mismatches<<" mismatches\n";
        std::cout<<"OpenSSL target/trust/tamper checks: "<<extra_good<<" accepted, "<<extra_bad<<" rejected\n";
        return (mismatches||good!=120||bad!=160||extra_good!=20||extra_bad!=80)?1:0;
    }catch(const std::exception& ex){std::cerr<<ex.what()<<"\n";ERR_print_errors_fp(stderr);return 1;}
}
