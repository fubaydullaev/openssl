#include <openssl/x509v3.h>
#include <openssl/err.h>
#include <openssl/rsa.h>
#include <iostream>
#include <sstream>
#include <fstream>
#include <memory>
#include <chrono>
#include <vector>
#include <string>
using Bytes=std::vector<unsigned char>;
using Row=std::vector<std::string>;
template<typename T,void(*Free)(T*)> using Ptr=std::unique_ptr<T,decltype(Free)>;
static void free_stack(STACK_OF(X509)* s){sk_X509_free(s);}
static void free_crl_stack(STACK_OF(X509_CRL)* s){sk_X509_CRL_pop_free(s,X509_CRL_free);}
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
// Native X509 selector regression. Re-sign synthetic objects in memory
// to isolate CRL selection from algorithm registration. No key is exported.
int main(int argc,char** argv){
    check(argc==2,"Expected named-lists.vec");
    std::cout<<OpenSSL_version(OPENSSL_VERSION)<<std::endl;
    std::ifstream input(argv[1]);
    std::string line;
    std::vector<Ptr<EVP_PKEY,EVP_PKEY_free>> keys;
    for(int i=0;i<8;i++) keys.emplace_back(EVP_RSA_gen(2048),EVP_PKEY_free);
    int profiles=0;
    int checks=0;
    while(std::getline(input,line)){
        auto fields=split(line);
        check(fields.size()==40,"Unexpected fixture inventory");
        std::vector<Ptr<X509,X509_free>> certs;
        std::vector<Ptr<X509_CRL,X509_CRL_free>> lists;
        // Anchor 0 issues link 1 and leaf 3. Link 1 issues delegate 4.
        for(int i=0;i<7;i++){
            auto der=hex(fields.at(i));
            const auto* ptr=der.data();
            auto* cert=d2i_X509(nullptr,&ptr,der.size());
            certs.emplace_back(cert,X509_free);
            check(cert && X509_set_pubkey(cert,keys[i].get())==1,"key");
            check(X509_sign(cert,keys[i==4 ? 1 : 0].get(),EVP_sha256())>0,"sign");
        }
        for(int i=7;i<40;i++){
            auto der=hex(fields.at(i));
            const auto* ptr=der.data();
            auto* list=d2i_X509_CRL(nullptr,&ptr,der.size());
            lists.emplace_back(list,X509_CRL_free);
            // Re-sign only the evidence supplied by the cases below.
            if(i!=7 && i!=9 && i!=18 && i!=19 && i!=28) continue;
            int key=i==7?0:i==9?1:i==28?7:4;
            check(list && X509_CRL_sign(list,keys[key].get(),EVP_sha256())>0,"list");
        }
        struct tm instant{};
        check(ASN1_TIME_to_tm(X509_CRL_get0_lastUpdate(lists[0].get()),&instant)==1,"Invalid evidence time");
        auto when=std::chrono::sys_days(std::chrono::year(instant.tm_year+1900)/unsigned(instant.tm_mon+1)/unsigned(instant.tm_mday))
            +std::chrono::hours(instant.tm_hour)+std::chrono::minutes(instant.tm_min)+std::chrono::seconds(instant.tm_sec);
        // Validate every supplied list before OpenSSL can reorder its entries.
        std::vector<bool> well_formed;
        for(const auto& list : lists) well_formed.push_back(list.get()!=nullptr);
        auto validate_case=[&](int target,const std::vector<int>& supplied,std::initializer_list<int> candidates)->int{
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
            X509_VERIFY_PARAM_set_auth_level(param,1);
            check(X509_VERIFY_PARAM_set_flags(param,X509_V_FLAG_CRL_CHECK|X509_V_FLAG_EXTENDED_CRL_SUPPORT|X509_V_FLAG_USE_DELTAS)==1,"Enable CRL checks");
            const int ok=X509_verify_cert(ctx.get());
            const int error=X509_STORE_CTX_get_error(ctx.get());
            check(ok>=0 && ((ok==1)==(error==X509_V_OK)),"Internal PKIX error");
            ERR_clear_error();
            return error;
        };
        auto expect=[&](std::vector<int> ids,int expected){
            int actual=validate_case(3,ids,{1,4});
            if(actual!=expected){
                std::cerr<<"Profile "<<profiles<<" case "<<checks%12
                         <<" expected "<<expected<<" got "<<actual<<std::endl;
                return false;
            }
            ++checks;
            return true;
        };
        if(!expect({7,9,18},X509_V_OK)
            || !expect({7,9,19},X509_V_ERR_CERT_REVOKED)
            || !expect({7,9,28},X509_V_ERR_CRL_SIGNATURE_FAILURE)
            || !expect({7,9,18,28},X509_V_OK)
            || !expect({28,18,9,7},X509_V_OK)
            || !expect({7,9,19,28},X509_V_ERR_CERT_REVOKED)
            || !expect({28,19,9,7},X509_V_ERR_CERT_REVOKED)
            || !expect({7,9,18,19},X509_V_ERR_CRL_VERIFY_FAILED)
            || !expect({19,18,9,7},X509_V_ERR_CRL_VERIFY_FAILED)
            || !expect({7,9,28,18,19},X509_V_ERR_CRL_VERIFY_FAILED)
            || !expect({19,18,28,9,7},X509_V_ERR_CRL_VERIFY_FAILED)
            || !expect({7,9,18,18},X509_V_OK)) return 1;
        ++profiles;
    }
    std::cout<<checks<<" native selector decisions"<<std::endl;
    return profiles==20 && checks==240?0:1;
}
