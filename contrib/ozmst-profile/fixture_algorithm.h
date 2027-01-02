/* SPDX-License-Identifier: Apache-2.0 */
/* Synthetic, process-local profile contract only. */
#ifndef OZMST_FIXTURE_ALGORITHM_H
#define OZMST_FIXTURE_ALGORITHM_H
#include <openssl/x509.h>

static inline int fixture_signature_algorithm(const X509_ALGOR *algorithm)
{
    const ASN1_OBJECT *oid = NULL;
    int type = V_ASN1_UNDEF;
    if (algorithm == NULL)
        return 0;
    X509_ALGOR_get0(&oid, &type, NULL, algorithm);
    if (oid == NULL || type != V_ASN1_UNDEF)
        return 0;
    switch (OBJ_obj2nid(oid)) {
    case NID_id_uz_ozmst_286_with_285_param_a:
    case NID_id_uz_ozmst_286_with_285_param_b:
    case NID_id_uz_ozmst_286_with_285_param_c:
    case NID_id_uz_ozmst_286_with_285_param_d:
        return 1;
    default:
        return 0;
    }
}

static inline int fixture_crl_algorithm(const X509_CRL *list)
{
    const X509_ALGOR *outer = NULL;
    if (list == NULL)
        return 0;
    X509_CRL_get0_signature(list, NULL, &outer);
    return fixture_signature_algorithm(outer)
        && X509_ALGOR_cmp(outer, X509_CRL_get0_tbs_sigalg(list)) == 0;
}

static inline int fixture_cert_algorithm(const X509 *cert)
{
    const X509_ALGOR *outer = NULL;
    if (cert == NULL)
        return 0;
    X509_get0_signature(NULL, &outer, cert);
    return fixture_signature_algorithm(outer)
        && X509_ALGOR_cmp(outer, X509_get0_tbs_sigalg(cert)) == 0;
}
#endif
