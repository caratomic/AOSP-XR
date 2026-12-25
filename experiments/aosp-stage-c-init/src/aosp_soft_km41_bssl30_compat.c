/*
 * SPDX-License-Identifier: Apache-2.0 AND ISC
 * VNDK-30 BoringSSL compatibility shims for AOSP system/keymaster.
 * X509_set1_signature_algo and X509_set1_signature_value are derived from
 * upstream BoringSSL (ISC/OpenSSL license). Compiled strictly against VNDK-30
 * BoringSSL headers so struct layouts match /apex/com.android.vndk.v30/lib64/libcrypto.so.
 */
#include <limits.h>
#include <stddef.h>
#include <stdint.h>
#include <time.h>

#include <openssl/asn1.h>
#include <openssl/ecdsa.h>
#include <openssl/rsa.h>
#include <openssl/stack.h>
#include <openssl/x509.h>

#include "aosp_soft_km41_bssl30_compat.h"

const BIGNUM* RSA_get0_e(const RSA* rsa) {
    const BIGNUM* e = NULL;
    if (rsa != NULL) {
        RSA_get0_key(rsa, NULL, &e, NULL);
    }
    return e;
}

const BIGNUM* ECDSA_SIG_get0_r(const ECDSA_SIG* sig) {
    const BIGNUM* r = NULL;
    if (sig != NULL) {
        ECDSA_SIG_get0(sig, &r, NULL);
    }
    return r;
}

const BIGNUM* ECDSA_SIG_get0_s(const ECDSA_SIG* sig) {
    const BIGNUM* s = NULL;
    if (sig != NULL) {
        ECDSA_SIG_get0(sig, NULL, &s);
    }
    return s;
}

ASN1_TIME* ASN1_TIME_set_posix(ASN1_TIME* s, int64_t posix_time) {
    return ASN1_TIME_set(s, (time_t)posix_time);
}

int X509_set1_signature_algo(X509* x509, const X509_ALGOR* algo) {
    if (x509 == NULL || x509->cert_info == NULL || algo == NULL) {
        return 0;
    }
    X509_ALGOR* copy1 = X509_ALGOR_dup((X509_ALGOR*)algo);
    X509_ALGOR* copy2 = X509_ALGOR_dup((X509_ALGOR*)algo);
    if (copy1 == NULL || copy2 == NULL) {
        X509_ALGOR_free(copy1);
        X509_ALGOR_free(copy2);
        return 0;
    }
    X509_ALGOR_free(x509->sig_alg);
    X509_ALGOR_free(x509->cert_info->signature);
    x509->sig_alg = copy1;
    x509->cert_info->signature = copy2;
    x509->cert_info->enc.modified = 1;
    return 1;
}

int X509_set1_signature_value(X509* x509, const uint8_t* sig, size_t sig_len) {
    if (x509 == NULL || x509->signature == NULL || (sig == NULL && sig_len != 0) ||
        sig_len > (size_t)INT_MAX) {
        return 0;
    }
    if (!ASN1_STRING_set(x509->signature, sig, (int)sig_len)) {
        return 0;
    }
    x509->signature->flags &= ~(ASN1_STRING_FLAG_BITS_LEFT | 0x07);
    x509->signature->flags |= ASN1_STRING_FLAG_BITS_LEFT;
    return 1;
}
