/*
 * SPDX-License-Identifier: Apache-2.0 AND ISC
 * VNDK-30 BoringSSL compatibility declarations for AOSP system/keymaster.
 * Keeps every translation unit compiled strictly against VNDK-30 BoringSSL headers
 * so ASN1_ITEM / X509 / EVP_MD_CTX / STACK ABI matches vndk.v30 libcrypto.so verbatim.
 */
#ifndef AOSP_SOFT_KM41_BSSL30_COMPAT_H_
#define AOSP_SOFT_KM41_BSSL30_COMPAT_H_

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

struct asn1_string_st;
struct bignum_st;
struct ecdsa_sig_st;
struct rsa_st;
struct x509_st;
struct X509_algor_st;

const struct bignum_st* RSA_get0_e(const struct rsa_st* rsa);
const struct bignum_st* ECDSA_SIG_get0_r(const struct ecdsa_sig_st* sig);
const struct bignum_st* ECDSA_SIG_get0_s(const struct ecdsa_sig_st* sig);
struct asn1_string_st* ASN1_TIME_set_posix(struct asn1_string_st* s, int64_t posix_time);
int X509_set1_signature_algo(struct x509_st* x509, const struct X509_algor_st* algo);
int X509_set1_signature_value(struct x509_st* x509, const uint8_t* sig, size_t sig_len);

#ifdef __cplusplus
}
#endif

#endif  /* AOSP_SOFT_KM41_BSSL30_COMPAT_H_ */
