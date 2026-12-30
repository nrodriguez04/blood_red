/*
 * The only C in blood_red: nine calls into OpenSSL 3 and libargon2.
 *
 * Every function returns 1 for success (or "valid") and 0 for anything else. Output buffers are
 * wiped on failure. Slices arrive from Blood as pointer and length, and lengths are checked again
 * here. No function keeps a pointer, and no handle ever reaches Blood.
 */
#include <limits.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include <argon2.h>
#include <openssl/core_names.h>
#include <openssl/crypto.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/kdf.h>
#include <openssl/params.h>
#include <openssl/provider.h>

#if OPENSSL_VERSION_NUMBER < 0x30000000L
#error "blood_red.openssl needs OpenSSL 3.0 or newer"
#endif
#ifndef OPENSSL_THREADS
#error "blood_red.openssl needs an OpenSSL built with thread support"
#endif

static const uint8_t EMPTY[1] = {0};
static const uint8_t *in(const uint8_t *p, size_t n) { return n == 0 ? EMPTY : p; }
static int ok_in(const uint8_t *p, size_t n) { return n == 0 || p != NULL; }

/*
 * One private library context for the life of the process. It never reads openssl.cnf or
 * OPENSSL_CONF, so neither can swap in another provider. It is made once and never freed, so no
 * thread can outlive it.
 */
static CRYPTO_ONCE once = CRYPTO_ONCE_STATIC_INIT;
static OSSL_LIB_CTX *lib;

static void start(void) {
    if (OPENSSL_init_crypto(OPENSSL_INIT_NO_LOAD_CONFIG, NULL) != 1) return;
    OSSL_LIB_CTX *c = OSSL_LIB_CTX_new();
    if (c == NULL) return;
    if (OSSL_PROVIDER_load(c, "default") == NULL) { OSSL_LIB_CTX_free(c); return; }
    lib = c;
}

static OSSL_LIB_CTX *ctx(void) {
    if (CRYPTO_THREAD_run_once(&once, start) != 1) return NULL;
    ERR_clear_error();
    return lib;
}

/* Clears the error queue, and wipes `out` unless `ok`. Returns `ok`. */
static int32_t end(int ok, uint8_t *out, size_t n) {
    if (!ok && out != NULL) OPENSSL_cleanse(out, n);
    ERR_clear_error();
    return ok ? 1 : 0;
}

int32_t blood_red_sha256(const uint8_t *data, size_t len, uint8_t *out, size_t out_len) {
    if (out == NULL || out_len != 32 || !ok_in(data, len)) return 0;
    OSSL_LIB_CTX *c = ctx();
    size_t n = 0;
    int ok = c != NULL && EVP_Q_digest(c, "SHA256", NULL, in(data, len), len, out, &n) == 1 && n == 32;
    return end(ok, out, out_len);
}

int32_t blood_red_hmac_sha256(const uint8_t *key, size_t key_len, const uint8_t *data, size_t len,
                              uint8_t *out, size_t out_len) {
    if (out == NULL || out_len != 32 || !ok_in(key, key_len) || !ok_in(data, len) || key_len > INT_MAX) return 0;
    OSSL_LIB_CTX *c = ctx();
    size_t n = 0;
    int ok = c != NULL && EVP_Q_mac(c, "HMAC", NULL, "SHA256", NULL, in(key, key_len), key_len,
                                    in(data, len), len, out, out_len, &n) != NULL && n == 32;
    return end(ok, out, out_len);
}

int32_t blood_red_pbkdf2_sha256(const uint8_t *pass, size_t pass_len, const uint8_t *salt, size_t salt_len,
                                uint32_t rounds, uint8_t *out, size_t out_len) {
    if (out == NULL || out_len == 0 || out_len > INT_MAX || rounds == 0 || pass_len > INT_MAX ||
        salt_len > INT_MAX || !ok_in(pass, pass_len) || !ok_in(salt, salt_len)) return 0;
    OSSL_LIB_CTX *c = ctx();
    EVP_KDF *kdf = c == NULL ? NULL : EVP_KDF_fetch(c, "PBKDF2", NULL);
    EVP_KDF_CTX *k = kdf == NULL ? NULL : EVP_KDF_CTX_new(kdf);
    unsigned int iter = rounds;
    /* 1 turns off OpenSSL's SP 800-132 minimums, which short SCRAM test salts would trip. */
    int pkcs5 = 1;
    char digest[] = "SHA256";
    OSSL_PARAM params[] = {
        OSSL_PARAM_construct_utf8_string(OSSL_KDF_PARAM_DIGEST, digest, 0),
        OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_PASSWORD, (void *)(uintptr_t)in(pass, pass_len), pass_len),
        OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_SALT, (void *)(uintptr_t)in(salt, salt_len), salt_len),
        OSSL_PARAM_construct_uint(OSSL_KDF_PARAM_ITER, &iter),
        OSSL_PARAM_construct_int(OSSL_KDF_PARAM_PKCS5, &pkcs5),
        OSSL_PARAM_construct_end(),
    };
    int ok = k != NULL && EVP_KDF_derive(k, out, out_len, params) == 1;
    EVP_KDF_CTX_free(k);
    EVP_KDF_free(kdf);
    return end(ok, out, out_len);
}

/* libargon2 checks the cost ranges and wipes its working memory itself. */
int32_t blood_red_argon2id(const uint8_t *pass, size_t pass_len, const uint8_t *salt, size_t salt_len,
                           uint32_t mem_kib, uint32_t passes, uint32_t lanes, uint8_t *out, size_t out_len) {
    if (out == NULL || !ok_in(pass, pass_len) || !ok_in(salt, salt_len)) return 0;
    int ok = argon2id_hash_raw(passes, mem_kib, lanes, in(pass, pass_len), pass_len, in(salt, salt_len),
                               salt_len, out, out_len) == ARGON2_OK;
    return end(ok, out, out_len);
}

static EVP_PKEY *ed_private(OSSL_LIB_CTX *c, const uint8_t *seed, size_t len) {
    if (c == NULL || seed == NULL || len != 32) return NULL;
    return EVP_PKEY_new_raw_private_key_ex(c, "ED25519", NULL, seed, len);
}

int32_t blood_red_ed25519_public(const uint8_t *seed, size_t seed_len, uint8_t *out, size_t out_len) {
    if (out == NULL || out_len != 32) return 0;
    EVP_PKEY *key = ed_private(ctx(), seed, seed_len);
    size_t n = 32;
    int ok = key != NULL && EVP_PKEY_get_raw_public_key(key, out, &n) == 1 && n == 32;
    EVP_PKEY_free(key);
    return end(ok, out, out_len);
}

int32_t blood_red_ed25519_sign(const uint8_t *seed, size_t seed_len, const uint8_t *msg, size_t len,
                               uint8_t *out, size_t out_len) {
    if (out == NULL || out_len != 64 || !ok_in(msg, len)) return 0;
    OSSL_LIB_CTX *c = ctx();
    EVP_PKEY *key = ed_private(c, seed, seed_len);
    EVP_MD_CTX *m = key == NULL ? NULL : EVP_MD_CTX_new();
    size_t n = 64;
    int ok = m != NULL && EVP_DigestSignInit_ex(m, NULL, NULL, c, NULL, key, NULL) == 1 &&
             EVP_DigestSign(m, out, &n, in(msg, len), len) == 1 && n == 64;
    EVP_MD_CTX_free(m);
    EVP_PKEY_free(key);
    return end(ok, out, out_len);
}

/*
 * OpenSSL takes public keys that Blood's own code refuses: small-order points, where one signature
 * can fit many messages, and y coordinates of p or more. Refuse both. The key is public, so this
 * need not be constant-time.
 */
static int ed_key_ok(const uint8_t *key) {
    static const uint8_t SMALL[5][32] = {
        {0},
        {1},
        {0x26, 0xe8, 0x95, 0x8f, 0xc2, 0xb2, 0x27, 0xb0, 0x45, 0xc3, 0xf4, 0x89, 0xf2, 0xef, 0x98, 0xf0,
         0xd5, 0xdf, 0xac, 0x05, 0xd3, 0xc6, 0x33, 0x39, 0xb1, 0x38, 0x02, 0x88, 0x6d, 0x53, 0xfc, 0x05},
        {0xc7, 0x17, 0x6a, 0x70, 0x3d, 0x4d, 0xd8, 0x4f, 0xba, 0x3c, 0x0b, 0x76, 0x0d, 0x10, 0x67, 0x0f,
         0x2a, 0x20, 0x53, 0xfa, 0x2c, 0x39, 0xcc, 0xc6, 0x4e, 0xc7, 0xfd, 0x77, 0x92, 0xac, 0x03, 0x7a},
        {0xec, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
         0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x7f},
    };
    uint8_t y[32];
    memcpy(y, key, 32);
    y[31] &= 0x7f; /* the top bit is the sign of x */
    for (size_t i = 0; i < 5; i++) if (memcmp(y, SMALL[i], 32) == 0) return 0;
    /* p is ed ff .. ff 7f, so y >= p only when bytes 1 to 30 are ff, byte 31 is 7f and byte 0 >= ed. */
    if (y[31] != 0x7f || y[0] < 0xed) return 1;
    for (size_t i = 1; i < 31; i++) if (y[i] != 0xff) return 1;
    return 0;
}

int32_t blood_red_ed25519_verify(const uint8_t *key, size_t key_len, const uint8_t *msg, size_t len,
                                 const uint8_t *sig, size_t sig_len) {
    if (key == NULL || key_len != 32 || sig == NULL || sig_len != 64 || !ok_in(msg, len) || !ed_key_ok(key)) return 0;
    OSSL_LIB_CTX *c = ctx();
    EVP_PKEY *k = c == NULL ? NULL : EVP_PKEY_new_raw_public_key_ex(c, "ED25519", NULL, key, 32);
    EVP_MD_CTX *m = k == NULL ? NULL : EVP_MD_CTX_new();
    int ok = m != NULL && EVP_DigestVerifyInit_ex(m, NULL, NULL, c, NULL, k, NULL) == 1 &&
             EVP_DigestVerify(m, sig, sig_len, in(msg, len), len) == 1;
    EVP_MD_CTX_free(m);
    EVP_PKEY_free(k);
    return end(ok, NULL, 0);
}

/* Loads an uncompressed P-256 point, or NULL if it isn't on the curve. */
static EVP_PKEY *p256_public(OSSL_LIB_CTX *c, const uint8_t *point, size_t len) {
    if (c == NULL || point == NULL || len != 65 || point[0] != 4) return NULL;
    char group[] = "P-256";
    OSSL_PARAM params[] = {
        OSSL_PARAM_construct_utf8_string(OSSL_PKEY_PARAM_GROUP_NAME, group, 0),
        OSSL_PARAM_construct_octet_string(OSSL_PKEY_PARAM_PUB_KEY, (void *)(uintptr_t)point, len),
        OSSL_PARAM_construct_end(),
    };
    EVP_PKEY *key = NULL;
    EVP_PKEY_CTX *check = NULL;
    EVP_PKEY_CTX *load = EVP_PKEY_CTX_new_from_name(c, "EC", NULL);
    if (load != NULL && EVP_PKEY_fromdata_init(load) == 1 &&
        EVP_PKEY_fromdata(load, &key, EVP_PKEY_PUBLIC_KEY, params) == 1) {
        check = EVP_PKEY_CTX_new_from_pkey(c, key, NULL);
    }
    if (check == NULL || EVP_PKEY_public_check(check) != 1) { EVP_PKEY_free(key); key = NULL; }
    EVP_PKEY_CTX_free(check);
    EVP_PKEY_CTX_free(load);
    return key;
}

int32_t blood_red_p256_valid(const uint8_t *point, size_t len) {
    EVP_PKEY *key = p256_public(ctx(), point, len);
    int ok = key != NULL;
    EVP_PKEY_free(key);
    return end(ok, NULL, 0);
}

int32_t blood_red_es256_verify(const uint8_t *point, size_t point_len, const uint8_t *msg, size_t len,
                               const uint8_t *sig, size_t sig_len) {
    if (sig == NULL || sig_len == 0 || sig_len > 72 || !ok_in(msg, len)) return 0;
    OSSL_LIB_CTX *c = ctx();
    EVP_PKEY *key = p256_public(c, point, point_len);
    EVP_MD_CTX *m = key == NULL ? NULL : EVP_MD_CTX_new();
    int ok = m != NULL && EVP_DigestVerifyInit_ex(m, NULL, "SHA256", c, NULL, key, NULL) == 1 &&
             EVP_DigestVerify(m, sig, sig_len, in(msg, len), len) == 1;
    EVP_MD_CTX_free(m);
    EVP_PKEY_free(key);
    return end(ok, NULL, 0);
}
