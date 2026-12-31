/* Offline CA discovery regression. Redirect only file lookup paths in
 * the real HTTPS implementation to isolated fixtures. OpenSSL itself
 * loads and verifies the certificates; no network or system trust
 * changes and no real credentials. */
#include <errno.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <openssl/pem.h>
#include <openssl/ssl.h>
#include <openssl/x509v3.h>

#define SUSE_CA "/etc/ssl/ca-bundle.pem"
#define DEBIAN_CA "/etc/ssl/certs/ca-certificates.crt"
#define EXPLICIT_CA "/iwan-fixture-explicit.pem"
#define STALE_CA "/iwan-fixture-missing.pem"
#define BROKEN_CA "/iwan-fixture-broken.pem"
#define DENIED_CA "/iwan-fixture-denied.pem"

static char suse_target[256], suse_link[256], explicit_file[256];
static char broken_file[256], missing_file[256];
static bool have_suse = true, have_debian;
static unsigned load_calls;
static const char *last_load;

static const char *fixture_path(const char *path)
{
    if (strcmp(path, SUSE_CA) == 0 && have_suse)
        return suse_link;
    if (strcmp(path, EXPLICIT_CA) == 0 ||
        (strcmp(path, DEBIAN_CA) == 0 && have_debian))
        return explicit_file;
    if (strcmp(path, BROKEN_CA) == 0)
        return broken_file;
    return missing_file;
}

static int fixture_access(const char *path, int mode)
{
    if (strcmp(path, DENIED_CA) == 0) {
        errno = EACCES;
        return -1;
    }
    return access(fixture_path(path), mode);
}

static int fixture_load(SSL_CTX *ctx, const char *file, const char *dir)
{
    ++load_calls;
    last_load = file;
    if (!file || dir) return 0; /* keep the file-only contract */
    return SSL_CTX_load_verify_locations(ctx, fixture_path(file), NULL);
}

#define access fixture_access
#define SSL_CTX_load_verify_locations fixture_load
#include "../src/common/https.c"
#undef SSL_CTX_load_verify_locations
#undef access

static EVP_PKEY *make_key(void)
{
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_id(EVP_PKEY_RSA, NULL);
    EVP_PKEY *key = NULL;
    if (!ctx || EVP_PKEY_keygen_init(ctx) <= 0 ||
        EVP_PKEY_CTX_set_rsa_keygen_bits(ctx, 2048) <= 0 ||
        EVP_PKEY_keygen(ctx, &key) <= 0) {
        EVP_PKEY_free(key);
        key = NULL;
    }
    EVP_PKEY_CTX_free(ctx);
    return key;
}

static X509 *make_cert(EVP_PKEY *key, X509 *issuer, EVP_PKEY *signer,
                       long serial, const char *cn)
{
    X509 *cert = X509_new();
    /* OpenSSL 4's subject accessor is const; construct a separate name
     * and set it explicitly on every supported OpenSSL version. */
    X509_NAME *name = X509_NAME_new();
    X509_EXTENSION *ext = NULL;
    if (!cert || !name || X509_set_version(cert, 2) != 1 ||
        ASN1_INTEGER_set(X509_get_serialNumber(cert), serial) != 1 ||
        !X509_gmtime_adj(X509_getm_notBefore(cert), -60) ||
        !X509_gmtime_adj(X509_getm_notAfter(cert), 86400) ||
        X509_set_pubkey(cert, key) != 1 ||
        X509_NAME_add_entry_by_txt(name, "CN", MBSTRING_ASC,
                                   (const unsigned char *)cn,
                                   -1, -1, 0) != 1 ||
        X509_set_subject_name(cert, name) != 1 ||
        X509_set_issuer_name(cert, issuer ? X509_get_subject_name(issuer) : name) != 1)
        goto fail;
    /* A distinct synthetic CA and leaf; use actual verification rather
     * than merely accepting a successfully opened file. */
    ext = X509V3_EXT_conf_nid(NULL, NULL, NID_basic_constraints,
                              issuer ? "critical,CA:FALSE" : "critical,CA:TRUE");
    if (!ext || X509_add_ext(cert, ext, -1) != 1 ||
        X509_sign(cert, signer, EVP_sha256()) <= 0)
        goto fail;
    X509_EXTENSION_free(ext);
    X509_NAME_free(name);
    return cert;
fail:
    X509_EXTENSION_free(ext);
    X509_NAME_free(name);
    X509_free(cert);
    return NULL;
}

static bool write_cert(const char *path, X509 *cert)
{
    FILE *f = fopen(path, "w");
    if (!f) return false;
    int ok = PEM_write_X509(f, cert);
    return fclose(f) == 0 && ok == 1;
}

static long verify_leaf(SSL_CTX *ctx, X509 *leaf)
{
    X509_STORE_CTX *verify = X509_STORE_CTX_new();
    long result = -1;
    if (verify && X509_STORE_CTX_init(verify, SSL_CTX_get_cert_store(ctx), leaf, NULL) == 1)
        result = X509_verify_cert(verify) == 1 ? X509_V_OK : X509_STORE_CTX_get_error(verify);
    X509_STORE_CTX_free(verify);
    return result;
}

static bool check_case(const char *label, const char *override,
                       bool fallback, X509 *trusted, X509 *untrusted,
                       unsigned loads, const char *expected_path)
{
    if (override ? setenv("SSL_CERT_FILE", override, 1) != 0
                 : unsetenv("SSL_CERT_FILE") != 0)
        return false;
    load_calls = 0;
    last_load = NULL;
    SSL_CTX *ctx = https_ctx_new(fallback);
    bool ok = load_calls == loads &&
              (expected_path ? last_load && strcmp(last_load, expected_path) == 0
                             : !last_load);
    if (trusted || untrusted) {
        ok = ok && ctx && SSL_CTX_get_verify_mode(ctx) == SSL_VERIFY_PEER;
        if (ok && trusted) ok = verify_leaf(ctx, trusted) == X509_V_OK;
        if (ok && untrusted)
            ok = verify_leaf(ctx, untrusted) == X509_V_ERR_UNABLE_TO_GET_ISSUER_CERT_LOCALLY;
    } else {
        ok = ok && ctx == NULL;
    }
    SSL_CTX_free(ctx);
    printf("%s: %s\n", ok ? "PASS" : "FAIL", label);
    return ok;
}

int main(void)
{
    char dir[] = "/tmp/iwan-ca-test-XXXXXX";
    bool ok = false;
    EVP_PKEY *key_a = NULL, *key_b = NULL;
    X509 *ca_a = NULL, *ca_b = NULL, *leaf_a = NULL, *leaf_b = NULL;
    if (!mkdtemp(dir)) return 2;
    snprintf(suse_target, sizeof suse_target, "%s/generated.pem", dir);
    snprintf(suse_link, sizeof suse_link, "%s/ca-bundle.pem", dir);
    snprintf(explicit_file, sizeof explicit_file, "%s/explicit.pem", dir);
    snprintf(broken_file, sizeof broken_file, "%s/broken.pem", dir);
    snprintf(missing_file, sizeof missing_file, "%s/missing.pem", dir);
    key_a = make_key();
    key_b = make_key();
    if (!key_a || !key_b) goto out;
    ca_a = make_cert(key_a, NULL, key_a, 1, "iWAN offline A");
    ca_b = make_cert(key_b, NULL, key_b, 2, "iWAN offline B");
    if (!ca_a || !ca_b) goto out;
    leaf_a = make_cert(key_b, ca_a, key_a, 3, "a.fixture.test");
    leaf_b = make_cert(key_a, ca_b, key_b, 4, "b.fixture.test");
    if (!leaf_a || !leaf_b || !write_cert(suse_target, ca_a) ||
        !write_cert(explicit_file, ca_b) ||
        symlink(suse_target, suse_link) != 0)
        goto out;
    FILE *f = fopen(broken_file, "w");
    if (!f) goto out;
    fputs("not a PEM certificate\n", f);
    if (fclose(f) != 0) goto out;

    ok = check_case("only openSUSE system bundle (symlink) is available",
                    NULL, false, leaf_a, leaf_b, 1, SUSE_CA);
    ok &= check_case("empty override still discovers openSUSE bundle",
                     "", false, leaf_a, leaf_b, 1, SUSE_CA);
    ok &= check_case("valid explicit CA takes precedence",
                     EXPLICIT_CA, false, leaf_b, leaf_a, 1, EXPLICIT_CA);
    ok &= check_case("missing explicit CA falls back to openSUSE",
                     STALE_CA, false, leaf_a, leaf_b, 2, SUSE_CA);
    ok &= check_case("readable broken explicit CA refuses system fallback",
                     BROKEN_CA, false, NULL, NULL, 1, BROKEN_CA);
    ok &= check_case("non-stale inaccessible explicit CA refuses system fallback",
                     DENIED_CA, false, NULL, NULL, 1, DENIED_CA);
    ok &= check_case("existing embedded-only fallback does not add system CA",
                     BROKEN_CA, true, NULL, leaf_a, 1, BROKEN_CA);
    have_debian = true;
    ok &= check_case("existing earlier candidate retains priority",
                     NULL, false, leaf_b, leaf_a, 1, DEBIAN_CA);
    have_debian = have_suse = false;
    ok &= check_case("no usable CA bundle fails system-only context",
                     NULL, false, NULL, NULL, 0, NULL);
out:
    X509_free(leaf_a);
    X509_free(leaf_b);
    X509_free(ca_a);
    X509_free(ca_b);
    EVP_PKEY_free(key_a);
    EVP_PKEY_free(key_b);
    unlink(suse_link);
    unlink(suse_target);
    unlink(explicit_file);
    unlink(broken_file);
    rmdir(dir);
    return ok ? 0 : 1;
}
