#include "fuse_key/keys.h"
#include <openssl/store.h>
#include <openssl/x509.h>
#include <openssl/ui.h>
#include <openssl/err.h>
#include <errno.h>
#include <string.h>
void fk_key_clear(struct fk_key *key)
{
    if (key) { EVP_PKEY_free(key->pkey); OPENSSL_cleanse(key,sizeof(*key)); }
}
int fk_key_load(const char *uri, int private_key, struct fk_key *key)
{
    if (!uri || !key) return -EINVAL;
    memset(key,0,sizeof(*key));
    OSSL_STORE_CTX *store=OSSL_STORE_open(uri,UI_null(),NULL,NULL,NULL);
    if (!store) { ERR_clear_error(); return -ENOKEY; }
    EVP_PKEY *pkey=NULL;
    while (!OSSL_STORE_eof(store) && !OSSL_STORE_error(store)) {
        OSSL_STORE_INFO *info=OSSL_STORE_load(store);
        if (!info) continue;
        int type=OSSL_STORE_INFO_get_type(info);
        if (type==OSSL_STORE_INFO_PKEY) pkey=OSSL_STORE_INFO_get1_PKEY(info);
        else if (!private_key && type==OSSL_STORE_INFO_PUBKEY) pkey=OSSL_STORE_INFO_get1_PUBKEY(info);
        OSSL_STORE_INFO_free(info); if (pkey) break;
    }
    OSSL_STORE_close(store); ERR_clear_error();
    if (!pkey) return -ENOKEY;
    int result=-ENOTSUP;
    if (!EVP_PKEY_is_a(pkey,"RSA") || EVP_PKEY_get_bits(pkey)<2048 || EVP_PKEY_get_bits(pkey)>8192) goto done;
    EVP_PKEY_CTX *ctx=EVP_PKEY_CTX_new_from_pkey(NULL,pkey,NULL);
    if (!ctx) { result=-ENOMEM; goto done; }
    int valid=private_key ? EVP_PKEY_private_check(ctx) : EVP_PKEY_public_check(ctx);
    EVP_PKEY_CTX_free(ctx);
    /* Token providers may hold opaque private keys and omit validation. The
     * OSSL_STORE_INFO_PKEY type already establishes that a private-key object
     * was loaded; reject actual validation failures, not unsupported checks. */
    if (valid!=1 && !(private_key && valid==-2)) { result=-ENOKEY; goto done; }
    unsigned char *der=NULL; int n=i2d_PUBKEY(pkey,&der);
    unsigned int digest_size=0;
    if (n<=0 || EVP_Digest(der,(size_t)n,key->id,&digest_size,EVP_sha256(),NULL)!=1 || digest_size!=32) result=-EIO;
    else { key->pkey=pkey; key->private_key=private_key; pkey=NULL; result=0; }
    OPENSSL_free(der);
done:
    EVP_PKEY_free(pkey); ERR_clear_error(); return result;
}
