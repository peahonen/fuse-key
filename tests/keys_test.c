/*
 * Check provider-backed key loading, stable public-key identifiers, and explicit rejection
 * of unusable keys.
 */
#include "fuse_key/keys.h"
#include "test_keys.h"
#include <errno.h>
#include <string.h>
int main(void)
{
    /*
     * Generate disposable RSA material so no private-key fixture is stored in the
     * repository.
     */
    struct test_keys paths; test_keys_make(&paths);
    struct fk_key pub,priv,bad;
    /* Public and private forms of the same key must produce identical recipient identifiers. */
    CHECK(fk_key_load(paths.pub,0,&pub)==0);
    CHECK(fk_key_load(paths.priv,1,&priv)==0 && !memcmp(pub.id,priv.id,32));
    /*
     * Public-only material cannot serve as a private key; nonexistent references also
     * report ENOKEY.
     */
    CHECK(fk_key_load(paths.pub,1,&bad)==-ENOKEY);
    CHECK(fk_key_load("/no/such/key",0,&bad)==-ENOKEY);
    /*
     * Replace the public PEM with a valid EC key to distinguish unsupported algorithms
     * from missing keys.
     */
    EVP_PKEY *ec=EVP_PKEY_Q_keygen(NULL,NULL,"EC","prime256v1"); CHECK(ec);
    FILE *f=fopen(paths.pub,"w"); CHECK(f); CHECK(PEM_write_PUBKEY(f,ec)==1); fclose(f); EVP_PKEY_free(ec);
    CHECK(fk_key_load(paths.pub,0,&bad)==-ENOTSUP);
    /* Release provider objects and remove generated key files after the checks. */
    fk_key_clear(&pub); fk_key_clear(&priv); test_keys_remove(&paths); return 0;
}
