/*
 * Shared test support generates disposable RSA key pairs and reports assertion failures
 * without depending on NDEBUG.
 */
#ifndef FK_TEST_KEYS_H
#define FK_TEST_KEYS_H
#include <openssl/pem.h>
#include <openssl/evp.h>
#include <openssl/rsa.h>
#include <unistd.h>
#include <stdlib.h>
#include <stdio.h>
#include <sys/stat.h>
/*
 * Use an always-active assertion macro so release builds exercise the same checks as debug
 * builds.
 */
#define CHECK(x) do { if (!(x)) { fprintf(stderr,"%s:%d: %s\n",__FILE__,__LINE__,#x); exit(1); } } while (0)
struct test_keys { char root[64], pub[128], priv[128]; };
static void test_keys_make(struct test_keys *k)
{
    /*
     * A unique temporary directory isolates each key pair and is removed by
     * test_keys_remove.
     */
    snprintf(k->root,sizeof(k->root),"/tmp/fk-keys-XXXXXX"); CHECK(mkdtemp(k->root));
    snprintf(k->pub,sizeof(k->pub),"%.63s/public.pem",k->root);
    snprintf(k->priv,sizeof(k->priv),"%.63s/private.pem",k->root);
    /*
     * Generate RSA-2048 through OpenSSL EVP to match the supported recipient format
     * without checked-in private keys.
     */
    EVP_PKEY_CTX *ctx=EVP_PKEY_CTX_new_from_name(NULL,"RSA",NULL); CHECK(ctx);
    CHECK(EVP_PKEY_keygen_init(ctx)==1 && EVP_PKEY_CTX_set_rsa_keygen_bits(ctx,2048)==1);
    EVP_PKEY *p=NULL; CHECK(EVP_PKEY_generate(ctx,&p)==1); EVP_PKEY_CTX_free(ctx);
    /*
     * Write a private PEM with mode 0600 and the matching public PEM for provider-loader
     * tests.
     */
    FILE *f=fopen(k->priv,"w"); CHECK(f); CHECK(chmod(k->priv,0600)==0);
    CHECK(PEM_write_PrivateKey(f,p,NULL,NULL,0,NULL,NULL)==1); CHECK(fclose(f)==0);
    f=fopen(k->pub,"w"); CHECK(f); CHECK(PEM_write_PUBKEY(f,p)==1); CHECK(fclose(f)==0);
    /* Release the generated provider key after both serializations are complete. */
    EVP_PKEY_free(p);
}
/*
 * Require both PEM files and their directory to be removed so cleanup failures fail the
 * calling test.
 */
static void test_keys_remove(struct test_keys *k)
{ CHECK(unlink(k->pub)==0); CHECK(unlink(k->priv)==0); CHECK(rmdir(k->root)==0); }
#endif
