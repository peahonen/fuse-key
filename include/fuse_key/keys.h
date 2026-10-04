#ifndef FK_KEYS_H
#define FK_KEYS_H
#include <openssl/evp.h>
struct fk_key { EVP_PKEY *pkey; unsigned char id[32]; int private_key; };
int fk_key_load(const char *uri, int private_key, struct fk_key *key);
void fk_key_clear(struct fk_key *key);
#endif
