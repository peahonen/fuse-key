#ifndef FK_DECRYPT_H
#define FK_DECRYPT_H
#include "fuse_key/keys.h"
/* Strip the final .enc suffix, publish authenticated plaintext without replacing
 * an existing output, then unlink the input. Returns zero or negative errno.
 * Requires exclusive access to the source and its directory while running. */
int fk_decrypt_file(const struct fk_key *key, const char *path);
#endif
