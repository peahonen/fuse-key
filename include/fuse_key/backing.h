#ifndef FK_BACKING_H
#define FK_BACKING_H
#include <stddef.h>
#include <sys/types.h>
#include "fuse_key/directory.h"
struct fk_backing { int fd; };
int fk_backing_init(struct fk_backing *b, const char *root);
void fk_backing_close(struct fk_backing *b);
/* Open every directory component with O_NOFOLLOW. Caller owns returned fd. */
int fk_backing_parent(struct fk_backing *b, const char *path, int encrypted,
                      char name[256]);
int fk_backing_directory(struct fk_backing *b, const char *path);
int fk_backing_file(struct fk_backing *b, const char *path, int flags, mode_t mode);
int fk_backing_list_open(int directory, size_t offset, fk_directory_emit emit, void *context);
int fk_backing_list(struct fk_backing *b, const char *path, size_t offset,
                    fk_directory_emit emit, void *context);
#endif
