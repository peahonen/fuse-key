#ifndef FUSE_KEY_DIRECTORY_H
#define FUSE_KEY_DIRECTORY_H

#include <stddef.h>

/* Pure C11 core: no FUSE, operating-system types, or allocation required. */
struct fk_directory_info {
    unsigned int permissions;
    unsigned int link_count;
};

/* Return zero on success, or a negative errno value. */
int fk_directory_lookup(const char *path, struct fk_directory_info *info);

/* Return nonzero when the output buffer is full. next_offset is a resume
 * cookie for the entry accepted by the callback; rejected entries are retried.
 * Names have static storage duration. The callback must not modify them. */
typedef int (*fk_directory_emit)(void *context, const char *name,
                                 size_t next_offset);

/* Offset zero starts a listing. Offsets at or beyond the end yield no entries.
 * A full callback buffer ends the listing successfully. */
int fk_directory_list(const char *path, size_t offset,
                      fk_directory_emit emit, void *context);

#endif
