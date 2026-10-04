#include "fuse_key/directory.h"

#include <errno.h>
#include <string.h>

int fk_directory_lookup(const char *path, struct fk_directory_info *info)
{
    if (path == NULL || info == NULL) {
        return -EINVAL;
    }
    if (strcmp(path, "/") == 0) {
        info->permissions = 0555u;
        info->link_count = 3u;
        return 0;
    }
    if (strcmp(path, "/fake") == 0) {
        info->permissions = 0555u;
        info->link_count = 2u;
        return 0;
    }
    return -ENOENT;
}

int fk_directory_list(const char *path, size_t offset,
                      fk_directory_emit emit, void *context)
{
    static const char *const entries[] = {".", "..", "fake"};
    struct fk_directory_info info;
    size_t count;
    int result;

    if (emit == NULL) {
        return -EINVAL;
    }
    result = fk_directory_lookup(path, &info);
    if (result != 0) {
        return result;
    }
    count = strcmp(path, "/") == 0 ? 3u : 2u;
    for (size_t index = offset; index < count; ++index) {
        if (emit(context, entries[index], index + 1u) != 0) {
            break;
        }
    }
    return 0;
}
