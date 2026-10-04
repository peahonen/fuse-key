#ifndef FK_FILESYSTEM_H
#define FK_FILESYSTEM_H
#include "fuse_key/config.h"
#include "fuse_key/backing.h"
#include <sys/stat.h>
#include <stdint.h>
struct fk_fs;
struct fk_handle;
int fk_fs_init(const struct fk_config *config, struct fk_fs **out);
void fk_fs_destroy(struct fk_fs *fs);
int fk_fs_create(struct fk_fs *fs, const char *path, mode_t mode, int flags, struct fk_handle **out);
int fk_fs_truncate(struct fk_fs *fs, const char *path, off_t size, struct fk_handle *handle);
int fk_fs_rename(struct fk_fs *fs, const char *from, const char *to, unsigned int flags);
int fk_fs_unlink(struct fk_fs *fs, const char *path);
int fk_fs_rmdir(struct fk_fs *fs, const char *path);
int fk_fs_mkdir(struct fk_fs *fs, const char *path, mode_t mode);
int fk_fs_chmod(struct fk_fs *fs, const char *path, mode_t mode);
int fk_fs_utimens(struct fk_fs *fs, const char *path, const struct timespec times[2]);
int fk_fs_handle_stat(struct fk_handle *handle, struct stat *attributes);
int fk_fs_handle_chmod(struct fk_handle *handle, mode_t mode);
int fk_fs_handle_utimens(struct fk_handle *handle, const struct timespec times[2]);
int fk_fs_stat(struct fk_fs *fs, const char *path, struct stat *attributes);
int fk_fs_opendir(struct fk_fs *fs, const char *path, struct fk_handle **out);
int fk_fs_list_handle(struct fk_handle *handle, size_t offset, fk_directory_emit emit, void *context);
int fk_fs_open(struct fk_fs *fs, const char *path, int flags, struct fk_handle **out);
ssize_t fk_fs_write(struct fk_handle *handle, const void *data, size_t size, off_t offset);
ssize_t fk_fs_read(struct fk_handle *handle, void *data, size_t size, off_t offset);
/* Sync committed data; datasync selects fdatasync. */
int fk_fs_sync(struct fk_handle *handle, int datasync);
void fk_fs_release(struct fk_handle *handle);
int fk_fs_list(struct fk_fs *fs, const char *path, size_t offset, fk_directory_emit emit, void *context);
#endif
