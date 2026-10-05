#define FUSE_USE_VERSION 31
#include <fuse.h>
#include "fuse_key/filesystem.h"
#include <errno.h>
#include <ctype.h>
#include <limits.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

static struct fk_fs *filesystem;
static struct fk_handle *handle(struct fuse_file_info *file)
{
    return file ? (struct fk_handle *)(uintptr_t)file->fh : NULL;
}
static int file_getattr(const char *path, struct stat *attributes, struct fuse_file_info *file)
{
    return handle(file) ? fk_fs_handle_stat(handle(file),attributes) : fk_fs_stat(filesystem,path,attributes);
}
static int directory_opendir(const char *path, struct fuse_file_info *file)
{
    struct fk_handle *h; int result=fk_fs_opendir(filesystem,path,&h);
    if (!result) file->fh=(uint64_t)(uintptr_t)h;
    return result;
}
struct listing_context { void *buffer; fuse_fill_dir_t filler; };
static int emit_entry(void *opaque, const char *name, size_t next_offset)
{
    struct listing_context *context=opaque;
    /* libfuse retains unlinked open files under these internal names. */
    if (strlen(name)==28 && !strncmp(name,".fuse_hidden",12)) {
        size_t i=12;
        while (i<28 && isxdigit((unsigned char)name[i])) ++i;
        if (i==28) return 0;
    }
    return context->filler(context->buffer,name,NULL,(off_t)next_offset,(enum fuse_fill_dir_flags)0);
}
static int directory_readdir(const char *path, void *buffer, fuse_fill_dir_t filler,
                             off_t offset, struct fuse_file_info *file, enum fuse_readdir_flags flags)
{
    (void)flags;
    if (!filler || offset<0 || (uintmax_t)offset>SIZE_MAX) return -EINVAL;
    struct listing_context context={buffer,filler};
    return handle(file) ? fk_fs_list_handle(handle(file),(size_t)offset,emit_entry,&context) :
                          fk_fs_list(filesystem,path,(size_t)offset,emit_entry,&context);
}
static int file_create(const char *path, mode_t mode, struct fuse_file_info *file)
{
    struct fk_handle *h; int result=fk_fs_create(filesystem,path,mode,file->flags,&h);
    if (!result) { file->fh=(uint64_t)(uintptr_t)h; file->direct_io=1; }
    return result;
}
static int file_open(const char *path, struct fuse_file_info *file)
{
    struct fk_handle *h; int result=fk_fs_open(filesystem,path,file->flags,&h);
    if (!result) { file->fh=(uint64_t)(uintptr_t)h; file->direct_io=1; }
    return result;
}
static int file_release(const char *path, struct fuse_file_info *file)
{
    (void)path; fk_fs_release(handle(file)); file->fh=0; return 0;
}
static int file_read(const char *path, char *buffer, size_t size, off_t offset, struct fuse_file_info *file)
{
    (void)path; if (size>INT_MAX) return -EINVAL;
    return (int)fk_fs_read(handle(file),buffer,size,offset);
}
static int file_write(const char *path, const char *buffer, size_t size, off_t offset, struct fuse_file_info *file)
{
    (void)path; if (size>INT_MAX) return -EINVAL;
    return (int)fk_fs_write(handle(file),buffer,size,offset);
}
static int file_flush(const char *path, struct fuse_file_info *file)
{
    (void)path; return fk_fs_sync(handle(file),0);
}
static int file_fsync(const char *path, int datasync, struct fuse_file_info *file)
{
    (void)path; return fk_fs_sync(handle(file),datasync);
}
static int file_truncate(const char *path, off_t size, struct fuse_file_info *file)
{
    return fk_fs_truncate(filesystem,path,size,handle(file));
}
static int file_chmod(const char *path, mode_t mode, struct fuse_file_info *file)
{
    return handle(file) ? fk_fs_handle_chmod(handle(file),mode) : fk_fs_chmod(filesystem,path,mode);
}
static int file_utimens(const char *path, const struct timespec times[2], struct fuse_file_info *file)
{
    return handle(file) ? fk_fs_handle_utimens(handle(file),times) : fk_fs_utimens(filesystem,path,times);
}
static int directory_mkdir(const char *path, mode_t mode) { return fk_fs_mkdir(filesystem,path,mode); }
static int directory_rmdir(const char *path) { return fk_fs_rmdir(filesystem,path); }
static int file_unlink(const char *path) { return fk_fs_unlink(filesystem,path); }
static int file_rename(const char *from, const char *to, unsigned int flags)
{
    return fk_fs_rename(filesystem,from,to,flags);
}
static void *filesystem_init(struct fuse_conn_info *connection, struct fuse_config *config)
{
    (void)connection;
    config->hard_remove=0;
    config->nullpath_ok=1;
    return NULL;
}
int main(int argc, char *argv[])
{
    static const struct fuse_operations operations={
        .init=filesystem_init, .getattr=file_getattr, .opendir=directory_opendir, .readdir=directory_readdir,
        .releasedir=file_release, .fsyncdir=file_fsync,
        .create=file_create, .open=file_open, .release=file_release,
        .read=file_read, .write=file_write, .flush=file_flush, .fsync=file_fsync,
        .truncate=file_truncate, .chmod=file_chmod, .utimens=file_utimens,
        .mkdir=directory_mkdir, .rmdir=directory_rmdir, .unlink=file_unlink, .rename=file_rename
    };
    struct fk_config config;
    if (fk_config_parse(argc,argv,&config)<0) {
        fprintf(stderr,"usage: %s --backing DIR --mode write|read [--public-key URI] [--private-key URI] [--power-loss-protection] [-f] MOUNT\n",argv[0]);
        return 2;
    }
    int result=fk_fs_init(&config,&filesystem);
    if (result<0) { fprintf(stderr,"filesystem: %s\n",strerror(-result)); return 1; }
    /* libfuse 3.14 rejects its own unlimited idle-thread default at startup. */
    char *args[7]={argv[0],"-o","default_permissions,attr_timeout=0,entry_timeout=0,negative_timeout=0,max_idle_threads=10",(char *)config.mount,NULL,NULL,NULL};
    int count=4;
    if (config.foreground) args[count++]="-f";
    result=fuse_main(count,args,&operations,NULL);
    fk_fs_destroy(filesystem); return result;
}
