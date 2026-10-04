#include "fuse_key/filesystem.h"
#include "fuse_key/crypto.h"
#include "snapshot.h"
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <openssl/rand.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include <pthread.h>
#include <sys/file.h>

struct fk_fs {
    pthread_mutex_t lock;
    struct fk_backing backing;
    struct fk_key public_keys[16], private_key;
    size_t public_count;
    int writable;
    struct fk_node *nodes;
};
struct fk_handle { struct fk_fs *fs; struct fk_node *node; int flags; int directory_fd; };

static void node_free(struct fk_node *n)
{
    close(n->fd); OPENSSL_cleanse(n,sizeof(*n)); free(n);
}
static void stamp(struct fk_header *h)
{
    struct timespec now;
    if (clock_gettime(CLOCK_REALTIME,&now)==0) { h->mtime_sec=(int64_t)now.tv_sec; h->mtime_nsec=(uint32_t)now.tv_nsec; }
}
int fk_fs_init(const struct fk_config *c, struct fk_fs **out)
{
    if (!c || !out || !c->backing || c->public_count>16 ||
        (c->writable ? !c->public_count : !c->private_key)) return -EINVAL;
    *out=NULL; struct fk_fs *fs=calloc(1,sizeof(*fs)); if (!fs) return -ENOMEM;
    pthread_mutexattr_t attr;
    int error=pthread_mutexattr_init(&attr);
    if (error) { free(fs); return -error; }
    error=pthread_mutexattr_settype(&attr,PTHREAD_MUTEX_RECURSIVE);
    if (!error) error=pthread_mutex_init(&fs->lock,&attr);
    pthread_mutexattr_destroy(&attr);
    if (error) { free(fs); return -error; }
    fs->backing.fd=-1; fs->writable=c->writable;
    int result=fk_backing_init(&fs->backing,c->backing); if (result) goto fail;
    if (flock(fs->backing.fd,LOCK_EX|LOCK_NB)<0) { result=errno==EWOULDBLOCK ? -EBUSY : -errno; goto fail; }
    for (size_t i=0;i<c->public_count;++i) {
        result=fk_key_load(c->public_keys[i],0,&fs->public_keys[i]); if (result) goto fail;
        ++fs->public_count;
        for (size_t j=0;j<i;++j) if (!memcmp(fs->public_keys[i].id,fs->public_keys[j].id,32)) { result=-EINVAL; goto fail; }
    }
    if (c->private_key) { result=fk_key_load(c->private_key,1,&fs->private_key); if (result) goto fail; }
    *out=fs; return 0;
fail:
    fk_fs_destroy(fs); return result;
}
void fk_fs_destroy(struct fk_fs *fs)
{
    if (!fs) return;
    while (fs->nodes) { struct fk_node *n=fs->nodes; fs->nodes=n->next; node_free(n); }
    for (size_t i=0;i<fs->public_count;++i) fk_key_clear(&fs->public_keys[i]);
    fk_key_clear(&fs->private_key); fk_backing_close(&fs->backing); pthread_mutex_destroy(&fs->lock); free(fs);
}
static int impl_create(struct fk_fs *fs, const char *path, mode_t mode, int flags, struct fk_handle **out)
{
    if (!fs || !out) return -EINVAL;
    *out=NULL; if (!fs->writable) return -EROFS;
    char name[256]; int parent=fk_backing_parent(&fs->backing,path,1,name); if (parent<0) return parent;
    struct stat collision;
    /* A real directory with the visible name would make the namespace ambiguous. */
    char visible[256]; strcpy(visible,name); visible[strlen(visible)-4]=0;
    if (fstatat(parent,visible,&collision,AT_SYMLINK_NOFOLLOW)==0 && S_ISDIR(collision.st_mode)) { close(parent); return -EEXIST; }
    struct fk_handle *handle=calloc(1,sizeof(*handle)); struct fk_node *n=calloc(1,sizeof(*n));
    if (!handle || !n) { free(handle); free(n); close(parent); return -ENOMEM; }
    n->fd=-1; n->header.mode=(uint32_t)mode & 0777u; n->header.sequence=1; stamp(&n->header);
    int result=fk_fek_generate(n->fek);
    if (!result && RAND_bytes(n->header.uuid,16)!=1) result=-EIO;
    if (!result) result=fk_fek_wrap(n->fek,fs->public_keys,fs->public_count,&n->header);
    if (!result) result=fk_header_sign(&n->header,n->fek);
    unsigned char data[FK_HEADER_MAX],trailer[40]; size_t size=0;
    if (!result) result=fk_header_encode(&n->header,data,sizeof(data),&size);
    memcpy(trailer,"FKCOMMIT",8);
    if (!result) result=fk_commit_mac(&n->header,n->fek,trailer+8);
    if (!result) {
        n->fd=openat(parent,name,O_CREAT|O_EXCL|O_RDWR|O_NOFOLLOW|O_CLOEXEC,0600);
        if (n->fd<0) result=-errno;
    }
    if (!result) result=fk_snapshot_write_exact(n->fd,data,size,0);
    if (!result) result=fk_snapshot_write_exact(n->fd,trailer,sizeof(trailer),size);
    if (!result && fsync(n->fd)<0) result=-errno;
    if (!result && fsync(parent)<0) result=-errno;
    struct stat st;
    if (!result && fstat(n->fd,&st)<0) result=-errno;
    if (result) {
        if (n->fd>=0) { unlinkat(parent,name,0); (void)fsync(parent); }
        node_free(n); free(handle); close(parent); return result;
    }
    close(parent); n->dev=st.st_dev; n->ino=st.st_ino; n->data_offset=size; n->end=size+40; n->refs=1;
    n->next=fs->nodes; fs->nodes=n; handle->fs=fs; handle->node=n; handle->flags=flags;
    *out=handle; return 0;
}
static void impl_release(struct fk_handle *h)
{
    if (!h) return;
    if (!h->node) { close(h->directory_fd); free(h); return; }
    struct fk_node *n=h->node;
    if (--n->refs==0) {
        struct fk_node **at=&h->fs->nodes;
        while (*at!=n) at=&(*at)->next;
        *at=n->next; node_free(n);
    }
    free(h);
}
static int impl_list(struct fk_fs *fs, const char *path, size_t offset, fk_directory_emit emit, void *context)
{ return fs ? fk_backing_list(&fs->backing,path,offset,emit,context) : -EINVAL; }

static ssize_t impl_write(struct fk_handle *h, const void *data, size_t size, off_t offset)
{
    if (!h || (!data && size) || offset<0 || size>(size_t)SSIZE_MAX) return -EINVAL;
    if (!h->fs->writable) return -EROFS;
    if (!h->node) return -EISDIR;
    if ((h->flags&O_ACCMODE)==O_RDONLY) return -EBADF;
    struct fk_node *n=h->node;
    if (n->failed) return -EIO;
    if (h->flags&O_APPEND) offset=(off_t)n->header.size;
    if ((uint64_t)offset>FK_FILE_MAX) return -EFBIG;
    if (size>FK_FILE_MAX-(uint64_t)offset) return -EFBIG;
    if (!size) return 0;
    struct fk_header next=n->header; if ((uint64_t)offset+size>next.size) next.size=(uint64_t)offset+size;
    stamp(&next);
    int result=fk_snapshot_update(n,&next,data,size,(uint64_t)offset);
    return result ? result : (ssize_t)size;
}
static ssize_t impl_read(struct fk_handle *h, void *data, size_t size, off_t offset)
{
    if (!h || (!data && size) || offset<0 || size>(size_t)SSIZE_MAX) return -EINVAL;
    if (!h->node) return -EISDIR;
    if ((h->flags&O_ACCMODE)==O_WRONLY) return -EBADF;
    struct fk_node *n=h->node;
    if (n->failed) return -EIO;
    if ((uint64_t)offset>=n->header.size || !size) return 0;
    if (size>n->header.size-(uint64_t)offset) size=(size_t)(n->header.size-(uint64_t)offset);
    /* Stage the entire requested range so late authentication failures expose nothing. */
    unsigned char *temporary=malloc(size), plain[FK_BLOCK_SIZE];
    if (!temporary) return -ENOMEM;
    size_t done=0; int result=0;
    while (done<size) {
        uint64_t pos=(uint64_t)offset+done; size_t within=(size_t)(pos%FK_BLOCK_SIZE);
        size_t count=FK_BLOCK_SIZE-within; if (count>size-done) count=size-done;
        result=fk_snapshot_read_block(n,pos/FK_BLOCK_SIZE,plain); if (result) break;
        memcpy(temporary+done,plain+within,count); done+=count;
    }
    if (!result) memcpy(data,temporary,size);
    OPENSSL_cleanse(plain,sizeof(plain)); OPENSSL_cleanse(temporary,size); free(temporary);
    return result ? result : (ssize_t)size;
}

static int impl_open(struct fk_fs *fs, const char *path, int flags, struct fk_handle **out)
{
    if (!fs || !out) return -EINVAL;
    *out=NULL;
    if (!fs->writable && ((flags&O_ACCMODE)!=O_RDONLY || (flags&O_TRUNC))) return -EROFS;
    if ((flags&O_TRUNC) && (flags&O_ACCMODE)==O_RDONLY) return -EINVAL;
    int fd=fk_backing_file(&fs->backing,path,fs->writable ? O_RDWR : O_RDONLY,0);
    if (fd<0) return fd;
    struct stat st;
    if (fstat(fd,&st)<0) { int result=-errno; close(fd); return result; }
    struct fk_node *n=fs->nodes;
    while (n && (n->dev!=st.st_dev || n->ino!=st.st_ino)) n=n->next;
    struct fk_handle *h=calloc(1,sizeof(*h));
    if (!h) { close(fd); return -ENOMEM; }
    if (n) close(fd);
    else {
        n=calloc(1,sizeof(*n));
        if (!n) { close(fd); free(h); return -ENOMEM; }
        n->fd=fd;
        int result=fk_snapshot_load_node(&fs->private_key,fd,n);
        if (result) { node_free(n); free(h); return result; }
        n->next=fs->nodes; fs->nodes=n;
    }
    h->fs=fs; h->node=n; h->flags=flags; ++n->refs;
    if (flags&O_TRUNC) {
        int result=fk_fs_truncate(fs,path,0,h);
        if (result) { fk_fs_release(h); return result; }
    }
    *out=h; return 0;
}
static int impl_stat(struct fk_fs *fs, const char *path, struct stat *st)
{
    if (!fs || !st) return -EINVAL;
    int fd=fk_backing_directory(&fs->backing,path);
    if (fd>=0) {
        int result=fstat(fd,st)<0 ? -errno : 0;
        if (!result && !fs->writable) st->st_mode &= ~(mode_t)0222;
        close(fd); return result;
    }
    fd=fk_backing_file(&fs->backing,path,O_RDONLY,0); if (fd<0) return fd;
    struct stat disk;
    if (fstat(fd,&disk)<0) { int result=-errno; close(fd); return result; }
    struct fk_node temporary={0}, *n=fs->nodes;
    while (n && (n->dev!=disk.st_dev || n->ino!=disk.st_ino)) n=n->next;
    int result=0;
    if (!n) { n=&temporary; result=fk_snapshot_load_node(&fs->private_key,fd,n); }
    close(fd);
    if (!result || result==-ENOKEY) {
        *st=disk; st->st_mode=S_IFREG | (mode_t)n->header.mode;
        if (result==-ENOKEY) st->st_mode &= ~(mode_t)0444;
        if (!fs->writable) st->st_mode &= ~(mode_t)0222;
        st->st_size=(off_t)n->header.size;
        st->st_mtim.tv_sec=(time_t)n->header.mtime_sec;
        st->st_mtim.tv_nsec=(long)n->header.mtime_nsec;
        result=0;
    }
    OPENSSL_cleanse(&temporary,sizeof(temporary)); return result;
}

static int impl_mkdir(struct fk_fs *fs, const char *path, mode_t mode)
{
    if (!fs) return -EINVAL;
    if (!fs->writable) return -EROFS;
    char name[256]; int parent=fk_backing_parent(&fs->backing,path,0,name);
    if (parent<0) return parent;
    char encrypted[260]; snprintf(encrypted,sizeof(encrypted),"%s.enc",name);
    struct stat st; int result=0;
    if (fstatat(parent,encrypted,&st,AT_SYMLINK_NOFOLLOW)==0) result=-EEXIST;
    else if (errno!=ENOENT) result=-errno;
    if (!result && mkdirat(parent,name,mode&0777)<0) result=-errno;
    if (!result && fsync(parent)<0) result=-errno;
    close(parent); return result;
}
static int impl_chmod(struct fk_fs *fs, const char *path, mode_t mode)
{
    if (!fs) return -EINVAL;
    if (!fs->writable) return -EROFS;
    int fd=fk_backing_directory(&fs->backing,path);
    if (fd>=0) {
        int result=fchmod(fd,mode&0777)<0 ? -errno : 0;
        if (!result && fsync(fd)<0) result=-errno;
        close(fd); return result;
    }
    struct fk_handle *h; int result=fk_fs_open(fs,path,O_RDONLY,&h);
    if (result) return result;
    result=fk_fs_handle_chmod(h,mode); fk_fs_release(h); return result;
}
static int impl_utimens(struct fk_fs *fs, const char *path, const struct timespec times[2])
{
    if (!fs || !times) return -EINVAL;
    if (!fs->writable) return -EROFS;
    for (size_t i=0;i<2;++i)
        if (times[i].tv_nsec!=UTIME_NOW && times[i].tv_nsec!=UTIME_OMIT &&
            (times[i].tv_nsec<0 || times[i].tv_nsec>=1000000000)) return -EINVAL;
    int fd=fk_backing_directory(&fs->backing,path);
    if (fd>=0) {
        int result=futimens(fd,times)<0 ? -errno : 0;
        if (!result && fsync(fd)<0) result=-errno;
        close(fd); return result;
    }
    struct fk_handle *h; int result=fk_fs_open(fs,path,O_RDONLY,&h);
    if (result) return result;
    result=fk_fs_handle_utimens(h,times);
    fk_fs_release(h); return result;
}

/* Resolve only managed entries, and reject namespace ambiguity. */
static int entry(struct fk_fs *fs, const char *path, int *parent, char name[256], int *directory)
{
    char visible[256]; *parent=fk_backing_parent(&fs->backing,path,0,visible);
    if (*parent<0) return *parent;
    struct stat plain, encrypted;
    int a=fstatat(*parent,visible,&plain,AT_SYMLINK_NOFOLLOW);
    int ae=errno;
    size_t length=strlen(visible);
    if (length>251) {
        if (!a && S_ISDIR(plain.st_mode)) { strcpy(name,visible); *directory=1; return 0; }
        return -ENAMETOOLONG;
    }
    memcpy(name,visible,length); memcpy(name+length,".enc",5);
    int b=fstatat(*parent,name,&encrypted,AT_SYMLINK_NOFOLLOW), be=errno;
    if (!a && S_ISDIR(plain.st_mode)) {
        if (!b) return -EIO;
        if (be!=ENOENT) return -be;
        strcpy(name,visible); *directory=1; return 0;
    }
    if (a<0 && ae!=ENOENT) return -ae;
    if (b<0) return -be;
    if (!S_ISREG(encrypted.st_mode) || encrypted.st_nlink!=1) return -EPERM;
    *directory=0; return 0;
}
static int impl_unlink(struct fk_fs *fs, const char *path)
{
    if (!fs) return -EINVAL;
    if (!fs->writable) return -EROFS;
    int parent=-1, directory=0; char name[256];
    int result=entry(fs,path,&parent,name,&directory);
    if (!result && directory) result=-EISDIR;
    if (!result && unlinkat(parent,name,0)<0) result=-errno;
    if (!result && fsync(parent)<0) result=-errno;
    if (parent>=0) close(parent);
    return result;
}
static int impl_rmdir(struct fk_fs *fs, const char *path)
{
    if (!fs) return -EINVAL;
    if (!fs->writable) return -EROFS;
    int parent=-1, directory=0; char name[256];
    int result=entry(fs,path,&parent,name,&directory);
    if (!result && !directory) result=-ENOTDIR;
    if (!result && unlinkat(parent,name,AT_REMOVEDIR)<0) result=-errno;
    if (!result && fsync(parent)<0) result=-errno;
    if (parent>=0) close(parent);
    return result;
}
static int impl_rename(struct fk_fs *fs, const char *from, const char *to, unsigned int flags)
{
    if (!fs) return -EINVAL;
    if (!fs->writable) return -EROFS;
    if (flags>1) return -EINVAL; /* 1 is RENAME_NOREPLACE. */
    int source=-1, target=-1, directory=0, target_directory=0;
    char oldname[256], newname[256];
    int result=entry(fs,from,&source,oldname,&directory);
    if (result) goto done;
    int exists=entry(fs,to,&target,newname,&target_directory);
    if (exists && exists!=-ENOENT) { result=exists; goto done; }
    if (!exists && !strcmp(from,to)) goto done;
    if (!exists && flags) { result=-EEXIST; goto done; }
    if (!exists && directory!=target_directory) { result=directory ? -ENOTDIR : -EISDIR; goto done; }
    if (target>=0) { close(target); target=-1; }
    target=fk_backing_parent(&fs->backing,to,!directory,newname);
    if (target<0) { result=target; goto done; }
    if (directory && exists) {
        struct stat st;
        if (fstatat(target,newname,&st,AT_SYMLINK_NOFOLLOW)==0) { result=-EEXIST; goto done; }
        if (errno!=ENOENT) { result=-errno; goto done; }
    }
    if (renameat(source,oldname,target,newname)<0) result=-errno;
    if (!result && fsync(source)<0) result=-errno;
    if (!result && fsync(target)<0) result=-errno;
done:
    if (source>=0) close(source);
    if (target>=0) close(target);
    return result;
}

static int impl_truncate(struct fk_fs *fs, const char *path, off_t size, struct fk_handle *h)
{
    if (!fs || size<0 || (h && h->fs!=fs)) return -EINVAL;
    if (!fs->writable) return -EROFS;
    if ((uint64_t)size>FK_FILE_MAX) return -EFBIG;
    int owned=!h, result=0;
    if (owned) { result=fk_fs_open(fs,path,O_WRONLY,&h); if (result) return result; }
    if (!h) return -EIO;
    if (!h->node) result=-EISDIR;
    else if ((h->flags&O_ACCMODE)==O_RDONLY) result=-EBADF;
    else if (h->node->failed) result=-EIO;
    else if ((uint64_t)size!=h->node->header.size) {
        struct fk_header next=h->node->header; next.size=(uint64_t)size; stamp(&next);
        result=fk_snapshot_update(h->node,&next,NULL,0,0);
    }
    if (owned) fk_fs_release(h);
    return result;
}

static int impl_sync(struct fk_handle *h, int datasync)
{
    if (!h) return -EINVAL;
    if (h->node && h->node->failed) return -EIO;
    int fd=h->node ? h->node->fd : h->directory_fd;
    int result=datasync && h->node ? fdatasync(fd) : fsync(fd);
    return result<0 ? -errno : 0;
}

int fk_fs_create(struct fk_fs *fs, const char *path, mode_t mode, int flags, struct fk_handle **out)
{
    if (!fs) return -EINVAL;
    pthread_mutex_lock(&fs->lock);
    int result=impl_create(fs,path,mode,flags,out);
    pthread_mutex_unlock(&fs->lock); return result;
}

int fk_fs_open(struct fk_fs *fs, const char *path, int flags, struct fk_handle **out)
{
    if (!fs) return -EINVAL;
    pthread_mutex_lock(&fs->lock);
    int result=impl_open(fs,path,flags,out);
    pthread_mutex_unlock(&fs->lock); return result;
}

int fk_fs_stat(struct fk_fs *fs, const char *path, struct stat *st)
{
    if (!fs) return -EINVAL;
    pthread_mutex_lock(&fs->lock);
    int result=impl_stat(fs,path,st);
    pthread_mutex_unlock(&fs->lock); return result;
}

int fk_fs_mkdir(struct fk_fs *fs, const char *path, mode_t mode)
{
    if (!fs) return -EINVAL;
    pthread_mutex_lock(&fs->lock);
    int result=impl_mkdir(fs,path,mode);
    pthread_mutex_unlock(&fs->lock); return result;
}

int fk_fs_chmod(struct fk_fs *fs, const char *path, mode_t mode)
{
    if (!fs) return -EINVAL;
    pthread_mutex_lock(&fs->lock);
    int result=impl_chmod(fs,path,mode);
    pthread_mutex_unlock(&fs->lock); return result;
}

int fk_fs_utimens(struct fk_fs *fs, const char *path, const struct timespec times[2])
{
    if (!fs) return -EINVAL;
    pthread_mutex_lock(&fs->lock);
    int result=impl_utimens(fs,path,times);
    pthread_mutex_unlock(&fs->lock); return result;
}

int fk_fs_unlink(struct fk_fs *fs, const char *path)
{
    if (!fs) return -EINVAL;
    pthread_mutex_lock(&fs->lock);
    int result=impl_unlink(fs,path);
    pthread_mutex_unlock(&fs->lock); return result;
}

int fk_fs_rmdir(struct fk_fs *fs, const char *path)
{
    if (!fs) return -EINVAL;
    pthread_mutex_lock(&fs->lock);
    int result=impl_rmdir(fs,path);
    pthread_mutex_unlock(&fs->lock); return result;
}

int fk_fs_rename(struct fk_fs *fs, const char *from, const char *to, unsigned int flags)
{
    if (!fs) return -EINVAL;
    pthread_mutex_lock(&fs->lock);
    int result=impl_rename(fs,from,to,flags);
    pthread_mutex_unlock(&fs->lock); return result;
}

int fk_fs_truncate(struct fk_fs *fs, const char *path, off_t size, struct fk_handle *h)
{
    if (!fs) return -EINVAL;
    pthread_mutex_lock(&fs->lock);
    int result=impl_truncate(fs,path,size,h);
    pthread_mutex_unlock(&fs->lock); return result;
}

int fk_fs_list(struct fk_fs *fs, const char *path, size_t offset, fk_directory_emit emit, void *context)
{
    if (!fs) return -EINVAL;
    pthread_mutex_lock(&fs->lock);
    int result=impl_list(fs,path,offset,emit,context);
    pthread_mutex_unlock(&fs->lock); return result;
}

ssize_t fk_fs_read(struct fk_handle *h, void *data, size_t size, off_t offset)
{
    if (!h) return -EINVAL;
    pthread_mutex_lock(&h->fs->lock);
    ssize_t result=impl_read(h,data,size,offset);
    pthread_mutex_unlock(&h->fs->lock); return result;
}

ssize_t fk_fs_write(struct fk_handle *h, const void *data, size_t size, off_t offset)
{
    if (!h) return -EINVAL;
    pthread_mutex_lock(&h->fs->lock);
    ssize_t result=impl_write(h,data,size,offset);
    pthread_mutex_unlock(&h->fs->lock); return result;
}

int fk_fs_sync(struct fk_handle *h, int datasync)
{
    if (!h) return -EINVAL;
    pthread_mutex_lock(&h->fs->lock);
    int result=impl_sync(h,datasync);
    pthread_mutex_unlock(&h->fs->lock); return result;
}

void fk_fs_release(struct fk_handle *h)
{
    if (!h) return;
    struct fk_fs *owner=h->fs;
    pthread_mutex_lock(&owner->lock); impl_release(h); pthread_mutex_unlock(&owner->lock);
}

int fk_fs_handle_stat(struct fk_handle *h, struct stat *st)
{
    if (!h || !st) return -EINVAL;
    pthread_mutex_lock(&h->fs->lock);
    int result=fstat(h->node ? h->node->fd : h->directory_fd,st)<0 ? -errno : 0;
    if (!result && h->node) {
        st->st_mode=S_IFREG | (mode_t)h->node->header.mode;
        if (!h->fs->writable) st->st_mode &= ~(mode_t)0222;
        st->st_size=(off_t)h->node->header.size;
        st->st_mtim.tv_sec=(time_t)h->node->header.mtime_sec;
        st->st_mtim.tv_nsec=(long)h->node->header.mtime_nsec;
    }
    if (!result && !h->fs->writable) st->st_mode &= ~(mode_t)0222;
    pthread_mutex_unlock(&h->fs->lock); return result;
}
int fk_fs_handle_chmod(struct fk_handle *h, mode_t mode)
{
    if (!h) return -EINVAL;
    pthread_mutex_lock(&h->fs->lock);
    int result=h->fs->writable ? 0 : -EROFS;
    if (!result && h->node) {
        struct fk_header next=h->node->header; next.mode=(uint32_t)mode&0777u;
        result=fk_snapshot_update(h->node,&next,NULL,0,0);
    } else if (!result && (fchmod(h->directory_fd,mode&0777)<0 || fsync(h->directory_fd)<0)) result=-errno;
    pthread_mutex_unlock(&h->fs->lock); return result;
}
int fk_fs_handle_utimens(struct fk_handle *h, const struct timespec times[2])
{
    if (!h || !times) return -EINVAL;
    for (size_t i=0;i<2;++i)
        if (times[i].tv_nsec!=UTIME_NOW && times[i].tv_nsec!=UTIME_OMIT &&
            (times[i].tv_nsec<0 || times[i].tv_nsec>=1000000000)) return -EINVAL;
    pthread_mutex_lock(&h->fs->lock);
    int result=h->fs->writable ? 0 : -EROFS;
    if (!h->node) {
        if (!result && (futimens(h->directory_fd,times)<0 || fsync(h->directory_fd)<0)) result=-errno;
        pthread_mutex_unlock(&h->fs->lock); return result;
    }
    if (!result && h->node->failed) result=-EIO;
    struct fk_header next=h->node->header;
    if (times[1].tv_nsec==UTIME_NOW) stamp(&next);
    else if (times[1].tv_nsec!=UTIME_OMIT) {
        next.mtime_sec=(int64_t)times[1].tv_sec; next.mtime_nsec=(uint32_t)times[1].tv_nsec;
    }
    if (!result && times[1].tv_nsec!=UTIME_OMIT) result=fk_snapshot_update(h->node,&next,NULL,0,0);
    pthread_mutex_unlock(&h->fs->lock); return result;
}

int fk_fs_opendir(struct fk_fs *fs, const char *path, struct fk_handle **out)
{
    if (!fs || !out) return -EINVAL;
    *out=NULL;
    pthread_mutex_lock(&fs->lock);
    int fd=fk_backing_directory(&fs->backing,path), result=fd<0 ? fd : 0;
    if (!result) {
        struct fk_handle *h=calloc(1,sizeof(*h));
        if (!h) { close(fd); result=-ENOMEM; }
        else { h->fs=fs; h->directory_fd=fd; *out=h; }
    }
    pthread_mutex_unlock(&fs->lock); return result;
}
int fk_fs_list_handle(struct fk_handle *h, size_t offset, fk_directory_emit emit, void *context)
{
    if (!h) return -EINVAL;
    pthread_mutex_lock(&h->fs->lock);
    int result=h->node ? -ENOTDIR : fk_backing_list_open(h->directory_fd,offset,emit,context);
    pthread_mutex_unlock(&h->fs->lock); return result;
}
