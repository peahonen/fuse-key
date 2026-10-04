#include "fuse_key/decrypt.h"
#include "snapshot.h"
#include <openssl/rand.h>
#include <errno.h>
#include <fcntl.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static int create_temporary(int directory, char name[64])
{
    for (int attempt=0;attempt<10;++attempt) {
        unsigned char random[16];
        if (RAND_bytes(random,sizeof(random))!=1) return -EIO;
        const char hex[]="0123456789abcdef";
        memcpy(name,".fk-decrypt-",12);
        for (size_t i=0;i<sizeof(random);++i) {
            name[12+2*i]=hex[random[i]>>4];
            name[13+2*i]=hex[random[i]&15u];
        }
        name[44]=0;
        int fd=openat(directory,name,O_CREAT|O_EXCL|O_WRONLY|O_CLOEXEC,0600);
        if (fd>=0) return fd;
        if (errno!=EEXIST) return -errno;
    }
    return -EEXIST;
}

static int same_source(const struct stat *before, const struct stat *after)
{
    return before->st_dev==after->st_dev && before->st_ino==after->st_ino &&
           before->st_size==after->st_size && before->st_nlink==after->st_nlink &&
           before->st_mtim.tv_sec==after->st_mtim.tv_sec &&
           before->st_mtim.tv_nsec==after->st_mtim.tv_nsec &&
           before->st_ctim.tv_sec==after->st_ctim.tv_sec &&
           before->st_ctim.tv_nsec==after->st_ctim.tv_nsec;
}

int fk_decrypt_file(const struct fk_key *key, const char *path)
{
    if (!key || !path) return -EINVAL;
    char *copy=strdup(path);
    if (!copy) return -ENOMEM;
    char *slash=strrchr(copy,'/'), *name=slash ? slash+1 : copy;
    size_t length=strlen(name);
    if (length<=4 || strcmp(name+length-4,".enc")) { free(copy); return -EINVAL; }
    char *output=strdup(name);
    if (!output) { free(copy); return -ENOMEM; }
    output[length-4]=0;
    const char *parent=".";
    if (slash) { *slash=0; parent=slash==copy ? "/" : copy; }
    int directory=open(parent,O_RDONLY|O_DIRECTORY|O_CLOEXEC);
    if (directory<0) { int error=-errno; free(output); free(copy); return error; }
    struct fk_node node={.fd=-1};
    int fd=-1, result=0, temporary_exists=0;
    char temporary[64];
    unsigned char plain[FK_BLOCK_SIZE];
    struct stat source, current;
    node.fd=openat(directory,name,O_RDONLY|O_NOFOLLOW|O_NONBLOCK|O_CLOEXEC);
    if (node.fd<0) { result=-errno; goto done; }
    if (fstat(node.fd,&source)<0) { result=-errno; goto done; }
    if (!S_ISREG(source.st_mode) || source.st_nlink!=1) { result=-EPERM; goto done; }
    result=fk_snapshot_load_node(key,node.fd,&node);
    if (result) goto done;
    /* Detect collisions before decrypting; linkat below also closes the creation race. */
    if (fstatat(directory,output,&current,AT_SYMLINK_NOFOLLOW)==0) { result=-EEXIST; goto done; }
    if (errno!=ENOENT) { result=-errno; goto done; }
    fd=create_temporary(directory,temporary);
    if (fd<0) { result=fd; goto done; }
    temporary_exists=1;
    for (uint64_t i=0;i<fk_block_count(node.header.size);++i) {
        result=fk_snapshot_read_block(&node,i,plain);
        if (!result) result=fk_snapshot_write_exact(fd,plain,fk_block_length(node.header.size,i),i*FK_BLOCK_SIZE);
        if (result) goto done;
    }
    struct timespec times[2]={{.tv_nsec=UTIME_OMIT},
        {.tv_sec=(time_t)node.header.mtime_sec,.tv_nsec=(long)node.header.mtime_nsec}};
    if ((int64_t)times[1].tv_sec!=node.header.mtime_sec) { result=-EOVERFLOW; goto done; }
    if (fchmod(fd,(mode_t)node.header.mode)<0 || futimens(fd,times)<0 || fsync(fd)<0) {
        result=-errno; goto done;
    }
    if (close(fd)<0) { fd=-1; result=-errno; goto done; }
    fd=-1;
    if (fstatat(directory,name,&current,AT_SYMLINK_NOFOLLOW)<0) { result=-errno; goto done; }
    if (!same_source(&source,&current)) { result=-ESTALE; goto done; }
    /* Publish without replacement only after all blocks authenticated and output synced. */
    if (linkat(directory,temporary,directory,output,0)<0) { result=-errno; goto done; }
    if (unlinkat(directory,temporary,0)<0) { result=-errno; goto done; }
    temporary_exists=0;
    if (fsync(directory)<0) { result=-errno; goto done; }
    /* Once output is durable, removing the source cannot lose the only complete copy. */
    if (unlinkat(directory,name,0)<0 || fsync(directory)<0) result=-errno;
done:
    OPENSSL_cleanse(plain,sizeof(plain));
    OPENSSL_cleanse(node.fek,sizeof(node.fek));
    if (fd>=0) close(fd);
    if (temporary_exists) (void)unlinkat(directory,temporary,0);
    if (node.fd>=0) close(node.fd);
    close(directory); free(output); free(copy);
    return result;
}
