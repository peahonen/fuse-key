#ifndef FK_SNAPSHOT_H
#define FK_SNAPSHOT_H
#include "fuse_key/crypto.h"
#include <sys/types.h>
struct fk_node {
    int fd;
    int parent_fd;
    char name[256];
    dev_t dev; ino_t ino;
    struct fk_header header;
    unsigned char fek[32];
    uint64_t data_offset, end;
    unsigned char *pending_append;
    uint64_t pending_append_offset;
    size_t pending_append_size;
    size_t refs;
    int failed;
    struct fk_node *next;
};
int fk_snapshot_write_exact(int fd, const void *data, size_t size, uint64_t offset);
int fk_snapshot_read_exact(int fd, void *data, size_t size, uint64_t offset);
int fk_snapshot_staging_file(int parent, char name[33]);
int fk_snapshot_read_block(struct fk_node *node, uint64_t index, unsigned char *plain);
int fk_snapshot_update(struct fk_node *node, struct fk_header *next, const void *data,
                       size_t size, uint64_t offset, int power_loss_protection);
int fk_snapshot_load_node(const struct fk_key *key, int fd, struct fk_node *node);
int fk_snapshot_recover(int backing_fd);
#endif
