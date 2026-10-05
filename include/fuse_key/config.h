#ifndef FK_CONFIG_H
#define FK_CONFIG_H
#include <stddef.h>
#define FK_MAX_KEYS 16
struct fk_config {
    const char *backing;
    const char *mount;
    const char *public_keys[FK_MAX_KEYS];
    size_t public_count;
    const char *private_key;
    int writable;
    int foreground;
    /* Opt in to per-file undo journaling; disabled by default. */
    int power_loss_protection;
};
/* Strict positional mountpoint and long options; argv strings stay owned by caller. */
int fk_config_parse(int argc, char **argv, struct fk_config *config);
#endif
