#include "fuse_key/config.h"
#include <errno.h>
#include <string.h>
int fk_config_parse(int argc, char **argv, struct fk_config *c)
{
    int mode = 0;
    if (!c || !argv || argc < 1) return -EINVAL;
    memset(c, 0, sizeof(*c));
    for (int i = 1; i < argc; ++i) {
        const char *arg = argv[i];
        if (!arg || !*arg) return -EINVAL;
        if (!strcmp(arg, "-f")) { c->foreground = 1; continue; }
        if (!strcmp(arg,"--power-loss-protection")) { c->power_loss_protection=1; continue; }
        if (arg[0] != '-') {
            if (c->mount) return -EINVAL;
            c->mount = arg; continue;
        }
        if (i + 1 >= argc || !argv[i + 1] || !*argv[i + 1]) return -EINVAL;
        const char *value = argv[++i];
        if (!strcmp(arg, "--backing")) {
            if (c->backing) return -EINVAL;
            c->backing = value;
        } else if (!strcmp(arg, "--mode")) {
            if (mode++) return -EINVAL;
            if (!strcmp(value, "write")) c->writable = 1;
            else if (strcmp(value, "read")) return -EINVAL;
        } else if (!strcmp(arg, "--public-key")) {
            if (c->public_count == FK_MAX_KEYS) return -E2BIG;
            c->public_keys[c->public_count++] = value;
        } else if (!strcmp(arg, "--private-key")) {
            if (c->private_key) return -EINVAL;
            c->private_key = value;
        } else return -EINVAL;
    }
    if (!c->backing || !c->mount || !mode) return -EINVAL;
    if (c->writable ? !c->public_count : (!c->private_key || c->public_count ||
                                          c->power_loss_protection)) return -EINVAL;
    return 0;
}
