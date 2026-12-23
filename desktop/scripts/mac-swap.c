// The caller stages a verified bundle in a private sibling directory.
// No service, privileges or external path arguments. Both directories change
// names together on APFS, or the existing installation stays in place.
#include <stdio.h>
#include <unistd.h>
#include <string.h>
#include <sys/stat.h>

static int matches(const char *name, const char *expected, dev_t device) {
    struct stat info;
    char id[32];
    if (lstat(name, &info) || !S_ISDIR(info.st_mode) || info.st_dev != device) return 0;
    snprintf(id, sizeof id, "%llu", (unsigned long long)info.st_ino);
    return strcmp(expected, id) == 0;
}

int main(int argc, char **argv) {
    struct stat dir;
    if (argc != 3 || !getuid() || getuid() != geteuid() || stat(".", &dir) ||
        dir.st_uid != getuid() || (dir.st_mode & 0777) != 0700 ||
        !matches("../Barium.app", argv[1], dir.st_dev) ||
        !matches("Barium.app", argv[2], dir.st_dev)) return 1;
    return renamex_np("../Barium.app", "Barium.app", RENAME_SWAP) ? 1 : 0;
}
