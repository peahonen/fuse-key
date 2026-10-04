/*
 * Exercise the original fixed-directory model: exact lookup, stable pagination cookies,
 * and callback/error contracts.
 */
#include "fuse_key/directory.h"

#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define CHECK(condition) do { \
    if (!(condition)) { \
        fprintf(stderr, "%s:%d: failed: %s\n", __FILE__, __LINE__, #condition); \
        exit(EXIT_FAILURE); \
    } \
} while (0)

struct listing {
    const char *names[3];
    size_t cookies[3];
    size_t count;
    size_t capacity;
    size_t calls;
};

/*
 * Track callback attempts separately from accepted names to detect behavior when the
 * buffer fills.
 */
static int collect(void *context, const char *name, size_t next_offset)
{
    struct listing *listing = context;

    ++listing->calls;
    if (listing->count == listing->capacity) {
        return 1;
    }
    CHECK(listing->count < 3u);
    listing->names[listing->count] = name;
    listing->cookies[listing->count] = next_offset;
    ++listing->count;
    return 0;
}

static void test_lookup(void)
{
    struct fk_directory_info info = {0u, 0u};
    const char *const missing[] = {
        "", "fake", "/missing", "/fake/child", "/fake-other", "/FAKE"
    };

    /* Only root and /fake exist, with the planned read-only permissions and link counts. */
    CHECK(fk_directory_lookup("/", &info) == 0);
    CHECK(info.permissions == 0555u && info.link_count == 3u);
    CHECK(fk_directory_lookup("/fake", &info) == 0);
    CHECK(info.permissions == 0555u && info.link_count == 2u);
    /* Near matches and invalid names must return ENOENT without modifying caller output. */
    for (size_t i = 0; i < sizeof(missing) / sizeof(missing[0]); ++i) {
        info.permissions = 123u;
        info.link_count = 456u;
        CHECK(fk_directory_lookup(missing[i], &info) == -ENOENT);
        CHECK(info.permissions == 123u && info.link_count == 456u);
    }
    /* Null arguments are API errors, distinct from nonexistent paths. */
    CHECK(fk_directory_lookup(NULL, &info) == -EINVAL);
    CHECK(fk_directory_lookup("/", NULL) == -EINVAL);
}

static void test_listings_and_pagination(void)
{
    const char *const paths[] = {"/", "/fake"};
    const char *const expected[] = {".", "..", "fake"};

    /* Compare a complete listing with one-entry pages for both directories. */
    for (size_t p = 0; p < 2u; ++p) {
        size_t count = p == 0u ? 3u : 2u;
        size_t offset = 0u;
        struct listing full = {.capacity = 3u};
        CHECK(fk_directory_list(paths[p], 0u, collect, &full) == 0);
        CHECK(full.count == count && full.calls == count);
        /*
         * Each cookie must resume at the next name; a full page may cause one rejected
         * callback.
         */
        for (size_t i = 0; i < count; ++i) {
            struct listing page = {.capacity = 1u};
            CHECK(strcmp(full.names[i], expected[i]) == 0);
            CHECK(full.cookies[i] == i + 1u);
            CHECK(fk_directory_list(paths[p], offset, collect, &page) == 0);
            CHECK(page.count == 1u);
            CHECK(page.calls == (i + 1u < count ? 2u : 1u));
            CHECK(strcmp(page.names[0], expected[i]) == 0);
            CHECK(page.cookies[0] == i + 1u);
            offset = page.cookies[0];
        }
        /* End-of-list and oversized offsets emit nothing and never call the collector. */
        struct listing end = {.capacity = 3u};
        CHECK(fk_directory_list(paths[p], offset, collect, &end) == 0);
        CHECK(end.count == 0u && end.calls == 0u);
        CHECK(fk_directory_list(paths[p], SIZE_MAX, collect, &end) == 0);
        CHECK(end.count == 0u && end.calls == 0u);
    }
}

static void test_errors_and_full_buffer(void)
{
    /* A zero-capacity buffer stops after one callback without becoming a listing error. */
    struct listing listing = {.capacity = 0u};

    CHECK(fk_directory_list("/", 0u, collect, &listing) == 0);
    CHECK(listing.count == 0u && listing.calls == 1u);
    /* Invalid paths and null arguments fail before any callback, even with a large offset. */
    listing.calls = 0u;
    CHECK(fk_directory_list("/unknown", 0u, collect, &listing) == -ENOENT);
    CHECK(fk_directory_list("/fake/child", SIZE_MAX, collect, &listing) == -ENOENT);
    CHECK(fk_directory_list(NULL, 0u, collect, &listing) == -EINVAL);
    CHECK(fk_directory_list("/", 0u, NULL, &listing) == -EINVAL);
    CHECK(listing.calls == 0u);
    /*
     * Reuse the collector with capacity restored to confirm earlier errors did not corrupt
     * listing state.
     */
    listing.capacity = 3u;
    CHECK(fk_directory_list("/", 0u, collect, &listing) == 0);
    CHECK(listing.count == 3u && strcmp(listing.names[0], ".") == 0);
}

int main(void)
{
    /*
     * Run lookup, pagination, and error scenarios separately to identify which contract
     * fails.
     */
    test_lookup();
    test_listings_and_pagination();
    test_errors_and_full_buffer();
    puts("All directory tests passed.");
    return EXIT_SUCCESS;
}
