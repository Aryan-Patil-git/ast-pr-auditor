/* Unchanged caller file: main() calls the C API implemented in buffer.c.
 * It is identical in both demo commits and shows up as a "caller" in the index.
 */
#include <sqlite3.h>
#include <stdio.h>
#include <stdlib.h>

void greet_user(const char *name);
void read_name(void);
void cache_settings(void);
int find_user_db(sqlite3 *db, const char *name, char **result);
void cache_update(int value);
int cache_read(void);

int main(int argc, char **argv) {
    const char *name = argc > 1 ? argv[1] : "world";
    char *found = NULL;
    sqlite3 *db = NULL;

    greet_user(name);
    cache_update(7);
    printf("cached value: %d\n", cache_read());
    cache_settings();

    if (sqlite3_open(":memory:", &db) == SQLITE_OK) {
        find_user_db(db, name, &found);
        if (found != NULL) {
            puts(found);
            free(found);
        }
        sqlite3_close(db);
    }
    if (argc > 2) {
        read_name();
    }
    return 0;
}
