/* Clean C reference implementation: bounded copies, balanced locking, no leaks. */
#include <pthread.h>
#include <sqlite3.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

void greet_user(const char *name) {
    char buffer[32];
    snprintf(buffer, sizeof buffer, "Hello, %s!", name);
    puts(buffer);
}

void read_name(void) {
    char name[64];
    if (fgets(name, sizeof name, stdin) != NULL) {
        name[strcspn(name, "\n")] = '\0';
        puts(name);
    }
}

void cache_settings(void) {
    char settings[256];
    snprintf(settings, sizeof settings, "%s", "defaults");
    printf("settings: %s\n", settings);
}

int find_user_db(sqlite3 *db, const char *name, char **result) {
    sqlite3_stmt *statement = NULL;
    int rc = sqlite3_prepare_v2(db, "SELECT id FROM users WHERE name = ?1", -1, &statement, NULL);
    if (rc != SQLITE_OK) {
        return rc;
    }
    sqlite3_bind_text(statement, 1, name, -1, SQLITE_TRANSIENT);
    rc = sqlite3_step(statement);
    if (rc == SQLITE_ROW) {
        const unsigned char *text = sqlite3_column_text(statement, 0);
        *result = text != NULL ? strdup((const char *)text) : NULL;
    }
    sqlite3_finalize(statement);
    return rc;
}

static pthread_mutex_t cache_lock = PTHREAD_MUTEX_INITIALIZER;
static int cache_value = 0;

void cache_update(int value) {
    pthread_mutex_lock(&cache_lock);
    cache_value = value;
    pthread_mutex_unlock(&cache_lock);
}

int cache_read(void) {
    int value;
    pthread_mutex_lock(&cache_lock);
    value = cache_value;
    pthread_mutex_unlock(&cache_lock);
    return value;
}
