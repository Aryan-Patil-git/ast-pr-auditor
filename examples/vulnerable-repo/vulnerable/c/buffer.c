/* Deliberately vulnerable C code used by the ast-auditor demo (C001-C005). */
#include <pthread.h>
#include <sqlite3.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

void greet_user(const char *name) {
    char buffer[32];
    strcpy(buffer, name); /* C001 */
    strcat(buffer, "!");  /* C001 */
    printf("%s\n", buffer);
}

void report_user(const char *name) {
    char message[64];
    sprintf(message, "User: %s", name); /* C001 */
    puts(message);
}

void read_name(void) {
    char name[64];
    gets(name); /* C001 (critical) */
    puts(name);
}

int run_backup(const char *directory) {
    char command[256];
    int rc;
    FILE *pipe;
    snprintf(command, sizeof command, "tar -cf /tmp/backup.tar %s", directory);
    rc = system(command); /* C002 */
    pipe = popen(command, "r"); /* C002 */
    if (pipe != NULL) {
        pclose(pipe);
    }
    return rc;
}

void cache_settings(void) {
    char *settings = malloc(256); /* C003: never freed, returned or stored */
    if (settings == NULL) {
        return;
    }
    snprintf(settings, 256, "%s", "defaults");
    printf("settings: %s\n", settings);
}

int find_user_db(sqlite3 *db, const char *name, char **result) {
    char query[256];
    snprintf(query, sizeof query, "SELECT id FROM users WHERE name = '%s'", name);
    return sqlite3_exec(db, query, NULL, NULL, result); /* C005 */
}

static pthread_mutex_t cache_lock = PTHREAD_MUTEX_INITIALIZER;
static int cache_value = 0;

void cache_update(int value) {
    pthread_mutex_lock(&cache_lock); /* C004: no matching unlock */
    cache_value = value;
}

int cache_read(void) {
    int value;
    pthread_mutex_lock(&cache_lock);
    value = cache_value;
    pthread_mutex_unlock(&cache_lock);
    return value;
}
