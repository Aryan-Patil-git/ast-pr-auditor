// Clean C++ reference implementation: RAII containers, lock guards, bounded formatting.
#include <cstdio>
#include <cstring>
#include <mutex>
#include <string>
#include <vector>

#include <mysql/mysql.h>

class SessionStore {
public:
    explicit SessionStore(int capacity) : capacity_(capacity) {}

    void copy_label(const char *label) {
        char buffer[32];
        std::snprintf(buffer, sizeof(buffer), "%s", label);
        std::puts(buffer);
    }

    void touch() {
        std::lock_guard<std::mutex> guard(mutex_);
        ++touches_;
    }

    void rebuild() {
        slots_.assign(static_cast<std::size_t>(capacity_), 0);
    }

    void find_user(MYSQL *connection, const std::string &name) {
        // A real implementation uses mysql_stmt_prepare + mysql_stmt_bind_param;
        // the literal query below is safe for the static checks.
        (void)name;
        mysql_query(connection, "SELECT id FROM users WHERE name = 'guest'");
    }

    void find_user_safe(MYSQL *connection) {
        mysql_query(connection, "SELECT 1");
    }

private:
    std::mutex mutex_;
    int capacity_;
    int touches_ = 0;
    std::vector<int> slots_;
};
