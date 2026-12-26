// Deliberately vulnerable C++ code used by the ast-auditor demo (C001, C003, C004, C005).
#include <cstdio>
#include <cstring>
#include <mutex>
#include <string>

#include <mysql/mysql.h>

class SessionStore {
public:
    explicit SessionStore(int capacity) : capacity_(capacity) {}

    void copy_label(const char *label) {
        char buffer[32];
        std::strcpy(buffer, label); // C001
        std::puts(buffer);
    }

    void touch() {
        mutex_.lock(); // C004: no matching unlock
        ++touches_;
    }

    void rebuild() {
        int *slots = new int[capacity_]; // C003: never deleted
        for (int i = 0; i < capacity_; ++i) {
            slots[i] = 0;
        }
    }

    void find_user(MYSQL *connection, const std::string &name) {
        std::string query = "SELECT id FROM users WHERE name = '" + name + "'";
        mysql_query(connection, query.c_str()); // C005
    }

    void find_user_safe(MYSQL *connection) {
        mysql_query(connection, "SELECT 1"); // safe
    }

private:
    std::mutex mutex_;
    int capacity_;
    int touches_ = 0;
};
