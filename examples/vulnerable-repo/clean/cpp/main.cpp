// Unchanged caller file for the C++ demo: main() drives SessionStore.
// It is identical in both demo commits, so the index reports main as a caller.
#include <mysql/mysql.h>

#include <string>

class SessionStore {
public:
    explicit SessionStore(int capacity);
    void copy_label(const char *label);
    void touch();
    void rebuild();
    void find_user(MYSQL *connection, const std::string &name);
};

int main() {
    SessionStore store(16);
    store.copy_label("demo");
    store.touch();
    store.rebuild();
    MYSQL *connection = nullptr;
    store.find_user(connection, "alice");
    return 0;
}
