; C++ tree-sitter queries for ast-pr-auditor (extends the C rules with C++ nodes).

; ---- Definitions ----------------------------------------------------------
(function_definition) @function.def

(class_specifier
  name: (type_identifier) @_name) @type.def

(struct_specifier
  name: (type_identifier) @_name) @type.def

(enum_specifier
  name: (type_identifier) @_name) @type.def

(union_specifier
  name: (type_identifier) @_name) @type.def

; ---- Every call expression (call graph + rule analysis) --------------------
(call_expression) @call.expr

; ---- Heap allocations ------------------------------------------------------
(call_expression
  function: (identifier) @_fn
  (#match? @_fn "^(malloc|calloc|realloc|aligned_alloc|valloc|strdup|strndup|_strdup)$")) @alloc.def

(new_expression) @alloc.def

; ---- Deallocations ---------------------------------------------------------
(delete_expression) @dealloc.def

(call_expression
  function: (identifier) @_fn
  (#eq? @_fn "free")) @dealloc.def

; ---- Locks -----------------------------------------------------------------
(call_expression
  function: (identifier) @_fn
  (#match? @_fn "^(pthread_mutex_lock|pthread_rwlock_wrlock|pthread_rwlock_rdlock|pthread_spin_lock|mtx_lock|EnterCriticalSection|AcquireSRWLockExclusive|AcquireSRWLockShared)$")) @lock.acquire

(call_expression
  function: (identifier) @_fn
  (#match? @_fn "^(pthread_mutex_unlock|pthread_rwlock_unlock|pthread_spin_unlock|mtx_unlock|LeaveCriticalSection|ReleaseSRWLockExclusive|ReleaseSRWLockShared)$")) @lock.release

(call_expression
  function: (field_expression
    field: (field_identifier) @_method)
  (#eq? @_method "lock")) @lock.acquire

(call_expression
  function: (field_expression
    field: (field_identifier) @_method)
  (#eq? @_method "unlock")) @lock.release

; ---- Process execution -----------------------------------------------------
(call_expression
  function: (identifier) @_fn
  (#match? @_fn "^(system|popen|_popen|_wsystem|execl|execle|execlp|execlpe|execv|execve|execvp|execvpe)$")) @subprocess.call

(call_expression
  function: (qualified_identifier
    name: (identifier) @_fn)
  (#match? @_fn "^(system|popen|_popen|_wsystem|execl|execle|execlp|execlpe|execv|execve|execvp|execvpe)$")) @subprocess.call

; ---- SQL execution ---------------------------------------------------------
(call_expression
  function: (identifier) @_fn
  (#match? @_fn "^(mysql_query|mysql_real_query|PQexec|PQexecParams|PQexecPrepared|sqlite3_exec|sqlite3_prepare|sqlite3_prepare_v2|SQLExecDirectA|SQLExecDirectW|PQprepare)$")) @sql.call

(call_expression
  function: (qualified_identifier
    name: (identifier) @_fn)
  (#match? @_fn "^(mysql_query|mysql_real_query|PQexec|PQexecParams|PQexecPrepared|sqlite3_exec|sqlite3_prepare|sqlite3_prepare_v2|SQLExecDirectA|SQLExecDirectW|PQprepare)$")) @sql.call
