; Rust tree-sitter queries for ast-pr-auditor.

; ---- Definitions ----------------------------------------------------------
(function_item) @function.def

(struct_item
  name: (type_identifier) @_name) @type.def

(enum_item
  name: (type_identifier) @_name) @type.def

(union_item
  name: (type_identifier) @_name) @type.def

(trait_item
  name: (type_identifier) @_name) @type.def

(impl_item) @type.def

; ---- Every call expression (call graph + rule analysis) --------------------
(call_expression) @call.expr

; ---- Unsafe code -----------------------------------------------------------
(unsafe_block) @unsafe.def

(function_item
  (function_modifiers) @_mods
  (#match? @_mods "unsafe")) @unsafe.def

; ---- Lock operations (captured for the context index; Rust guards are RAII) -
(call_expression
  function: (field_expression
    field: (field_identifier) @_method)
  (#eq? @_method "lock")) @lock.acquire

(call_expression
  function: (field_expression
    field: (field_identifier) @_method)
  (#eq? @_method "unlock")) @lock.release

; ---- Process execution: std::process::Command::new / Command::new ----------
(call_expression
  function: (scoped_identifier
    path: (identifier) @_p
    name: (identifier) @_n)
  (#eq? @_p "Command")
  (#eq? @_n "new")) @subprocess.call

(call_expression
  function: (scoped_identifier
    path: (scoped_identifier
      path: (scoped_identifier
        path: (identifier) @_a
        name: (identifier) @_b)
      name: (identifier) @_c)
    name: (identifier) @_n)
  (#eq? @_a "std")
  (#eq? @_b "process")
  (#eq? @_c "Command")
  (#eq? @_n "new")) @subprocess.call

; ---- SQL execution ---------------------------------------------------------
(call_expression
  function: (scoped_identifier
    name: (identifier) @_n)
  (#match? @_n "^(query|query_as|query_scalar|query_with|execute|prepare|raw_sql|sql_query)$")) @sql.call

(call_expression
  function: (field_expression
    field: (field_identifier) @_n)
  (#match? @_n "^(execute|execute_batch|query_row|prepare|query)$")) @sql.call
