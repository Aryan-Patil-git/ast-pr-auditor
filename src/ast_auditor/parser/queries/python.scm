; Python tree-sitter queries for ast-pr-auditor.
; Capture names are consumed by ast_auditor.parser.treesitter.

; ---- Definitions ----------------------------------------------------------
(function_definition
  name: (identifier) @_name) @function.def

(class_definition
  name: (identifier) @_name) @type.def

; ---- Every call expression (call graph + rule analysis) --------------------
(call) @call.expr

; ---- Process execution / shell invocations --------------------------------
(call
  function: (attribute
    object: (identifier) @_obj
    attribute: (identifier) @_attr)
  (#match? @_obj "^(subprocess|os|pty|commands|asyncio)$")
  (#match? @_attr "^(run|call|check_call|check_output|Popen|getoutput|getstatusoutput|system|popen|execl|execle|execlp|execlpe|execv|execve|execvp|execvpe|spawnl|spawnle|spawnlp|spawnlpe|spawnv|spawnve|spawnvp|spawnvpe|posix_spawn|posix_spawnp|create_subprocess_shell|create_subprocess_exec)$")) @subprocess.call

; Helpers imported directly into scope (e.g. `from os import system`, `from subprocess import run`).
(call
  function: (identifier) @_fn
  (#match? @_fn "^(run|call|check_call|check_output|Popen|getoutput|getstatusoutput|system|popen)$")) @subprocess.call

; ---- SQL execution calls ---------------------------------------------------
(call
  function: (attribute
    attribute: (identifier) @_method)
  (#match? @_method "^(execute|executemany|executescript|raw|raw_query)$")) @sql.call

; ---- Lock operations -------------------------------------------------------
(call
  function: (attribute
    attribute: (identifier) @_method)
  (#eq? @_method "acquire")) @lock.acquire

(call
  function: (attribute
    attribute: (identifier) @_method)
  (#match? @_method "^(release|unlock)$")) @lock.release
