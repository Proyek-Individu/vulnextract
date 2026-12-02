# AST statement mapping

Mappings use tree-sitter grammar node names. Parsers are tree-sitter Go 0.25.0,
Python 0.25.x, JavaScript 0.25.0, TypeScript 0.23.x, and PHP 0.24.1.

| Language | AST node(s) | `statement_type` | Compound | Cyclomatic |
|---|---|---|---:|---:|
| Go | `expression_statement` | `call_expr` | no | 0 |
| Go | `if_statement` | `if` | yes | 1 |
| Go | `for_statement` | `for` | yes | 1 |
| Go | `expression_switch_statement`, `type_switch_statement`, `select_statement` | `switch` | yes | 0 |
| Go | `expression_case`, `default_case`, `type_case` | `switch_case` | yes | 1 |
| Go | `go_statement` | `go_routine` | no | 0 |
| Go | `receive_statement` | `receive` | no | 0 |
| Python | `expression_statement` | `expr_stmt` (refined to assign/call/throw) | no | 0 |
| Python | `if_statement`, `for_statement`, `while_statement` | `if`, `for`, `while` | yes | 1 |
| Python | `try_statement`, `except_clause` | `try_catch`, `catch` | yes | 0, 1 |
| Python | `decorated_definition` | `decorated_def` | yes | 0 |
| Python | `future_import_statement` | `import` | no | 0 |
| JavaScript/TypeScript | `expression_statement` | `expr_stmt` (refined to assign/call) | no | 0 |
| JavaScript/TypeScript | `if_statement`, loops | `if`, `for`, `while`, `do_while` | yes | 1 |
| JavaScript/TypeScript | `switch_statement`, `switch_case`, `switch_default` | `switch`, `switch_case` | yes | 0, 1 |
| JavaScript/TypeScript | `try_statement`, `catch_clause` | `try_catch`, `catch` | yes | 0, 1 |
| PHP | `expression_statement` | `expr_stmt` (refined to assign/call/throw) | no | 0 |
| PHP | `if_statement`, `else_if_clause`, loops | `if`, `for`, `while`, `do_while` | yes | 1 |
| PHP | `switch_statement`, `case_statement`, `default_statement` | `switch`, `switch_case` | yes | 0, 1 |
| PHP | `try_statement`, `catch_clause` | `try_catch`, `catch` | yes | 0, 1 |
| PHP | `global_declaration`, `unset_statement`, `echo_statement` | `global_decl`, `unset`, `echo` | no | 0 |

`label`, `export`, `goto`, `defer`, `send`, `fallthrough`, and `receive` are
leaf statement types (cyclomatic 0). `catch` is compound/cyclomatic 1;
`try_catch` and `switch` are compound/cyclomatic 0. This table describes the
current AST adapter and does not imply complete recovery from truncated diff hunks.
