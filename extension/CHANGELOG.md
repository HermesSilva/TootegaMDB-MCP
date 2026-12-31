# Changelog

## 1.0.16

- One connections file per user, shared by VS Code, the editors derived from it and every agent
  (`%APPDATA%\TootegaMDB` on Windows, `~/.config/tootega-mdb` on Linux). Before, each editor had its own, and an
  agent saw only the ones of the editor that registered the server last. Yours are brought in, with their
  passwords, when each editor opens; the old files are left where they are.
- Saving the connections screen keeps what another editor added while it was open.
- On Windows, accents in the arguments of `tmdb` (`tmdb call`, `--config`) no longer depend on the code page.

## 1.0.12

- Licensed under the MIT license; the `LICENSE` file ships with the extension.

## 1.0.11

- Version numbers are now `1.0.<build>` everywhere: the extension shows the same number as
  `tmdb version` and the `.vsix` file (before, the extension stayed at 1.0.0).

- MariaDB is now its own database type in the connections screen (own tab, `"type": "mariadb"`,
  `mariadb://` URLs). It uses the same native driver as MySQL; `list_connections` reports
  `mariadb` so the agent writes MariaDB SQL. Existing `mysql` connections keep working.

## 1.0.0

First version.

- Native C core, statically linked, for Windows x64 and Linux x64 — no dependencies.
- Own implementation of four wire protocols: PostgreSQL (v3), MySQL / MariaDB, SQL Server (TDS 7.4)
  and Oracle (TNS / TTC).
- Authentication: SCRAM-SHA-256 and MD5 (PostgreSQL), `caching_sha2_password` with RSA and
  `mysql_native_password` (MySQL), SQL login (SQL Server), O5LOGON 11g / 12c (Oracle).
- Registers itself with Claude Code (user scope) when the Claude Code CLI is installed.
- Ten MCP tools: `list_connections`, `test_connection`, `server_info`, `list_schemas`,
  `list_tables`, `describe_table`, `search_columns`, `query`, `explain`, `execute`.
- Native TLS 1.3 client (X25519 and P-256 key exchange, AES-GCM, ChaCha20-Poly1305, RSA and ECDSA
  certificate chains, host name verification) with the modes Prefer, Require, Verify CA, Verify full.
- Read-only by default, with a dialect-aware SQL guard and read-only transactions.
- Connections screen with one tab per database, connection-string import and a Test button.
- English and Portuguese.

Known limits: TLS 1.3 only (no TLS 1.2); Oracle TCPS not yet verified against a live listener.
