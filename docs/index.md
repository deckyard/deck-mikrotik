<!-- SPDX-License-Identifier: LGPL-3.0-only -->
<!-- SPDX-FileCopyrightText: Copyright (C) 2026 mplx <mplx@jennifer-lang.dev> -->

# @deckyard/mikrotik

A client for the MikroTik™ RouterOS™ API, the binary protocol RouterOS serves on
port 8728 (plain TCP) and 8729 (api-ssl). It logs in, runs commands, filters
on the router with query words, and reads streaming commands. The full API is
on the [cheatsheet](cheatsheet.md).

## Conventions

Snippets assume this import:

```jennifer
import "@deckyard/mikrotik/" as mikrotik;
```

The trailing slash resolves to the entry module.

## Guides

| Page | What it covers |
|---|---|
| [Connecting](connecting.md) | plain and TLS (api-ssl) sessions, certificates and login |
| [Commands](commands.md) | menu paths, attributes and queries, and commands that keep replying |
| [Errors](errors.md) | `!trap` and `!fatal` replies and the error kinds |

## Runtime

Needs `net`, so it runs on the default `jennifer` binary. `jennifer-tiny` has
no network driver.

## Trademarks

MikroTik™ and RouterOS™ are trademarks of SIA "Mikrotīkls". Other product and
company names may be trademarks of their respective owners. They are used only
to identify the products this deck works with. This deck is an independent
project, not affiliated with, sponsored or endorsed by SIA Mikrotikls.
