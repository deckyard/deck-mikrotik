<!-- SPDX-License-Identifier: LGPL-3.0-only -->
<!-- SPDX-FileCopyrightText: Copyright (C) 2026 mplx <mplx@jennifer-lang.dev> -->

# Connecting

```jennifer
def s as mikrotik.Session init mikrotik.connect(mikrotik.optionsTLS("192.168.88.1", "admin", "secret"));
# ...
mikrotik.close($s);
```

`optionsTLS` dials api-ssl and verifies the router's certificate against the
system roots and the host you dialled, IP or DNS name. RouterOS ships with a
self-signed certificate, so pin it:

```jennifer
def ca as bytes init fs.readBytes("router.pem");
def s as mikrotik.Session init mikrotik.connect(mikrotik.withCA(
    mikrotik.optionsTLS("192.168.88.1", "admin", "secret"), $ca));
```

`withSkipVerify(opts)` accepts any certificate. TLS still encrypts, but anyone on
the path can pose as the router; use it only on a wire you trust. Code written
for 0.6 that calls `insecure(opts)` calls `withSkipVerify(opts)` instead.

`options` is plain TCP (the `api` service, port 8728), where the password and
every command cross the network in the clear. `connect` refuses to log in
over it, before dialling, with a `MikrotikError` (kind `"mikrotik"`), unless
the options set `allowInsecureAuth` - the same field and meaning as in
`smtp`. Many home-lab routers only have `api` enabled; on a link you trust (a
lab network, a cable to the router, a VPN) opt in:

```jennifer
def o as mikrotik.Options init mikrotik.options("192.168.88.1", "admin", "secret");
$o.allowInsecureAuth = true;   # plaintext on purpose: a trusted lab link
def s as mikrotik.Session init mikrotik.connect($o);
```

Better, enable `api-ssl` once on the router (`/certificate add name=api
common-name=router`, `/certificate sign api`, `/ip service set api-ssl
certificate=api disabled=no`), export the certificate
(`/certificate export-certificate api`) and pin it with `withCA` as above.

Login sends the name and password (RouterOS 6.43 and later). A router older
than 6.43 answers with a challenge, and the deck completes the MD5
challenge-response on its own.
