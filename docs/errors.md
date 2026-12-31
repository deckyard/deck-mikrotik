# Errors

A `!trap` (the command failed; the session stays usable) or `!fatal` (the
router closes the connection) throws a `mikrotik.MikrotikError`, kind
`"mikrotik"`, with the `reply`, the trap's `category` and the router's
`routerMessage`. The same kind, with `reply` `""`, is an empty command, a bad
query word or attribute name, a reply word that is not UTF-8 (the message names its field;
thrown after the reply's `!done`, so the session stays usable), and a
malformed reply: an empty sentence, a length prefix that is reserved (first
byte `0xF8` and up) or not in its shortest form, a login challenge that is not
32 hex digits, a reply word the API does not know (`!empty`, which RouterOS
7.18 and later send for an empty result, is known) or an attribute word without
a value (`=name`). The last two are thrown after the reply's `!done` too, so
the session stays usable.

```jennifer
try {
    mikrotik.run($s, "/ip/address/add", {"address": "10.0.0.1/24", "interface": "ether9"});
} catch (e) {
    if ($e.kind == "mikrotik" and $e.reply == "trap") {
        io.printf("refused: %s\n", $e.routerMessage);
    } else {
        throw $e;
    }
}
```

The generic kinds go on: a refused, reset or unreachable connection, a failed
lookup and a certificate that does not verify are `net`'s `net.NetError`
(kind `"net"`); a deadline is `"timeout"`, a router that closes mid-sentence
`"closed"`, and a reply over one of its caps `"limit"`. The deadlines: 30
seconds to dial, 30 seconds of a stalled read, 5 minutes for a whole reply
(so a router trickling bytes cannot hold a call open), 30 seconds to write a
sentence.

A failure that leaves a reply half read or a sentence half written (a cap, a
deadline, a malformed reply, a `!fatal`) closes the session, since the
connection is out of step; every later call on it is kind `"closed"`, and
`close` on it does nothing.

A reply - every sentence up to `!done`, so all of `talk`'s rows - may hold at
most 262144 words and 64 MiB of word text, a sentence 4096 words, a word 64
MiB. A router that sends more gets kind `"limit"` before the excess is read,
so a broken or hostile one cannot exhaust memory; the session is closed. The
same caps hold for the replies of other tags waiting for their reader (4096
sentences). Read a table too large for one reply in parts: query words filter
its rows on the router, and `.proplist` trims its columns.
