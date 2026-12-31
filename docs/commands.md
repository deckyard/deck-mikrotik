# Commands

A command is a menu path (`/interface/print`). Attributes are a `map of string
to string`, sent as `=key=value` words; each `!re` reply becomes one row map.
Values are strings, as the API carries them.

```jennifer
for (def iface in mikrotik.print($s, "/interface")) {
    io.printf("%s %s\n", $iface["name"], $iface["running"]);
}

def id as string init mikrotik.run($s, "/ip/address/add", {"address": "10.0.0.1/24", "interface": "ether1"});
```

`run` returns the `=ret=` of the final `!done`, the new item's id for an
`add`. `talk` is the general form and returns the rows.

Query words filter on the router, so only matching rows cross the wire. Each
starts with `?`: `?type=ether` (equals), `?disabled` (present), `?>mtu=1000`
(greater), and `?#!` / `?#&` / `?#|` combine the ones before them.

```jennifer
def ethers as list of map of string to string init
    mikrotik.printWhere($s, "/interface", ["?type=ether", "?running=true"]);
def named as list of map of string to string init
    mikrotik.talkQuery($s, "/interface/print", {".proplist": "name,type"}, ["?type=ether"]);
```

## Streams

Some commands keep pushing replies (`/interface/monitor-traffic`, `/ping`,
`/log/listen`). `listen` starts one with a tag and returns the tag;
`receiveReply` blocks for the next reply carrying it and returns an empty map
once the stream has ended; `cancel` stops it. Every call reads only the
replies of its own tag: replies of other tags read on the way are held for the
call that reads their tag, so a `talk` while a stream runs, or two streams on
one session, lose nothing. One task at a time may call into a session; only
`cancel` may run while another waits in `receiveReply`.

```jennifer
def tag as string init mikrotik.listen($s, "/interface/monitor-traffic", {"interface": "ether1"});
def reader as task of int init spawn {
    def n as int init 0;
    while (len(mikrotik.receiveReply($s, $tag)) > 0) {
        $n = $n + 1;
    }
    return $n;
};
time.sleep(time.fromSeconds(5));
mikrotik.cancel($s, $tag);
def samples as int init task.wait($reader);
```

The router answers a cancel with a `!trap` of category `2` (interrupted) and a
`!done`; `receiveReply` takes them as the end of the stream. Reading on after
`cancel` is optional: other calls on the session then drop the stream's
replies instead of holding them, those already held included once its `!done`
arrives, and `receiveReply` returns the empty map. A failure inside
the reader is raised at `task.wait`, so put the `try` there. `talkTagged` adds
a tag to a one-shot command and still reads to its `!done`.

`receiveReply` waits 30 seconds for the next reply. A quiet stream
(`/log/listen`) waits longer with `receiveReplyWithin($s, $tag, timeoutMs)`,
`0` for no limit. Running out of time is kind `"timeout"` with nothing read,
so the session stays usable: wait again, or `cancel`.
