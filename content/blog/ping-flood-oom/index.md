---
title: Crashing a Lightning node with a flood of pings
date: 2026-08-25
block: 964066
description: Core Lightning answered every ping and gossip query even when the peer refused to read the replies. One connection could grow the outgoing queue until the node ran out of memory. Fixed in v25.09.
slug: ping-flood-oom
target: Core Lightning
bug: OOM, DoS
bolt: 1, 7
status: fixed in v25.09
---

I found a critical DoS vulnerability in [Core Lightning (CLN)](https://github.com/ElementsProject/lightning) while writing my own BOLT 8 implementation. If I flood the node with `ping` messages asking for the largest possible `pong` and never read the replies from the socket, the node keeps queueing `pong` messages until it runs out of memory and gets OOM-killed.

## How CLN talks to its peers

Lightning nodes talk to each other over an encrypted protocol defined in [BOLT 8](https://github.com/lightning/bolts/blob/master/08-transport.md). Messages are framed and encrypted with the [Noise protocol](https://noiseprotocol.org/noise.html), and each frame has at most 65,535 bytes. In [CLN](https://github.com/ElementsProject/lightning), a separate daemon called `connectd` takes care of this. It keeps one TCP connection per peer and passes messages between the peer and the subdaemons, which each handle a channel.

`connectd` decrypts most messages and just forwards them to the subdaemon that owns the channel. A few of them it answers by itself, without involving any subdaemon. I'll call those locally handled messages:

- **`ping`** ([BOLT 1](https://github.com/lightning/bolts/blob/master/01-messaging.md)): used to check if the other side is alive. It has a `num_pong_bytes` field, and the receiver must reply with a `pong` padded to exactly that many bytes, up to 65,531.
- **`query_channel_range`** ([BOLT 7](https://github.com/lightning/bolts/blob/master/07-routing-gossip.md)): a gossip query that asks for the channels in a range of blocks. The receiver sends back a reply covering `first_blocknum` through `first_blocknum + number_of_blocks`. `query_short_channel_ids` is handled the same way, but the 65,535-byte frame limits how much you can ask for in one request.

In both cases, the *sender* chooses how big the *reply* will be.

## The queue without a limit

`connectd` shouldn't read messages as fast as a peer can send them. After reading **one** message, the read loop goes to sleep on a wake token, `&peer->peer_in`, before reading the next one.

```c
/* Wait for them to wake us */
peer->peer_in_lastmsg = type;
peer->peer_in_lasttime = time_mono();

return io_wait(peer_conn, &peer->peer_in, next_read, peer);
```

It sleeps until something wakes that token. In the vulnerable code, only the subdaemon side did that: when `write_to_subd` finished draining a subdaemon's queue, it woke the read loop again.

```c
/* Nothing to send? */
if (!msg) {
        ...
        /* Tell them to read again. */
        io_wake(&subd->peer->peer_in);
        ...
}
```

This is backpressure, and it protects the subdaemon: `connectd` never reads faster than the subdaemons consume. That's enough when every message goes to a subdaemon, but the locally handled ones don't. `connectd` puts the answer on the peer's own outgoing queue, and then the read loop doesn't sleep at all.

```c
/* If we swallow this, just try again. */
if (handle_message_locally(peer, decrypted))
        return next_read(peer_conn, peer);   /* read the NEXT message immediately */
```

`next_read` reads the next message right away and never touches `&peer->peer_in`, so nothing limits how fast a peer can make `connectd` generate replies.

The messages where the peer chooses the reply size all go through this shortcut:

```c
/* We handle pings and gossip messages. */
static bool handle_message_locally(struct peer *peer, const u8 *msg)
{
        ...
        } else if (type == WIRE_PING) {
                handle_ping_in(peer, msg);
                return true;
        ...
        } else if (type == WIRE_QUERY_CHANNEL_RANGE) {
                handle_query_channel_range(peer, msg);
                return true;
        } else if (type == WIRE_QUERY_SHORT_CHANNEL_IDS) {
                handle_query_short_channel_ids(peer, msg);
                return true;
        ...
}
```

And each `ping` allocates a reply of the size the sender asked for and puts it on the outgoing queue:

```c
if (num_pong_bytes < 65532) {
        ignored = tal_arrz(ctx, u8, num_pong_bytes);   /* up to 65,531 bytes */
        *pong = towire_pong(ctx, ignored);
        ...
}
```

So with a peer that doesn't read, this is what happens:

1. `connectd` reads a `ping` asking for a 65,531-byte `pong`.
2. It builds the `pong` and adds it to `peer_outq`.
3. It calls `return next_read(...)` and reads the next `ping` immediately, **without waiting for the write side**.
4. The peer never reads, so `peer_outq` never drains. The read loop doesn't check that and keeps going as fast as it can decrypt.

The outgoing queue grows forever. `query_channel_range` with `number_of_blocks` set to `U32::MAX` is even worse, because one small request adds gossip replies for the whole chain to the same queue.

## The attack

The attacker doesn't need a funded channel or valid gossip. They only need to complete the Noise handshake and then stop reading:

1. Alice, the attacker, completes the BOLT 8 handshake with Bob, the victim.
2. Alice sends a flood of `ping` messages with `num_pong_bytes = 65531` (or a flood of `query_channel_range` with `number_of_blocks = U32::MAX`).
3. Alice **never reads** from the socket.
4. Bob's `connectd` answers every message, adds a large `pong` (or gossip reply) to Alice's outgoing queue, and reads the next request right away.
5. The queue grows until `connectd` uses all the RAM and swap, and the OOM killer kills the node.

I tested it on a VM with 2 cores, 2 GB of RAM and 2 GB of swap. A single connection was enough to take the node down, and a hundred simulated peers did it faster. Since the attacker doesn't need a channel with the victim, every reachable CLN node was exposed.

<div class="toy" data-toy="oom" hidden></div>

## The fix

The fix has two parts. First, locally handled messages now wait like the others. Instead of reading the next message immediately, `connectd` wakes the write side and goes to sleep on `&peer->peer_in`, the same way it does for messages that go to a subdaemon.

```c
/* If we swallow this, just try again. */
if (handle_message_locally(peer, decrypted)) {
        /* Make sure to update peer->peer_in_lastmsg so we blame correct msg! */
        io_wake(peer->peer_outq);
        goto out;
}
...
/* Wait for them to wake us */
peer->peer_in_lastmsg = type;
out:
peer->peer_in_lasttime = time_mono();

return io_wait(peer_conn, &peer->peer_in, next_read, peer);
```

That change alone would deadlock the connection. Only `write_to_subd` ever woke `&peer->peer_in`, and a locally handled message never reaches a subdaemon, so the read loop would sleep forever. The second part makes the socket side wake it too:

```c
if (!msg) {
        /* Tell them to read again, */
        io_wake(&peer->subds);
        io_wake(&peer->peer_in);

        /* Wait for them to wake us */
        return msg_queue_wait(peer_conn, peer->peer_outq, write_to_peer, peer);
}
```

Now, after queueing a reply, the read loop only reads again when the writer has drained `peer_outq`. If the peer never reads, the writer never drains the queue, and reading stops after one queued reply. `peer_outq` stays at roughly one message, so the flood can't OOM the node anymore.

The fix was merged in [PR #8525](https://github.com/ElementsProject/lightning/pull/8525).

## How I found it

I was learning BOLT 8 by implementing it, writing [my own library](https://github.com/erickcestari/noise-protocol-lightning) for the Noise handshake and transport. Once it could talk to a real node, I wanted to see how the node would handle traffic that no well-behaved peer would send. I ran a CLN node in regtest on a small VM and wrote a script with 100 peers that completed the handshake and then spammed `ping` messages with `num_pong_bytes = 65531` without reading anything back. The node used all the RAM and swap and was OOM-killed.

The same crash happened with `query_channel_range` set to the maximum block range, and also with a single peer. That showed me the real cause: nothing limited the outgoing queue of a peer that refused to drain it.

## What I learned

CLN already had backpressure, but only for messages that go to a subdaemon. The few messages `connectd` answers by itself skipped it, and those are the ones where the sender picks the reply size. When a peer stopped reading its socket, nothing limited the outgoing queue, and one connection was enough to OOM the node.

## Timeline

- **2025-08-25:** Vulnerability reported privately to Rusty Russell.
- **2025-09-02:** Fix merged as [PR #8525](https://github.com/ElementsProject/lightning/pull/8525) and released as the last change in Core Lightning `v25.09`.
- **2026-08-25:** Public disclosure.
