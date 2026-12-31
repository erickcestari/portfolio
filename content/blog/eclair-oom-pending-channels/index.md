---
title: Crashing an eclair node with unfunded channels
date: 2026-09-30
block: 969369
description: eclair opened a channel for any peer as fundee, derived its id from a funding transaction the peer named but never had to broadcast, and wrote it to disk. Two id-tracking bugs let one connection bury an unbounded number of these never-funded channels past the rate limiter until the node ran out of memory, then crash-looped on every restart. Fixed in v0.14.1.
slug: eclair-oom-pending-channels
target: eclair
bug: OOM, DoS
bolt: 2
status: fixed in v0.14.1
---

When a peer opens a channel with [eclair](https://github.com/ACINQ/eclair), eclair derives the channel id from a funding transaction that the peer names but never has to broadcast, and saves the channel to disk. Two bugs in how it tracked those ids let a single connection create an unlimited number of never-funded channels without hitting the rate limiter, until the node ran out of memory. The channels are in the database, so restarting loads them again and the node crashes again. It stays in that loop until someone raises the heap or deletes the rows by hand.

The attacker spends nothing on-chain: they need no UTXO and never broadcast or confirm anything, only protocol messages and cheap signatures. I found it with an AI harness I built for vulnerability hunting, then confirmed the impact with a proof of concept against eclair v0.14.0 (commit `ec8c63b`) on regtest.

## How a channel is opened

[BOLT 2](https://github.com/lightning/bolts/blob/master/02-peer-protocol.md) defines how a single-funded channel is opened:

1. The opener sends `open_channel`, and the fundee replies with `accept_channel`.
2. The opener sends `funding_created` with the funding transaction id, the output index and a signature for the fundee's first commitment.
3. The fundee replies with `funding_signed`.

After that, both sides know the channel and wait for the funding transaction to confirm on-chain.

The permanent channel id comes from the funding outpoint. Before `funding_created` arrives, the fundee only has a random `temporary_channel_id`. After it, the channel is stored under the real id, derived from the outpoint the opener sent.

The opener is the one who pays for the funding transaction, so opening a channel is cheap for the fundee. But peers can also ask it to hold many half-open channels and never finish them. eclair protects itself with a `PendingChannelsRateLimiter`, which counts the channels that are not confirmed yet and rejects new ones over the limit: `maxPendingChannelsPerPeer` (3) for each peer and `maxTotalPendingChannelsPrivateNodes` (99) for the network. This limiter is the only defense against a peer flooding the node with pending channels, and it could be bypassed.

## Opening a channel for free

As fundee, eclair takes the channel id directly from the outpoint in `funding_created`:

```scala
val channelId = toLongId(fundingTxId, fundingOutputIndex)
```

Nothing checks that `fundingTxId` is a transaction that exists. The fundee only validates the commitment signature, and the attacker has the channel keys for its own side, so a valid signature costs nothing. The fundee then saves the channel with `storing()`, sets a watch on the funding output and sends `funding_signed`. The channel is now a live `WAIT_FOR_FUNDING_CONFIRMED` actor, saved on disk.

The funding transaction never confirms, so eclair keeps the channel until `FUNDING_TIMEOUT_FUNDEE = 2016` blocks, about two weeks. With one message exchange and no on-chain cost, the attacker gets a pending channel that the victim stores for two weeks.

There is a check that could stop a second channel from the same peer, `checkNoExistingChannel`, but it doesn't run here. For a plain single-funded open, with no `requestFunding` TLV and no open-channel plugin, the default path creates the channel directly.

## Bypassing the rate limiter

If every open counted, the limiter would stop the attacker after a few channels. It doesn't, because two parts of the code disagree about which channel is which once one gets its final id.

The first one is the duplicate check in `Peer`. It only looks for temporary ids:

```scala
d.channels.get(TemporaryChannelId(open.temporaryChannelId))
```

When a channel gets its final id, it is stored under `FinalChannelId(C)`, which is a different map key, and the temporary id is dropped. So if a new `open_channel` uses a `temporary_channel_id` equal to the *final* id of a previous channel, the check finds nothing and accepts it.

The second one is the limiter itself. It keeps a flat `Seq` of ids and adds new ones without checking for duplicates:

```scala
temporaryChannelId +: peerChannels
```

When a channel gets its final id, `replaceChannel` rewrites the list:

```scala
channels.filterNot(_ == temporaryChannelId) :+ channelId
```

If the list is `[C, C]`, `filterNot(_ == C)` removes *both* entries and then adds one back. The count drops from 2 to 1, but both channels are still alive.

## The attack

The attacker reuses the final id of the previous channel in each new open. On a single connection:

1. Send `open_channel` with a new `temporary_channel_id` T1. The limiter tracks `[T1]`.
2. Receive `accept_channel` and send `funding_created` with any `funding_txid` (never broadcast) and a valid commitment signature. The fundee assigns `C1 = toLongId(...)`, saves the channel and replies with `funding_signed`. The limiter now has `[C1]`, count 1.
3. Send a new `open_channel` with `temporary_channel_id = C1`, the *final* id of the previous channel. The `Peer` check misses it, because C1 is stored as a `FinalChannelId` and not as a `TemporaryChannelId`. The limiter tracks `[C1, C1]`, count 2.
4. Take channel 2 to `funding_created`. When its id changes from `C1` to `C2`, `filterNot(_ == C1)` in `replaceChannel` deletes both `C1` entries and adds `C2`. The limiter has `[C2]`, count 1, and channels 1 and 2 are both alive.

Then repeat, always using the final id of the last channel as the next `temporary_channel_id`. Each round adds one more live pending channel, while the limiter's count goes back and forth between 1 and 2 and never reaches 3 or 99.

For each of these channels, the victim holds a live `Channel` actor, a database row and an on-chain funding watch for about 2016 blocks. The attacker still pays nothing on-chain.

## Making each channel bigger

A channel takes only around 875 bytes, but the attacker can make it bigger. eclair saves the raw init features of the peer in every channel:

```scala
RemoteChannelParams.initFeatures = remoteInit.features
```

They are serialized as the raw feature bitvector (`featuresCodec`). eclair accepts unknown *odd* (optional) feature bits without disconnecting, since "we only need to check even feature bits (it's ok to be odd)". By setting a single high odd bit, the attacker makes the stored feature vector grow to roughly 65 KB, limited only by the 65535-byte message size.

Every channel stores its own copy, so each one goes from about 875 bytes to about 65 KB. The node runs out of memory much faster, and loading the channels after a restart is much heavier.

## Crashing the node

eclair runs on Akka, and `akka.jvm-exit-on-fatal-error` shuts down the JVM when there is an `OutOfMemoryError`. With enough of these channels, the node dies.

Restarting doesn't help. When eclair starts, it loads and respawns every saved channel (`spawnChannel` + `INPUT_RESTORED`) and registers each funding watch and timer again. The heap is already too small for the fake channels, so it runs out of memory again during startup. The node can't recover by itself: someone has to raise the heap or delete the fake channels from the database.

eclair doesn't set `-Xmx`, so it uses the default JVM heap, about 25% of the available RAM (the JVM also respects container limits). On a node with 16 GB of RAM, so a heap of about 4 GB, the crash took about 47m43s, with 217,623 rows in `local_channels`.

```
Uncaught error from thread [eclair-node-scheduler-1]: Java heap space, Uncaught error from thread [eclair-node-akka.io.pinned-dispatcher-12]:
Java heap space, shutting down JVM since 'akka.jvm-exit-on-fatal-error' is enabled forshutting down JVM since 'akka.jvm-exit-on-fatal-error'
is enabled for ActorSystem[eclair-node]
```

The attacker doesn't need a channel, funds or any previous relationship with the victim, so every reachable eclair node was exposed.

## The fix

The root cause is that eclair could treat two different live channels as the same one when they shared an id, so a channel could exist without counting toward the limit. [PR #3324](https://github.com/ACINQ/eclair/pull/3324) fixes both bugs:

- The duplicate check in `Peer` now rejects a `temporary_channel_id` that already exists as a temporary or as a final id, so a new open can't reuse the final id of a live channel.
- The rate limiter now tracks channels by a stable identity, so `replaceChannel` and `removeChannel` can't delete two different live channels that share an id.

With both changes, the count matches the real number of pending channels and the flood hits the limit. The fix was released in eclair [`v0.14.1`](https://github.com/ACINQ/eclair/releases/tag/v0.14.1).

The same PR also fixed another bug in the same flow: a race between the duplicate check and the channel insertion that could orphan channel actors and leak memory. Matt Morehouse found it with `smite` and disclosed it as [LNF-2026-0003](https://lnfuzz.org/advisories/eclair-open-channel-race-dos/).

## How I found it

My harness clones the repository and runs a reconnaissance agent that maps the entry points and the invariants each one should hold. Then it runs hunter agents that try to break them, using the BOLTs as the reference. It found the channel id collision. My part was to confirm the finding was real and build the proof of concept that took it to OOM.

It still needs work from me. If I just ask it to "find vulnerabilities in eclair", it returns noise. Most of the work is in the recon and in comparing the code with the spec around the hunt.

Cloudflare wrote about a similar multi-agent approach in [Build your own vulnerability harness](https://blog.cloudflare.com/build-your-own-vulnerability-harness/).

## What I learned

eclair had a rate limiter, but the code did not agree on what "the same channel" was. It meant one thing in the temporary keyspace, another after id assignment, and a third inside the limiter's flat list, so a channel could be alive and not counted.

The attack was also free because of a design decision: eclair stores and watches a channel for two weeks based on a transaction the peer never has to prove exists.

## Timeline

- **2026-07-04:** Vulnerability reported privately to ACINQ.
- **2026-07-07:** Reproduced and confirmed by ACINQ.
- **2026-07-17:** Fix merged as [PR #3324](https://github.com/ACINQ/eclair/pull/3324), released in eclair [`v0.14.1`](https://github.com/ACINQ/eclair/releases/tag/v0.14.1).
- **2026-09-30:** Public disclosure.
