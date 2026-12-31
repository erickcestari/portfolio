---
title: A rejection too large for btcd to survive
date: 2026-09-29
block: 969228
description: btcd gave each P2P message type its own size limit, but alert, cfcheckpt, and reject fell back to the global 32 MiB maximum, and the node allocated a buffer of the declared length for each one. Enough peers sending maximum-size messages exhausted RAM and swap until the node was OOM-killed. Fixed in v0.26.0.
slug: btcd-reject-oom
target: btcd
bug: OOM, DoS
status: fixed in v0.26.0
---

[btcd](https://github.com/btcsuite/btcd), the Go full node from btcsuite, accepted `alert`, `cfcheckpt` and `reject` messages of up to 32 MiB each, and allocated a buffer of the full declared size for every one. Any peer that completes the version handshake can send them. btcd has 125 peer slots by default, and with enough connections sending messages of the maximum size, the node uses all its RAM and swap and gets killed.

I found the difference in the size limits through differential fuzzing with [bitcoinfuzz](https://github.com/bitcoinfuzz/bitcoinfuzz) and reproduced the crash in a small VM, first with `alert` and later with `reject`. Thanks to [Bruno Garcia](https://github.com/brunoerg) for helping me along the way.

## Message size limits

Every message in the Bitcoin v1 P2P protocol starts with a 24-byte header: 4 bytes of network magic, 12 bytes for the command, 4 bytes for the payload length and 4 bytes for the checksum. The receiver knows how large the payload claims to be before any of it arrives, so the usual defense is to check that length before allocating memory.

Bitcoin Core had this problem too. Until 2015 it accepted any message up to its 32 MiB serialization limit, and an attacker could make a node allocate that much per connection. [PR #5843](https://github.com/bitcoin/bitcoin/pull/5843) added a separate limit for the network, `MAX_PROTOCOL_MESSAGE_LENGTH`, of 2 MiB, later raised to 4 MB for segwit. The bug was [publicly disclosed](https://bitcoincore.org/en/2024/07/03/disclose_receive_buffer_oom/) in July 2024 as CVE-2015-3641. Today Core limits protocol messages to 4,000,000 bytes, and rust-bitcoin to 5,000,000.

btcd also has a limit for each message type. They all implement `MaxPayloadLength` from the `wire.Message` interface, so the reader can reject a header with a length that type would never need:

```go
type Message interface {
	BtcDecode(io.Reader, uint32, MessageEncoding) error
	BtcEncode(io.Writer, uint32, MessageEncoding) error
	Command() string
	MaxPayloadLength(uint32) uint32
}
```

For example, a `ping` is limited to 8 bytes and a `block` to 4,000,000. This bug gets around those limits.

## Three messages without a real limit

The reader in `wire/message.go` checks the global maximum, then the maximum for the type, and then allocates the whole payload at once:

```go
// Check for maximum length based on the message type as a malicious client
// could otherwise create a well-formed header and set the length to max
// numbers in order to exhaust the machine's memory.
mpl := msg.MaxPayloadLength(pver)
if hdr.length > mpl {
	...
}

// Read payload.
payload := make([]byte, hdr.length)
n, err := io.ReadFull(r, payload)
```

The comment describes this exact attack, and the check works if the limit of each type is small enough. For three types it wasn't. `alert` returned the global maximum:

```go
func (msg *MsgAlert) MaxPayloadLength(pver uint32) uint32 {
	// Since this can vary depending on the message, make it the max
	// size allowed.
	return MaxMessagePayload
}
```

`cfcheckpt`, the BIP157 compact filter checkpoint message, did the same:

```go
func (msg *MsgCFCheckpt) MaxPayloadLength(pver uint32) uint32 {
	// Message size depends on the blockchain height, so return general limit
	// for all messages.
	return MaxMessagePayload
}
```

And so did `reject`, because the protocol has no limit for its reason string:

```go
func (msg *MsgReject) MaxPayloadLength(pver uint32) uint32 {
	plen := uint32(0)
	// The reject message did not exist before protocol version
	// RejectVersion.
	if pver >= RejectVersion {
		// Unfortunately the bitcoin protocol does not enforce a sane
		// limit on the length of the reason, so the max payload is the
		// overall maximum message payload.
		plen = MaxMessagePayload
	}

	return plen
}
```

That global maximum was 32 MiB, the same number Core used before 2015:

```go
const MaxMessagePayload = (1024 * 1024 * 32) // 32MiB
```

For these three types, both checks compared the header with the same number, so neither of them stopped a 32 MiB payload. Two of the three weren't even needed anymore: Bitcoin Core [retired the alert system](https://bitcoin.org/en/alert/2016-11-01-alert-retirement) in 2016 and [removed `reject`](https://github.com/bitcoin/bitcoin/pull/15437) in 2019, but btcd still parsed both.

## The attack

The attacker only needs normal inbound connections:

1. Connect to btcd and complete the `version`/`verack` handshake.
2. Send a `reject` (or `alert`, or `cfcheckpt`) with a header that declares a payload just under 32 MiB, followed by that payload.
3. The message passes both length checks, so btcd allocates a buffer of the declared size and reads the payload into it.
4. Do the same on as many connections as possible, up to btcd's default of 125 peers.

With one buffer of the maximum size on each of the 125 connections, that's about 4 GB, all the RAM and swap of my test machine.

## Crashing the node

I tested it on a VM running Ubuntu Server 24 with 2 CPU cores, 2 GB of RAM and 2 GB of swap. 125 simulated peers completed the handshake and sent 32 MiB `alert` messages. btcd used all the RAM and swap and was killed by the OOM killer. Later I tested `reject` messages on the same setup, with the same result.

Nothing is saved to disk, so a restart brings the node back, but the same peers can reconnect and do it again. Every reachable btcd node that accepts inbound connections was exposed.

## The fix

The root cause was using `MaxMessagePayload` for two things: as the serialization limit for internal decoding and as the network limit for untrusted peers. Three message types fell back to it.

The fix came in stages:

- **`alert`** was removed in [PR #2396](https://github.com/btcsuite/btcd/pull/2396).
- **`cfcheckpt`** got its own limit in [PR #2398](https://github.com/btcsuite/btcd/pull/2398), based on the maximum number of filter headers the decoder accepts:

```go
// Calculation: 1 byte (filter type) + 32 bytes (stop hash) +
// 5 bytes (max varint) + (maxCFHeadersLen * 32 bytes per hash)
maxCFCheckptPayload = 1 + 32 + 5 + (maxCFHeadersLen * 32)
```

With `maxCFHeadersLen = 100000`, that is about 3.2 MB. Both changes were released in btcd `v0.25.0`, but `reject` still accepted 32 MiB there, so I sent a second report.

I also upstreamed the general fix. The first version was a commit in [PR #2479](https://github.com/btcsuite/btcd/pull/2479) that lowered `MaxMessagePayload` to 4 MB. The review pointed out ([issue #2503](https://github.com/btcsuite/btcd/issues/2503)) that this constant also limits data that doesn't come from the network, like transactions read back from the database. So [PR #2504](https://github.com/btcsuite/btcd/pull/2504) split it in two, as Core did in 2015. `MaxMessagePayload` went back to 32 MiB for serialization, and the network got its own limit:

```go
// MaxProtocolMessageLength is the maximum length of an incoming/outgoing p2p
// protocol message. This is separate from MaxMessagePayload which is used as a
// general serialization bound. No current valid p2p message exceeds 4MB.
// This mirrors Bitcoin Core's MAX_PROTOCOL_MESSAGE_LENGTH introduced in
// bitcoin/bitcoin#5843.
const MaxProtocolMessageLength = (4 * 1000 * 1000) // ~4MB
```

It applies to all four network read and write paths, including the BIP324 v2 read path, which had no overall size check before. Then [PR #2518](https://github.com/btcsuite/btcd/pull/2518) lowered the `MaxPayloadLength` of `reject` to `MaxProtocolMessageLength`, so both limits agree.

Now 125 peers can hold at most about 500 MB, the same limit Core accepts. The fix was released in btcd [`v0.26.0`](https://github.com/btcsuite/btcd/releases/tag/v0.26.0).

## How I found it

I was running differential fuzzing on Bitcoin P2P message parsing with [bitcoinfuzz](https://github.com/bitcoinfuzz/bitcoinfuzz), comparing rust-bitcoin with btcd, and they disagreed on the maximum message length. rust-bitcoin stops at 5 MB, Bitcoin Core at 4 MB, and btcd accepted about 33 MB (32 MiB).

Since btcd also has limits per type, the global number alone didn't prove anything. I went through the `MaxPayloadLength` of each message and found that `alert` and `cfcheckpt` returned the global maximum. Then I reproduced it with 125 peers in a VM to confirm the crash. After those two were fixed, I went through the same list again and found that `reject` did the same thing.

## What I learned

btcd sized almost every message precisely, but the types that were hard to size fell back to `MaxMessagePayload`, which was meant for serialization and was too large for the network. Core separated the two limits after CVE-2015-3641. btcd had not, and it took three implementations disagreeing on one number for me to notice.

## Timeline

- **2025-07-03:** `alert` and `cfcheckpt` reported privately to Lightning Labs.
- **2025-07-11:** `alert` removed in [PR #2396](https://github.com/btcsuite/btcd/pull/2396).
- **2025-07-16:** `cfcheckpt` bounded in [PR #2398](https://github.com/btcsuite/btcd/pull/2398).
- **2025-11-04:** Both released in btcd [`v0.25.0`](https://github.com/btcsuite/btcd/releases/tag/v0.25.0).
- **2026-02-04:** `reject` reported privately to Lightning Labs.
- **2026-03-10:** `MaxMessagePayload` lowered to 4 MB in [PR #2479](https://github.com/btcsuite/btcd/pull/2479).
- **2026-04-08:** `MaxProtocolMessageLength` introduced in [PR #2504](https://github.com/btcsuite/btcd/pull/2504) and applied to `reject` in [PR #2518](https://github.com/btcsuite/btcd/pull/2518).
- **2026-06-18:** Released in btcd [`v0.26.0`](https://github.com/btcsuite/btcd/releases/tag/v0.26.0).
- **2026-09-29:** Public disclosure.

