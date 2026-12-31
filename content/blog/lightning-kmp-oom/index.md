---
title: Crashing phoenixd with one onion message
date: 2026-12-30
block: 982384
description: lightning-kmp allocated the length declared by a TLV field before checking that the bytes were there. A 6-byte payload inside an onion message made phoenixd v0.6.1 allocate about 2 GB, and Linux killed it when it had 2 GB of RAM or less. Two messages in a row killed it with 4 GB. Fixed in v1.10.5.
slug: lightning-kmp-oom
target: lightning-kmp
bug: OOM, DoS
bolt: 1, 4
status: fixed in v1.10.5
---

[lightning-kmp](https://github.com/ACINQ/lightning-kmp) is the Lightning library behind [Phoenix](https://github.com/ACINQ/phoenix) and [phoenixd](https://github.com/ACINQ/phoenixd), ACINQ's wallets for phones and servers. When it read a field that said "I'm 2 GB long", it allocated 2 GB first and checked if the data was there later. One onion message with such a field was enough to get phoenixd killed on a machine with little memory, and the sender only needs the victim's node id, which is in every BOLT 11 invoice, or a BOLT 12 offer.

I reported this in July 2025 as a problem with offers, after fuzzing the offer parser with [bitcoinfuzz](https://github.com/bitcoinfuzz/bitcoinfuzz). It was fixed the next day. At the time I had only looked at lightning-kmp and the Phoenix mobile wallet, where the bug only throws an exception. More than a year later, an AI agent helped me find that it was worse on phoenixd, which runs as a native binary and can be reached with an onion message. The last phoenixd release with the bug is v0.6.1.

## Lengths in a TLV stream

Offers, onion messages and the optional fields of most Lightning messages use the same format, a TLV stream. Each record has a type, a length and a value, and the length is a variable-size integer that can declare far more bytes than any message can hold.

[BOLT 1](https://github.com/lightning/bolts/blob/master/01-messaging.md) says what to do with a length that is too big: if it exceeds the number of bytes remaining in the message, the reader must fail to parse the stream.

lightning-kmp reads all of these with one class, `TlvStreamSerializer`. For each record, it reads the length and asks for that many bytes:

```kotlin
val length = LightningCodecs.bigSize(input)
val data = LightningCodecs.bytes(input, length)
```

And `bytes` did this:

```kotlin
fun bytes(input: Input, size: Int): ByteArray {
    val blob = ByteArray(size)
    if (size > 0) {
        val count = input.read(blob, 0, blob.size)
        require(count >= size) { "unexpected EOF" }
    }
    return blob
}
```

The invalid length is rejected, but only after `ByteArray(size)` has allocated it. The size is a signed 32-bit `Int`, so a single field can ask for up to 2,147,483,647 bytes. One more and the size becomes negative, which throws a normal exception without allocating anything.

## The same bug on Android and on Linux

My first proof of concept was a 20-character offer, `lno1l6jm7eelleemqeee`. I tried my test offers in the Phoenix wallet on Android and saw this in the log:

```
Throwing OutOfMemoryError "Failed to allocate a 1567325496 byte allocation with 9163182 free bytes and 183MB until OOM, target footprint 18326366, growth limit 201326592" (VmSize 16324020 kB)
```

That looks bad, but it's an exception, and the offer decoder catches every `Throwable`. Phoenix just treats the offer as invalid.

phoenixd also has native Linux builds, made with Kotlin/Native, and there the allocation works differently. For large objects, the Kotlin 2.1.20 runtime asks the kernel for memory directly:

```cpp
memory = mmap(nullptr, size, PROT_WRITE | PROT_READ, MAP_ANONYMOUS | MAP_PRIVATE | MAP_NORESERVE | MAP_POPULATE, -1, 0);
```

`MAP_POPULATE` tells the kernel to fill the whole mapping with real memory right away, even if the program never touches it. When there isn't enough, the OOM killer kills the process while it's still inside `mmap`, so there is no exception to catch. If `mmap` returns an error instead, the runtime prints a message and calls `std::abort()`.

## Reaching the parser with an onion message

A bad offer needs someone to paste it or scan it. An onion message doesn't, because phoenixd parses it as soon as it arrives.

An offer usually has a blinded path, which tells payers how to send an onion message to the wallet without revealing its node id. phoenixd's only peer is ACINQ's node, so its path goes through there. The sender writes the payload for the last hop, and it's encrypted for the wallet, so ACINQ's node can't see what is inside.

When the message arrives, `decryptMessage` removes the encryption and parses the payload:

```kotlin
val message = try {
    MessageOnion.read(decrypted.value.payload.toByteArray())
} catch (e: Throwable) {
    logger.warning { "ignoring onion message that couldn't be decoded: ${e.message}" }
    return null
}
```

This runs before phoenixd checks that the message really came through its blinded path. There is a `catch (e: Throwable)` here too, and on native Linux it doesn't help.

Because of that order, the sender doesn't even need an offer. They can build their own blinded path to the victim's node id, and phoenixd parses the payload before it notices that the path isn't one of its own. The node id isn't a secret: phoenixd signs its BOLT 11 invoices with that key, so anyone who received an invoice has it.

## The attack

1. Mallory gets Bob's offer, for example from a donation page, and reads the blinded path in it.
2. She builds a normal 1,300-byte onion for that path. The payload for Bob is `01fe7fffffff`: type 1, a length of 2,147,483,647 bytes, and no value.
3. She sends it to ACINQ's node, which removes its own layer and forwards the rest to Bob.
4. Bob's phoenixd decrypts the payload, reads the length and tries to allocate about 2 GB.

Mallory doesn't need a channel with Bob or his API password, and she doesn't pay anything to him.

I tested it against the official Linux x64 binary of phoenixd v0.6.1, limiting its memory and with no swap:

| Version | Memory limit | Messages | Result |
| --- | --- | --- | --- |
| v0.6.1 | 512 MB | 1 | killed in 6 of 6 runs |
| v0.6.1 | 1 GB | 1 | killed in 5 of 5 runs |
| v0.6.1 | 2 GB | 1 | killed in 5 of 5 runs |
| v0.6.1 | 4 GB | 1 | survived, peak of 2,140 MB |
| v0.6.1 | 4 GB | 2 | killed in 5 of 5 runs |
| v0.6.1 | 6 GB | 100 | killed in 3 of 3 runs |
| v0.6.1 | 8 GB | 100 | survived 2 of 2 runs, peak of 6,207 MB |
| v0.6.2 | 512 MB | 100 | survived, peak of 95 MB |

A single message killed it in less than a second. This is the kernel log from one of the 2 GB runs:

```
Memory cgroup out of memory: Killed process 390025 (phoenixd) total-vm:2822516kB, anon-rss:2005252kB, file-rss:3104kB, shmem-rss:16408kB, UID:1000 pgtables:4132kB oom_score_adj:200
```

With 4 GB, one message only causes a short spike, but two in a row kill the node. phoenixd rejects each message before it parses the next one, but the rejected buffer stays in memory until Kotlin's garbage collector frees it, and that happens on another thread. I traced the allocations with gdb, and the second and third buffers were allocated before the first one was freed:

```
2.54s ALLOC  live=1 thread="phoenixd"
2.68s ALLOC  live=2 thread="phoenixd"
2.80s ALLOC  live=3 thread="phoenixd"
2.80s FREE   live=2 thread="Main GC thread"
2.80s FREE   live=1 thread="Main GC thread"
2.90s ALLOC  live=2 thread="phoenixd"
```

After that the garbage collector keeps up. I never saw more than 3 buffers at the same time, about 6 GB, so sending more messages doesn't help. With 8 GB, phoenixd rejected all 100 and kept running.

The message isn't saved, so a restart brings the node back, but Mallory can send another one.

## The fix

[PR #801](https://github.com/ACINQ/lightning-kmp/pull/801) moves the check before the allocation:

```kotlin
fun bytes(input: Input, size: Int): ByteArray {
    require(size <= input.availableBytes) { "cannot read $size bytes from stream containing only ${input.availableBytes} bytes" }
    val blob = ByteArray(size)
    if (size > 0) input.read(blob, 0, blob.size)
    return blob
}
```

Every TLV stream goes through `bytes`, so this fixed offers and onion messages together. It was released in lightning-kmp [`v1.10.5`](https://github.com/ACINQ/lightning-kmp/releases/tag/v1.10.5), and phoenixd has it since [`v0.6.2`](https://github.com/ACINQ/phoenixd/releases/tag/v0.6.2). If you run v0.6.1 or older, upgrade.

## How I found it

In July 2025 I was adding lightning-kmp to the offer target of bitcoinfuzz, which gives the same offer to several Lightning implementations and compares the results. The fuzzer produced two short offers that made lightning-kmp allocate more than 1 GB. I reported them to Bastien Teinturier from ACINQ. My report said the bug was in the TLV parser and that other messages could reach it, but I only tested offers.

I was only looking into lightning-kmp and the Phoenix wallet. On Android the allocation throws an `OutOfMemoryError` and the code catches it, so I thought an exception was the worst that could happen.

In December 2026 I wanted to know if the bug had a real impact, so I went back to it with an AI agent. The agent found out about phoenixd, which also runs as a native binary, where the same allocation can get the whole process killed and there is nothing to catch. It also found that an onion message reaches the same parser, and wrote the fake peer for the test.

## What I learned

I checked the bug in the Phoenix mobile wallet and stopped there, because I didn't know phoenixd existed. I should have looked for the other programs that use lightning-kmp. In phoenixd's native build, the `catch` that saves Phoenix on Android never runs.

I also thought of Kotlin as a language that runs on the JVM, where a huge allocation ends in an `OutOfMemoryError` that the code can catch. But Kotlin can also be compiled to a native binary, and there the same line can get the process killed. So this type of bug can be dangerous even in a language that usually runs on the JVM.

## Timeline

- **2025-07-28:** Reported privately to ACINQ as an offer parsing bug.
- **2025-07-29:** Fix merged as [PR #801](https://github.com/ACINQ/lightning-kmp/pull/801).
- **2025-07-30:** Released in lightning-kmp [`v1.10.5`](https://github.com/ACINQ/lightning-kmp/releases/tag/v1.10.5).
- **2025-07-31:** Released in phoenixd [`v0.6.2`](https://github.com/ACINQ/phoenixd/releases/tag/v0.6.2).
- **2026-12-30:** Onion message crash reproduced on phoenixd v0.6.1, and public disclosure.
