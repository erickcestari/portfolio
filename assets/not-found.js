// The 404 page: the missing path's SHA-256 as the block bitcoin-cli failed to
// find, and a guess at the page the visitor meant. A path that is itself a
// block hash is looked up instead, and a few are found (blocks.js).

import { BLOCKS } from "./blocks.js";

const pages = [...document.querySelector(".known-pages").content.querySelectorAll("a")];

// ---- The block asked for ----

const hash = document.querySelector(".cli-hash");
const asked = location.pathname.slice(1).toLowerCase();

/** The difficulty `bits` stands for, computed and rounded as Bitcoin Core does. */
function difficulty(bits) {
    const exact = (0xffff / (bits & 0xffffff)) * 256 ** (29 - (bits >>> 24));
    return Number(exact.toPrecision(16));
}

/** `block` as getblock prints it, less what changes as the chain grows
 *  (confirmations, nextblockhash) and the long list of transactions. */
function getblock(id, block) {
    const hex = (n) => n.toString(16).padStart(8, "0");
    return JSON.stringify({
        hash: id,
        height: block.height,
        version: block.version,
        versionHex: hex(block.version),
        merkleroot: block.merkleroot,
        time: block.time,
        mediantime: block.mediantime,
        nonce: block.nonce,
        bits: hex(block.bits),
        difficulty: difficulty(block.bits),
        nTx: block.nTx,
        previousblockhash: block.previousblockhash ?? undefined, // genesis has none
        strippedsize: (block.weight - block.size) / 3,
        size: block.size,
        weight: block.weight,
    }, null, 2);
}

function showBlock(id, block) {
    hash.textContent = id;
    // The command stays; the error after it becomes the answer.
    const cli = document.querySelector(".cli");
    cli.replaceChildren(cli.firstElementChild, getblock(id, block));

    const note = document.querySelector(".block-note");
    const post = pages.find((page) => page.dataset.block === String(block.height));
    if (post) note.append("the block that dates ", post.cloneNode(true));
    else note.append("The Times 03/Jan/2009 Chancellor on brink of second bailout for banks");
    note.hidden = false;
}

if (Object.hasOwn(BLOCKS, asked)) {
    showBlock(asked, BLOCKS[asked]);
} else if (/^[0-9a-f]{64}$/.test(asked)) {
    hash.textContent = asked;
} else if (crypto.subtle) {
    // Missing outside a secure context, where the zero hash stays.
    const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(location.pathname));
    hash.textContent = [...new Uint8Array(digest)].map((b) => b.toString(16).padStart(2, "0")).join("");
}

// ---- Did you mean ----

// Close enough to suggest: the best page must match about half the address.
const THRESHOLD = 0.45;

const words = (path) => path.toLowerCase().split(/[^a-z0-9]+/).filter(Boolean);

function editDistance(a, b) {
    let row = Array.from({ length: b.length + 1 }, (_, i) => i);
    for (let i = 1; i <= a.length; i++) {
        const next = [i];
        for (let j = 1; j <= b.length; j++) {
            next[j] = Math.min(row[j] + 1, next[j - 1] + 1, row[j - 1] + (a[i - 1] === b[j - 1] ? 0 : 1));
        }
        row = next;
    }
    return row[b.length];
}

/** 0 to 1: how well the words of `asked` match those of `page`, each asked
 *  word scored against its nearest page word, so "btcd-oom" finds
 *  "btcd-reject-oom" and "boks" finds "books". */
function closeness(asked, page) {
    const a = words(asked);
    const p = words(page);
    if (a.length === 0 || p.length === 0) return 0;
    const near = (w) => Math.max(...p.map((x) => 1 - editDistance(w, x) / Math.max(w.length, x.length)));
    return a.reduce((sum, w) => sum + near(w), 0) / Math.max(a.length, p.length);
}

const best = pages
    .map((page) => ({ page, score: closeness(location.pathname, page.getAttribute("href")) }))
    .reduce((a, b) => (b.score > a.score ? b : a), { page: null, score: 0 });

if (best.page && best.score >= THRESHOLD) {
    const hint = document.querySelector(".did-you-mean");
    const link = hint.querySelector("a");
    link.href = best.page.getAttribute("href");
    link.textContent = best.page.textContent;
    hint.hidden = false;
}
