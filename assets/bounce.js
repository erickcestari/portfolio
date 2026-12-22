// The onion-message post's toy: one long onion message bouncing between two
// victims. Each victim allows a peer 10 onion messages a second, the hard cap
// the post gives for Eclair, and drops the rest. Every bounce counts against
// the other victim, so the two cut each other off while the attacker, who sent
// one message, stays far under its own limit.
//
// A model of the accounting, not of a node: a hop takes HOP_MS, and each
// victim's counts start over every second.

const LIMIT = 10; // onion messages per second per peer
const HOP_MS = 20;
const SECOND = 1000 / HOP_MS; // in hops
const SLOWDOWN = 10;
// Under reduced motion the hops land five at a time, once a second.
const STILL = matchMedia("(prefers-reduced-motion: reduce)").matches;
const STEP = STILL ? 5 : 1;

const toy = document.querySelector("[data-toy='bounce']");

let hop = 0; // hops since the current second began
let onion = null; // the victim holding the message, 1 or 2
let bounces = 0; // of the current message
let streaming = false;
let sent = 0;
let fromAttacker = 0; // counted by victim 1 this second
let fromPeer = { 1: 0, 2: 0 }; // counted by each victim, against the other
let verdict = "";
let timer = 0;

const screen = document.createElement("pre");
const status = document.createElement("p");
status.className = "toy-status";
status.setAttribute("role", "status");
const controls = document.createElement("div");
controls.className = "toy-controls";

function button(label, onClick) {
    const b = document.createElement("button");
    b.type = "button";
    b.textContent = label;
    b.addEventListener("click", onClick);
    controls.append(b);
    return b;
}

/** A victim's count against one peer: `[####------]  4/10`. */
function meter(count) {
    const full = count >= LIMIT ? " full" : "";
    return `[${"#".repeat(count)}${"-".repeat(LIMIT - count)}] ${String(count).padStart(2)}/${LIMIT}${full}`;
}

/** At most 35 columns, to fit a phone without wrapping. */
function draw() {
    const link = onion === null ? "<--->" : onion === 1 ? "< o -" : "- o >";
    screen.textContent = `attacker -> victim 1 ${link} victim 2\n\n`
        + `victim 1 counts\n  attacker  ${meter(fromAttacker)}\n  victim 2  ${meter(fromPeer[1])}\n`
        + `victim 2 counts\n  victim 1  ${meter(fromPeer[2])}`;
    if (status.textContent !== verdict) status.textContent = verdict;
    stream.textContent = streaming ? "stop" : "one every second";
}

/** `victim` gets an onion message from the other one: false if it drops it. */
function accept(victim) {
    if (fromPeer[victim] === LIMIT) return false;
    fromPeer[victim]++;
    return true;
}

function send() {
    sent++;
    fromAttacker++;
    onion = 1;
    bounces = 0;
    verdict = "The message is on its way.";
}

function advance() {
    if (hop === SECOND) {
        hop = 0;
        fromAttacker = 0;
        fromPeer = { 1: 0, 2: 0 };
        if (streaming) send();
        // Nothing in flight and nothing coming: the last counts have cleared.
        else if (onion === null) {
            stop();
            verdict = "A second passed, and the counts start over.";
        }
        return;
    }
    hop++;
    if (onion === null) return;
    const next = onion === 1 ? 2 : 1;
    if (accept(next)) {
        onion = next;
        bounces++;
    } else {
        verdict = `Victim ${next} dropped it after ${bounces} bounces, and blames victim ${onion}. `
            + `The attacker sent ${sent === 1 ? "one message" : `${sent} messages, one a second`}.`;
        onion = null;
    }
}

function run() {
    timer ||= setInterval(() => {
        for (let i = 0; i < STEP && timer; i++) advance();
        draw();
    }, HOP_MS * SLOWDOWN * STEP);
}

function stop() {
    clearInterval(timer);
    timer = 0;
}

/** Starts a fresh second, so every run looks the same. */
function start() {
    hop = 0;
    sent = 0;
    fromAttacker = 0;
    fromPeer = { 1: 0, 2: 0 };
    send();
    run();
}

button("send one message", () => {
    streaming = false;
    start();
    draw();
});
const stream = button("one every second", () => {
    streaming = !streaming;
    if (streaming) start();
    draw();
});
// The cost to everyone else: an ordinary message on the same link.
button("send an honest one", () => {
    const through = accept(2);
    verdict = through
        ? "An honest message went from victim 1 to victim 2."
        : "Victim 2 dropped the honest message too: it came from victim 1.";
    run(); // so the count it adds clears
    draw();
});

verdict = `Each victim takes ${LIMIT} onion messages a second from a peer. Shown ${SLOWDOWN} times slower.`;
draw();
toy.append(screen, controls, status);
toy.hidden = false;
