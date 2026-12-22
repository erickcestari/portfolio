// The ping-flood post's toy: one peer, one connectd and the queue between
// them. A ping queues one 65,531-byte pong; a peer that reads drains it; a peer
// that does not fills the post's 2 GB of RAM and 2 GB of swap until the kernel
// steps in. With the fix, connectd stops reading after one queued pong.
//
// Only the pongs are counted, so it is a model of the bug, not of a node.

const PONG = 65531;
const MEMORY = 4 * 2 ** 30;
const FULL = Math.ceil(MEMORY / PONG);
const FLOOD_MS = 6000; // from empty to full
const CELLS = 20; // the line fits a phone
// Under reduced motion the bar steps twice a second instead of sliding.
const TICK_MS = matchMedia("(prefers-reduced-motion: reduce)").matches ? 500 : 50;

const toy = document.querySelector("[data-toy='oom']");
const number = new Intl.NumberFormat("en-US");

let queued = 0;
let reading = false;
let fixed = false;
let flood = 0; // the running timer
let killed = false;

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

/** Bytes as MB, or GB from one up. */
function size(bytes) {
    return bytes < 2 ** 30 ? `${(bytes / 2 ** 20).toFixed(1)} MB` : `${(bytes / 2 ** 30).toFixed(2)} GB`;
}

function say(text) {
    if (status.textContent !== text) status.textContent = text;
}

function draw() {
    if (killed) {
        screen.textContent = "Out of memory: Killed process (connectd)\n\n";
        say(`The node is down after ${number.format(FULL)} unread pongs.`);
    } else {
        const filled = Math.floor((queued / FULL) * CELLS);
        screen.textContent = `peer_outq [${"#".repeat(filled)}${"-".repeat(CELLS - filled)}]\n`
            + `${number.format(queued)} pong${queued === 1 ? "" : "s"}, ${size(queued * PONG)} of 4 GB`;
        if (reading) say("You read every pong, so the queue stays empty.");
        else if (fixed && queued > 0) say("connectd waits for you to read before it takes another ping.");
        else if (queued > 0) say("You are not reading, and connectd keeps answering.");
        else say("You are the peer. Send a ping and don't read the reply.");
    }
    for (const b of [one, many, read]) b.disabled = killed;
    many.textContent = flood ? "stop" : "flood";
    read.textContent = reading ? "stop reading" : "read replies";
    patch.textContent = killed ? "restart" : fixed ? "remove the fix" : "apply the fix";
}

function stop() {
    clearInterval(flood);
    flood = 0;
}

/** Sends `pings`: connectd answers them all, or just the first with the fix. */
function send(pings) {
    if (reading) queued = 0;
    else queued = Math.min(fixed ? 1 : FULL, queued + pings);
    if (queued === FULL) {
        killed = true;
        stop();
        // The other buttons are about to be disabled, which would drop their focus.
        if (controls.contains(document.activeElement)) patch.focus({ preventScroll: true });
    }
    draw();
}

const one = button("ping", () => send(1));
const many = button("flood", () => {
    if (flood) stop();
    else flood = setInterval(() => send(Math.ceil((FULL * TICK_MS) / FLOOD_MS)), TICK_MS);
    draw();
});
const read = button("read replies", () => {
    reading = !reading;
    if (reading) queued = 0;
    draw();
});
// Either way the node starts over, with nothing queued.
const patch = button("apply the fix", () => {
    stop();
    if (!killed) fixed = !fixed;
    killed = false;
    queued = 0;
    draw();
});

draw();
toy.append(screen, controls, status);
toy.hidden = false;
