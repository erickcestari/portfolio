// The honeypot page's Tetris, played by whoever knocks: the server keeps a tape
// of key presses, one per catch (jatai's tape.rs), and this replays it. The
// machine only runs while a press plays out, so between catches the piece hangs
// in the air, waiting for the next bot.
//
// The same tape must always give the same game, so the seed is fixed and every
// press takes the same number of frames.

import { fetchBytes, openMachine, TETRIS_URL } from "./chip8/machine.js";

const SEED = 1;
const HELD = 6; // frames a key stays down
const PRESS = 40; // frames a press takes in all; the piece falls two or three rows
const FRAME_MS = 1000 / 60;
// How many of the last presses are played out for a visitor; the rest are
// already on the board.
const SHOWN = 12;
const STILL = matchMedia("(prefers-reduced-motion: reduce)");

// The ROM has no game over: pieces go on appearing over a full well. So a game
// is lost once nothing has moved below the rows they appear in for this long.
const TOP = 8 * 64;
const LOST_AFTER = 240;

const NAMES = { 4: "rotate", 5: "left", 6: "right", 7: "drop" };

const section = document.getElementById("hp-bots");
const canvas = document.getElementById("hp-bots-screen");
const caption = document.getElementById("hp-bots-caption");

let machine = null;
let tetris = null;
let tape = ""; // the presses to play
let played = 0; // how many of them the board has had
let lost = 0; // games
let frame = 0; // into the current press
let quiet = 0; // frames since anything moved below TOP
let before = null;
let playing = false;

function newGame() {
    if (!machine.boot(tetris, SEED)) throw new Error(machine.error());
    quiet = 0;
    before = null;
}

/** One frame of the press at `played`. */
function step() {
    const key = Number(tape[played]);
    if (frame === 0) machine.press(key, true);
    if (frame === HELD) machine.press(key, false);
    if (!machine.step()) throw new Error(machine.error());
    frame++;

    const well = machine.display().slice(TOP);
    const moved = !before || well.some((pixel, i) => pixel !== before[i]);
    quiet = moved ? 0 : quiet + 1;
    before = well;
    if (frame < PRESS) return;

    frame = 0;
    played++;
    if (quiet >= LOST_AFTER) {
        lost++;
        newGame();
    }
}

function describe() {
    const count = (n, what) => `${n} ${what}${n === 1 ? "" : "s"}`;
    const at = Math.min(played, tape.length - 1);
    caption.textContent = tape === ""
        ? "No bot has pressed a key yet."
        : `press ${at + 1} of ${tape.length}: ${NAMES[tape[at]]}. ${count(lost, "game")} lost.`;
}

/** Plays until the board has had `end` presses, at once. */
function skipTo(end) {
    while (played < end) step();
}

let last = 0;
let behind = 0;

function animate(now) {
    behind = Math.min(behind + now - last, 4 * FRAME_MS);
    last = now;
    while (behind >= FRAME_MS && played < tape.length) {
        behind -= FRAME_MS;
        step();
    }
    machine.draw();
    describe();
    playing = played < tape.length;
    if (playing) requestAnimationFrame(animate);
}

function play() {
    if (STILL.matches) skipTo(tape.length);
    else skipTo(tape.length - SHOWN);
    machine.draw();
    describe();
    if (playing || played === tape.length) return;
    playing = true;
    last = performance.now();
    requestAnimationFrame(animate);
}

function update(next) {
    // A new tape, not a longer one: the server wound it back.
    if (!next.startsWith(tape)) {
        played = 0;
        lost = 0;
        frame = 0;
        newGame();
    }
    tape = next;
    play();
}

// The emulator loads, and the last presses play, once the board is on screen.
const seen = new Promise((resolve) => {
    const watcher = new IntersectionObserver((entries) => {
        if (!entries.some((entry) => entry.isIntersecting)) return;
        watcher.disconnect();
        resolve();
    }, { threshold: 0.5 });
    watcher.observe(canvas);
});

try {
    section.hidden = false;
    await seen;
    [machine, tetris] = await Promise.all([openMachine(canvas), fetchBytes(TETRIS_URL)]);
    newGame();
    // honeypot.html leaves the log it last loaded on the section, and says so.
    section.addEventListener("catches", () => update(section.catches.tape));
    if (section.catches) update(section.catches.tape);
} catch (e) {
    section.hidden = true;
    console.error(`the bots' Tetris did not start: ${e.message}`);
}
