// The honeypot page's Tetris, played by whoever knocks: the server keeps a tape
// of key presses, one per catch (jatai's tape.rs), and this replays it from the
// first. The machine only runs while a press plays out, so between catches the
// piece hangs in the air, waiting for the next bot.
//
// The same tape must always give the same game, so the seed is fixed and every
// press takes the same number of frames.

import { fetchBytes, openMachine, TETRIS_URL } from "./chip8/machine.js";

const SEED = 1;
const HELD = 6; // frames a key stays down
const PRESS = 40; // frames a press takes in all; the piece falls two or three rows
const FRAME_MS = 1000 / 60;
// A full tape is 55 minutes of play, so the replay runs this many times faster
// until its last few presses, which play at the game's own pace.
const REPLAY_SPEED = 4;
const UNHURRIED = 12;
const STILL = matchMedia("(prefers-reduced-motion: reduce)");

// The ROM has no game over: pieces go on appearing over a full well. So a game
// is lost once nothing has moved below the rows they appear in for this long.
const TOP = 8 * 64;
const LOST_AFTER = 240;

// The ROM counts the lines cleared in three digits at the top right: where each
// starts, and the CHIP-8 font it draws them in, a hex digit per row of pixels.
const SCORE_AT = [50, 55, 60];
const DIGITS = ["f999f", "26227", "f1f8f", "f1f1f", "99f11", "f8f1f", "f8f9f", "f1244", "f9f9f", "f9f1f"];

const NAMES = { 4: "rotate", 5: "left", 6: "right", 7: "drop" };

const section = document.getElementById("hp-bots");
const canvas = document.getElementById("hp-bots-screen");
const caption = document.getElementById("hp-bots-caption");
const replay = document.getElementById("hp-bots-replay");

let machine = null;
let tetris = null;
let tape = ""; // the presses to play
let played = 0; // how many of them the board has had
let lost = 0; // games
let lines = 0; // cleared, over all games
let score = 0; // lines cleared in this game
let frame = 0; // into the current press
let quiet = 0; // frames since anything moved below TOP
let before = null;
let playing = false;
let visible = false; // the board, on screen
let asked = false; // to play, by a visitor whose browser asks for less motion

function newGame() {
    if (!machine.boot(tetris, SEED)) throw new Error(machine.error());
    score = 0;
    quiet = 0;
    before = null;
}

/** Back to an empty board, before the first press. */
function rewind() {
    played = 0;
    lost = 0;
    lines = 0;
    frame = 0;
    newGame();
}

/** The line count on screen; NaN while the ROM is redrawing it. */
function readScore() {
    const display = machine.display();
    const digits = SCORE_AT.map((x) => {
        const rows = [0, 1, 2, 3, 4].map((y) => display.slice(y * 64 + x, y * 64 + x + 4));
        return DIGITS.indexOf(rows.map((row) => parseInt(row.join(""), 2).toString(16)).join(""));
    });
    return digits.includes(-1) ? NaN : Number(digits.join(""));
}

/** One frame of the press at `played`. */
function step() {
    const key = Number(tape[played]);
    if (frame === 0) machine.press(key, true);
    if (frame === HELD) machine.press(key, false);
    if (!machine.step()) throw new Error(machine.error());
    frame++;

    const now = readScore();
    if (now > score) {
        lines += now - score;
        score = now;
    }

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
        : `press ${at + 1} of ${tape.length}: ${NAMES[tape[at]]}. ${count(lines, "line")} cleared, ${count(lost, "game")} lost.`;
}

let last = 0;
let behind = 0;

function animate(now) {
    behind = Math.min(behind + now - last, 4 * FRAME_MS);
    last = now;
    while (behind >= FRAME_MS) {
        behind -= FRAME_MS;
        const speed = tape.length - played > UNHURRIED ? REPLAY_SPEED : 1;
        for (let i = 0; i < speed && played < tape.length; i++) step();
    }
    machine.draw();
    describe();
    playing = visible && played < tape.length;
    if (playing) requestAnimationFrame(animate);
}

function play() {
    if (STILL.matches && !asked) {
        while (played < tape.length) step();
    }
    machine.draw();
    describe();
    if (playing || !visible || played === tape.length) return;
    playing = true;
    last = performance.now();
    requestAnimationFrame(animate);
}

function update(next) {
    // A new tape, not a longer one: the server wound it back.
    if (!next.startsWith(tape)) rewind();
    tape = next;
    play();
}

// The emulator loads once the board is on screen, and the replay waits whenever
// it is not.
const seen = new Promise((resolve) => {
    new IntersectionObserver((entries) => {
        visible = entries.at(-1).isIntersecting;
        if (!visible) return;
        resolve();
        if (tape !== "") play();
    }, { threshold: 0.5 }).observe(canvas);
});

try {
    section.hidden = false;
    await seen;
    [machine, tetris] = await Promise.all([openMachine(canvas), fetchBytes(TETRIS_URL)]);
    newGame();
    replay.addEventListener("click", () => {
        asked = true;
        rewind();
        play();
    });
    replay.hidden = false;
    // honeypot.html leaves the log it last loaded on the section, and says so.
    section.addEventListener("catches", () => update(section.catches.tape));
    if (section.catches) update(section.catches.tape);
} catch (e) {
    section.hidden = true;
    console.error(`the bots' Tetris did not start: ${e.message}`);
}
