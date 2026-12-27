// Plays Tetris, or a ROM the visitor loads, on the 404 page: timing and input live here, the
// machine and its screen in machine.js, the game the bots play in replay.js.

import { generate } from "./generate.js";
import { fetchBytes, openMachine, TETRIS_URL } from "./machine.js";
import { openReplay } from "./replay.js";

const FRAME_MS = 1000 / 60;
// Frames of debt to catch up after a stall before dropping the rest.
const MAX_CATCH_UP = 4;

// [CHIP-8 key, KeyboardEvent.code, label]: the COSMAC VIP keypad, row by row, laid over the
// same block of a QWERTY keyboard.
const KEYPAD = [
    [0x1, "Digit1", "1"], [0x2, "Digit2", "2"], [0x3, "Digit3", "3"], [0xC, "Digit4", "4"],
    [0x4, "KeyQ", "Q"], [0x5, "KeyW", "W"], [0x6, "KeyE", "E"], [0xD, "KeyR", "R"],
    [0x7, "KeyA", "A"], [0x8, "KeyS", "S"], [0x9, "KeyD", "D"], [0xE, "KeyF", "F"],
    [0xA, "KeyZ", "Z"], [0x0, "KeyX", "X"], [0xB, "KeyC", "C"], [0xF, "KeyV", "V"],
];

// How a ROM is played: the legend to show, and the keypad keys the arrows stand for. ROMs read
// the keypad each their own way, so one the visitor loads has none.
const arrows = (up, left, down, right) =>
    new Map([["ArrowUp", up], ["ArrowLeft", left], ["ArrowDown", down], ["ArrowRight", right]]);
const TETRIS_KEYS = {
    legend: "Q rotates, W moves left, E moves right and A drops. The arrow keys work too.",
    arrows: arrows(0x4, 0x5, 0x7, 0x6),
};
const STEER_KEYS = {
    legend: "You control one of these. Move it with W, A, S and D or the arrow keys.",
    arrows: arrows(0x5, 0x7, 0x8, 0x9),
};

const container = document.getElementById("chip8");
const canvas = document.getElementById("chip8-screen");
const keypad = document.getElementById("chip8-keypad");
const romInput = document.getElementById("chip8-rom");
const resetButton = document.getElementById("chip8-reset");
const botsButton = document.getElementById("chip8-bots");
const errorLine = document.getElementById("chip8-error");
const legend = document.getElementById("chip8-legend");
const legendText = document.getElementById("chip8-legend-text");
const botsNote = document.getElementById("chip8-bots-note");
const pathLine = document.getElementById("run-path");
const pathButton = document.getElementById("run-path-run");

let machine;
const { bytes, steered } = generate(location.pathname);
const pathRom = { name: location.pathname, bytes, keys: steered ? STEER_KEYS : undefined };
let rom = null; // { name, bytes, keys, tape } of the ROM on screen, kept for reset
let replay = null; // of rom.tape, if it has one: the bots play and the visitor watches
let running = false;

function halt(message) {
    running = false;
    errorLine.textContent = message;
}

function boot(next) {
    releaseKeys();
    replay = next.tape ? openReplay(machine, press, next.bytes, next.tape) : null;
    const [seed] = crypto.getRandomValues(new Uint32Array(1));
    if (!(replay ? replay.boot() : machine.boot(next.bytes, seed))) {
        halt(`${next.name}: ${machine.error()}`);
        return;
    }
    rom = next;
    legendText.textContent = replay?.caption() ?? rom.keys?.legend ?? "";
    legend.hidden = legendText.textContent === "";
    botsNote.hidden = !replay;
    botsButton.textContent = replay ? "Play it yourself" : "Make the honeypot bots play";
    pathButton.textContent = rom === pathRom ? "back to Tetris" : "run it";
    errorLine.textContent = "";
    behind = 0;
    running = true;
}

// ---- Input: physical keys, the on-screen keypad and the bots share one press path.

const keyByCode = new Map(KEYPAD.map(([key, code]) => [code, key]));
const buttonByKey = new Map();

function press(key, down) {
    machine?.press(key, down);
    buttonByKey.get(key).classList.toggle("chip8-down", down);
}

function releaseKeys() {
    KEYPAD.forEach(([key]) => press(key, false));
}

/** A press by the visitor, whose keys do nothing while the bots play. */
function visitorPress(key, down) {
    if (!replay) press(key, down);
}

for (const [key, , label] of KEYPAD) {
    const button = document.createElement("button");
    button.type = "button";
    button.className = "chip8-key";
    button.setAttribute("aria-label", `key ${key.toString(16).toUpperCase()}`);
    button.innerHTML = `<span>${key.toString(16).toUpperCase()}</span><kbd>${label}</kbd>`;
    button.addEventListener("pointerdown", (e) => {
        button.setPointerCapture(e.pointerId);
        visitorPress(key, true);
    });
    button.addEventListener("pointerup", () => visitorPress(key, false));
    button.addEventListener("pointercancel", () => visitorPress(key, false));
    // Focused by Tab, the button is held for as long as Enter or Space is.
    button.addEventListener("keydown", (e) => {
        if (e.key !== "Enter" && e.key !== " ") return;
        e.preventDefault();
        visitorPress(key, true);
    });
    button.addEventListener("keyup", (e) => {
        if (e.key === "Enter" || e.key === " ") visitorPress(key, false);
    });
    button.addEventListener("blur", () => visitorPress(key, false));
    buttonByKey.set(key, button);
    keypad.append(button);
}

const keyFor = (code) => keyByCode.get(code) ?? rom?.keys?.arrows.get(code);

addEventListener("keydown", (e) => {
    const key = keyFor(e.code);
    // Leave shortcuts such as Ctrl+R alone, and the keys themselves if they play nothing.
    if (key === undefined || !running || replay || e.ctrlKey || e.metaKey || e.altKey) return;
    e.preventDefault();
    visitorPress(key, true);
});
addEventListener("keyup", (e) => {
    const key = keyFor(e.code);
    if (key !== undefined) visitorPress(key, false);
});
// A key released while the page is in the background never sends keyup.
addEventListener("blur", () => { if (!replay) releaseKeys(); });

// ---- Controls

romInput.addEventListener("change", async () => {
    const [file] = romInput.files;
    romInput.value = ""; // so picking the same file again still fires
    if (file) boot({ name: file.name, bytes: new Uint8Array(await file.arrayBuffer()) });
});
resetButton.addEventListener("click", () => boot(rom));

/** The honeypot's tape of key presses, "" while it has caught nothing. */
async function fetchTape() {
    const response = await fetch("/honeypot.json", { cache: "no-store" });
    if (!response.ok) throw new Error(`/honeypot.json: HTTP ${response.status}`);
    return (await response.json()).tape;
}

function offerBots(tetris) {
    botsButton.addEventListener("click", async () => {
        if (replay) {
            boot(tetris);
            return;
        }
        botsButton.disabled = true;
        try {
            const tape = await fetchTape();
            if (tape) boot({ name: "the bots' Tetris", bytes: tetris.bytes, tape });
            else errorLine.textContent = "My honeypot hasn't caught any bots yet.";
        } catch (e) {
            errorLine.textContent = "Couldn't load the requests from the honeypot.";
            console.error(`the bots' game did not load: ${e.message}`);
        } finally {
            botsButton.disabled = false;
        }
    });
}

// ---- The program the missing path seeds: run it, keep it, or miss another page.

// In the address, starts the path's program instead of Tetris.
const RUN = "#run";

function offerPath(tetris) {
    pathButton.addEventListener("click", () => {
        boot(rom === pathRom ? tetris : pathRom);
        canvas.scrollIntoView({ block: "nearest" });
    });
    document.getElementById("run-path-another").addEventListener("click", () => {
        const [id] = crypto.getRandomValues(new Uint32Array(1));
        location.assign(`/${id.toString(16).padStart(8, "0")}${RUN}`);
    });
    document.getElementById("run-path-save").addEventListener("click", () => {
        const link = document.createElement("a");
        link.href = URL.createObjectURL(new Blob([pathRom.bytes]));
        link.download = `${location.pathname.split(/[^\w-]+/).filter(Boolean).join("-") || "path"}.ch8`;
        link.click();
        setTimeout(() => URL.revokeObjectURL(link.href), 1000);
    });
    pathLine.hidden = false;
    if (location.hash === RUN) boot(pathRom);
}

// ---- Main loop: fixed 60 Hz frames whatever the display's refresh rate.

let last = performance.now();
let behind = 0;

function frame(now) {
    if (running) {
        behind = Math.min(behind + now - last, MAX_CATCH_UP * FRAME_MS);
        while (running && behind >= FRAME_MS) {
            behind -= FRAME_MS;
            if (!(replay ?? machine).step()) halt(`${rom.name} halted: ${machine.error()}`);
        }
        machine.draw();
        if (replay) {
            legendText.textContent = replay.caption();
            if (replay.done()) running = false;
        }
    }
    last = now;
    requestAnimationFrame(frame);
}

try {
    let tetris;
    [machine, tetris] = await Promise.all([openMachine(canvas), fetchBytes(TETRIS_URL)]);
    const bundled = { name: "Tetris", bytes: tetris, keys: TETRIS_KEYS };
    boot(bundled);
    if (!running) throw new Error(errorLine.textContent);

    container.hidden = false;
    offerBots(bundled);
    offerPath(bundled);
    requestAnimationFrame(frame);
} catch (e) {
    console.error(`CHIP-8 did not start: ${e.message}`);
}
