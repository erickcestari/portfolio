// The honeypot's bots at Tetris: the server keeps a tape of key presses, one per
// request caught (jatai's tape.rs), and this replays it from the first.
//
// The same tape must always give the same game, so the seed is fixed and every
// press takes the same number of frames.

const SEED = 1;
const HELD = 6; // frames a key stays down
const PRESS = 40; // frames a press takes in all; the piece falls two or three rows
// A full tape is 55 minutes of play, so the replay runs this many times faster
// until its last few presses, which play at the game's own pace.
const REPLAY_SPEED = 4;
const UNHURRIED = 12;

// The ROM has no game over: pieces go on appearing over a full well. So a game
// is lost once nothing has moved below the rows they appear in for this long.
const TOP = 8 * 64;
const LOST_AFTER = 240;

// The ROM counts the lines cleared in three digits at the top right: where each
// starts, and the CHIP-8 font it draws them in, a hex digit per row of pixels.
const SCORE_AT = [50, 55, 60];
const DIGITS = ["f999f", "26227", "f1f8f", "f1f1f", "99f11", "f8f1f", "f8f9f", "f1244", "f9f9f", "f9f1f"];

const NAMES = { 4: "rotate", 5: "left", 6: "right", 7: "drop" };

const count = (n, what) => `${n} ${what}${n === 1 ? "" : "s"}`;

/** Plays `tape` on `machine`, which runs `tetris`; `press(key, down)` works its keys. */
export function openReplay(machine, press, tetris, tape) {
    let played = 0; // presses the board has had
    let lost = 0; // games
    let lines = 0; // cleared, over all games
    let score = 0; // lines cleared in this game
    let frame = 0; // into the current press
    let quiet = 0; // frames since anything moved below TOP
    let before = null;

    function newGame() {
        score = 0;
        quiet = 0;
        before = null;
        return machine.boot(tetris, SEED);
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
    function stepPress() {
        const key = Number(tape[played]);
        if (frame === 0) press(key, true);
        if (frame === HELD) press(key, false);
        if (!machine.step()) return false;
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
        if (frame < PRESS) return true;

        frame = 0;
        played++;
        if (quiet < LOST_AFTER) return true;
        lost++;
        return newGame();
    }

    const done = () => played === tape.length;

    return {
        /** Starts on an empty board: false if the machine refused. */
        boot: newGame,
        /** Runs a 60th of a second, faster while far from the end: false if the ROM faulted. */
        step() {
            const speed = tape.length - played > UNHURRIED ? REPLAY_SPEED : 1;
            for (let i = 0; i < speed && !done(); i++) {
                if (!stepPress()) return false;
            }
            return true;
        },
        /** Whether every press has been played. */
        done,
        caption() {
            const at = Math.min(played, tape.length - 1);
            return `Press ${at + 1} of ${tape.length}: `
                + `${NAMES[tape[at]]}. ${count(lines, "line")} cleared, ${count(lost, "game")} lost.`;
        },
    };
}
