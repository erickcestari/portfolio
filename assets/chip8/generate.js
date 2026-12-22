// Writes a CHIP-8 program from a string: the 404 page seeds it with the path
// nobody could find, so every wrong address has its own, the same each time.
//
// A program is a cast of two to four actors sharing one loop, each with its own
// registers and sprite: some cross the screen, some leave trails or curtains,
// one follows the keypad, one runs random code. A paced loop plays them, and
// starts over before trails fill the screen. Only one of the cast may leave
// them: two soon dissolve into static, and then every program looks the same.
//
// Random bytes would fault on their first unknown opcode, so everything here
// picks whole instructions that cannot fault: no calls, no writes to memory,
// and I always on a sprite.

const START = 0x200;
// Actors share V0 to VC. VD counts the passes, VE is scratch and VF holds flags.
const REGISTERS = 13;
const PASSES = 0xd;
const SCRATCH = 0xe;

/** A generator of 32-bit integers seeded by `text` (cyrb128 into sfc32). */
function generator(text) {
    let [a, b, c, d] = [1779033703, 3144134277, 1013904242, 2773480762];
    for (let i = 0; i < text.length; i++) {
        const k = text.charCodeAt(i);
        a = b ^ Math.imul(a ^ k, 597399067);
        b = c ^ Math.imul(b ^ k, 2869860233);
        c = d ^ Math.imul(c ^ k, 951274213);
        d = a ^ Math.imul(d ^ k, 2716044179);
    }
    const next = () => {
        const t = (((a + b) | 0) + d) | 0;
        d = (d + 1) | 0;
        a = b ^ (b >>> 9);
        b = (c + (c << 3)) | 0;
        c = (((c << 21) | (c >>> 11)) + t) | 0;
        return t >>> 0;
    };
    for (let i = 0; i < 15; i++) next(); // spreads a short seed over the state
    return next;
}

// ---- Sprites: a list of rows, 8 pixels each ----

const reverse = (row) => {
    let out = 0;
    for (let bit = 0; bit < 8; bit++) if (row & (1 << bit)) out |= 0x80 >> bit;
    return out;
};
const mirror = (half) => (half << 4) | reverse(half << 4);

const SPRITES = [
    // An invader: random, the same on both sides.
    (below) => Array.from({ length: 5 + below(7) }, () => mirror(below(16))),
    // A snowflake: the same upside down too.
    (below) => {
        const top = Array.from({ length: 4 }, () => mirror(below(16)));
        return [...top, ...top.toReversed()];
    },
    // A box, hollow or with a core.
    (below) => {
        const side = below(2) ? 0x81 : 0x99;
        return [0xff, 0x81, side, side, 0x81, 0xff];
    },
    // A ball.
    () => [0x3c, 0x7e, 0xff, 0xff, 0x7e, 0x3c],
    // A tile of dither.
    (below) => {
        const row = [0xaa, 0xcc, 0x88, 0x92][below(4)];
        return Array.from({ length: 4 + below(5) }, (_, i) => (i % 2 ? reverse(row) : row));
    },
    // A brush: a dot or a short dash.
    (below) => [[0x80], [0xc0, 0xc0], [0xf0], [0x80, 0x40, 0x20]][below(4)],
    // Raw noise.
    (below) => Array.from({ length: 3 + below(6) }, () => 1 + below(255)),
];

// ---- Actors ----

// Each claims `registers` of them, given as `v`, and returns the code that sets
// it up and the code that plays one pass. One that leaves trails also says how
// much `ink` it lays, in pixels a pass. `p` is the program being written.

/** Crosses the screen, erased from one place as it is drawn in the next. */
const walker = {
    registers: 2,
    write(p, [x, y]) {
        const s = p.sprite();
        const setup = [p.set(x, p.below(256)), p.set(y, p.below(256)), s.load, s.draw(x, y)];
        const pass = [s.load, s.draw(x, y), p.add(x, p.step(3)), p.add(y, p.step(2)), s.draw(x, y)];
        return { setup, pass };
    },
};

/** Moves with a speed that itself changes, in swoops, with or without a trail. */
const comet = (trail) => ({
    registers: 4,
    paints: trail,
    write(p, [x, y, dx, dy]) {
        const s = p.sprite();
        const setup = [p.set(x, p.below(256)), p.set(y, p.below(256)),
            p.set(dx, p.step(4)), p.set(dy, p.step(4)), s.load, s.draw(x, y)];
        const pass = [s.load, ...(trail ? [] : [s.draw(x, y)]),
            p.add(p.below(2) ? dx : dy, p.step(1)), p.addTo(x, dx), p.addTo(y, dy), s.draw(x, y)];
        return { setup, pass, ink: trail ? s.ink : 0 };
    },
});

/** Lays a row of copies each pass, a little further on, into curtains and weaves. */
const curtain = {
    registers: 2,
    paints: true,
    write(p, [x, y]) {
        const s = p.sprite();
        const copies = 2 + p.below(6);
        const setup = [p.set(x, p.below(256)), p.set(y, p.below(256))];
        const across = [p.add(x, 5 + p.below(12)), p.add(y, p.below(3) ? 0 : p.step(4))];
        const pass = [s.load, p.set(SCRATCH, copies),
            p.repeat([s.draw(x, y), ...across, p.add(SCRATCH, -1), p.unless(SCRATCH, 0)]),
            p.add(x, p.step(3)), p.add(y, p.step(5))];
        return { setup, pass, ink: s.ink * copies };
    },
};

/** Follows W, A, S and D. It moves a copy of its place, so it blinks out for only
 *  the moment between erasing and drawing. */
const pilot = {
    registers: 4,
    write(p, [x, y, nextX, nextY]) {
        const s = p.sprite();
        const speed = 1 + p.below(3);
        // Set once, so that starting over leaves it where the visitor put it.
        const once = [p.set(x, 28), p.set(y, 12), p.set(nextX, 28), p.set(nextY, 12)];
        const setup = [s.load, s.draw(x, y)];
        // Skips the move when its key is up: ExA1.
        const steer = (key, v, by) => [p.set(SCRATCH, key), 0xe0a1 | (SCRATCH << 8), p.add(v, by)];
        const pass = [...steer(0x5, nextY, -speed), ...steer(0x8, nextY, speed),
            ...steer(0x7, nextX, -speed), ...steer(0x9, nextX, speed),
            s.load, s.draw(x, y), p.copy(x, nextX), p.copy(y, nextY), s.draw(x, y)];
        return { once, setup, pass };
    },
};

/** Runs random code on its registers, but always draws and moves on first: a
 *  sprite redrawn in place erases itself, as drawing is XOR. */
const soup = {
    registers: 4,
    paints: true,
    write(p, v) {
        const any = () => v[p.below(v.length)];
        const sprites = [p.sprite(), p.sprite()];
        let s = sprites[0];
        const setup = v.map((r) => p.set(r, p.below(256)));
        const pass = [s.load, s.draw(v[0], v[1]), p.add(v[0], p.step(8))];
        const draw = () => s.draw(any(), any());
        const drift = () => p.add(any(), p.step(8));
        const combine = () => 0x8000 | (any() << 8) | (any() << 4) | [0, 1, 2, 3, 4, 5, 6, 7, 0xe][p.below(9)];
        const skip = () => [0x3000, 0x4000][p.below(2)] | (any() << 8) | p.below(256);
        for (let n = 6 + p.below(12); n > 0; n--) {
            pass.push([draw, draw, drift, drift, drift, combine, skip][p.below(7)]());
        }
        s = sprites[1];
        pass.push(p.copy(v[0], v[0])); // a no-op, for a last skip to take
        pass.push(s.load, draw(), drift());
        const draws = pass.filter((op) => op >> 12 === 0xd).length;
        return { setup, pass, ink: draws * Math.max(...sprites.map((sprite) => sprite.ink)) };
    },
};

const CAST = [walker, walker, comet(false), comet(true), curtain, curtain, pilot, soup];

// Pixels to lay before starting over, about half the screen, and the passes
// that may take.
const INK = 1000;
const FEWEST_PASSES = 16;
const MOST_PASSES = 255;

// ---- The program ----

/** The program `text` seeds: its ROM bytes, and whether the keypad steers it. */
export function generate(text) {
    const next = generator(text);
    const below = (n) => next() % n;
    const code = [];
    const data = [];
    const here = () => START + code.length * 2;

    // Code is opcodes, plus functions called once their address is known. Sprites
    // follow the code, so what loads them is patched when the code is complete.
    const loads = [];
    const emit = (parts) => {
        for (const part of parts) {
            if (typeof part === "function") part();
            else code.push(part);
        }
    };
    const set = (v, value) => 0x6000 | (v << 8) | (value & 0xff);
    const unless = (v, value) => 0x3000 | (v << 8) | value; // skips the next one
    const p = {
        below,
        set,
        unless,
        add: (v, by) => 0x7000 | (v << 8) | (by & 0xff),
        addTo: (v, other) => 0x8004 | (v << 8) | (other << 4),
        copy: (v, other) => 0x8000 | (v << 8) | (other << 4),
        /** Up to `most` either way, never 0. */
        step: (most) => (1 + below(most)) * (below(2) ? 1 : -1),
        /** `parts`, the last one a skip that ends the repetition. */
        repeat: (parts) => () => {
            const top = here();
            emit([...parts, 0x1000 | top]);
        },
        sprite() {
            const rows = SPRITES[below(SPRITES.length)](below);
            const at = data.length;
            data.push(...rows);
            return {
                ink: rows.reduce((sum, row) => sum + row.toString(2).replaceAll("0", "").length, 0),
                load: () => {
                    loads.push(code.length);
                    code.push(0xa000 | at);
                },
                draw: (x, y) => 0xd000 | (x << 8) | (y << 4) | rows.length,
            };
        },
    };

    const actors = [];
    const parts = [];
    let free = 0;
    const size = 2 + below(3);
    while (actors.length < size) {
        const actor = CAST[below(CAST.length)];
        const taken = (actor.paints && actors.some((other) => other.paints))
            || (actor === pilot && actors.includes(pilot));
        if (taken) continue;
        const v = Array.from({ length: actor.registers }, () => free++);
        if (free > REGISTERS) break;
        actors.push(actor);
        parts.push(actor.write(p, v));
    }
    const steered = actors.includes(pilot);
    const ink = parts.reduce((sum, part) => sum + (part.ink ?? 0), 0);
    const passes = Math.min(MOST_PASSES, Math.max(FEWEST_PASSES, Math.round(INK / ink)));

    for (const { once } of parts) emit(once ?? []);
    const start = here();
    emit([0x00e0, set(PASSES, passes)]);
    for (const { setup } of parts) emit(setup);

    // The timer runs from the top of the loop, so a pass takes the same time
    // however much it does, and the screen does not strobe.
    const loop = here();
    emit([set(SCRATCH, steered ? 4 : 5 + below(12)), 0xf015 | (SCRATCH << 8)]);
    for (const { pass } of parts) emit(pass);
    const wait = here();
    emit([0xf007 | (SCRATCH << 8), unless(SCRATCH, 0), 0x1000 | wait]);
    emit([p.add(PASSES, -1), unless(PASSES, 0), 0x1000 | loop, 0x1000 | start]);

    for (const at of loads) code[at] += here();
    return {
        bytes: Uint8Array.from([...code.flatMap((op) => [op >> 8, op & 0xff]), ...data]),
        steered,
    };
}
