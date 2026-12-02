// Now and then an ASCII cat, kin to the fiddler in the portrait, peeks up
// from the bottom edge, looks around, hums a few notes and ducks back down.

// The tail's two swings. Each pose swaps its own eyes in for the "o.O".
const FRAMES = [
    [
        "  _  ,/|",
        " '\\`o.O'   _",
        "  =(_*_)= (",
        "    )U(  _)",
        "   /   \\(",
        "  (/`-'\\)",
    ],
    [
        "  _  ,/|",
        " '\\`o.O'  _",
        "  =(_*_)=  )",
        "    )U(  _(",
        "   /   \\(",
        "  (/`-'\\)",
    ],
].map((lines) => lines.join("\n"));
const EYES = { ahead: "o.O", askance: "O.o", shut: "-.-", happy: "^.^" };
// One pose per beat once it is up: a look around, a blink, a song, a blink.
const ACT = [
    "ahead", "ahead", "askance", "askance", "ahead", "ahead", "shut", "ahead",
    "happy", "happy", "happy", "happy", "ahead", "shut", "ahead",
];
const NOTES = ["♪", "♫"];

const BEAT_MS = 600;
const RISE_MS = 900;
const NOTE_MS = 2400;
const FIRST = [10, 40]; // seconds before the first visit
const BETWEEN = [60, 180]; // seconds between visits

const seconds = ([min, max]) => (min + Math.random() * (max - min)) * 1000;
const sleep = (ms) => new Promise((done) => setTimeout(done, ms));
const frame = (eyes, swing) => FRAMES[swing].replace("o.O", EYES[eyes]);

/** A left offset along the bottom, in a side margin when one fits the cat. */
function spot(width) {
    const { left, right } = document.body.getBoundingClientRect();
    const edge = document.documentElement.clientWidth;
    const fits = [[0, left], [right, edge]].filter(([a, b]) => b - a >= width);
    const [a, b] = fits.length ? fits[Math.floor(Math.random() * fits.length)] : [0, edge];
    return a + Math.random() * Math.max(0, b - a - width);
}

/** A note that drifts up from the cat's head and fades. */
function sing(cat) {
    const note = document.createElement("span");
    note.className = "cat-note";
    note.textContent = NOTES[Math.floor(Math.random() * NOTES.length)];
    cat.append(note);
    const drift = (Math.random() * 3 - 1).toFixed(2);
    note.animate(
        [{ opacity: 1, transform: "none" }, { opacity: 0, transform: `translate(${drift}em, -4em)` }],
        { duration: NOTE_MS, easing: "ease-out" },
    ).finished.then(() => note.remove());
}

async function visit() {
    const cat = document.createElement("pre");
    cat.className = "cat";
    cat.setAttribute("aria-hidden", "true");
    // Its own text node, so redrawing the cat leaves the notes alone.
    const art = cat.appendChild(document.createTextNode(frame("ahead", 0)));
    document.body.append(cat);
    cat.style.left = `${spot(cat.offsetWidth).toFixed(0)}px`;

    const below = { transform: "translateY(100%)" };
    const up = { transform: "none" };
    await cat.animate([below, up], { duration: RISE_MS, easing: "ease-out" }).finished;
    for (const [beat, eyes] of ACT.entries()) {
        art.data = frame(eyes, beat % 2);
        if (eyes === "happy") sing(cat);
        await sleep(BEAT_MS);
    }
    await cat.animate([up, below], { duration: RISE_MS, easing: "ease-in", fill: "forwards" }).finished;
    cat.remove();
    setTimeout(visit, seconds(BETWEEN));
}

setTimeout(visit, seconds(FIRST));
