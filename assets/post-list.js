// The post list's small behaviours.
//
// Titles flicker under the pointer, or keyboard focus, like an input under a
// fuzzer: a few characters take a random bit flip, fewer each frame, until
// the title settles back to itself. Not for readers who ask for less motion.
//
// The tags filter the list: a click on "eclair", "OOM", "BOLT 2" or "fixed" shows only
// the posts that share it, and the address keeps it (?tag=eclair), so a
// filtered list can be shared or reloaded.

const FRAMES = 7;
const FRAME_MS = 45;
const STILL = matchMedia("(prefers-reduced-motion: reduce)");

/** `text` with up to `flips` characters each flipped in one of their low six
 *  bits. Spaces, non-ASCII and any flip that would leave printable ASCII are
 *  skipped, so the line never shows a control or blank glyph. */
function mutate(text, flips) {
    const chars = [...text];
    for (let n = 0; n < flips; n++) {
        const i = Math.floor(Math.random() * chars.length);
        const code = chars[i].charCodeAt(0);
        const flipped = code ^ (1 << Math.floor(Math.random() * 6));
        if (code > 0x20 && code < 0x7f && flipped > 0x20 && flipped < 0x7f) {
            chars[i] = String.fromCharCode(flipped);
        }
    }
    return chars.join("");
}

function flickerOnArrival(row) {
    const title = row.querySelector(".post-list-title");
    const text = title.firstChild;
    if (!(text instanceof Text)) return;
    const original = text.data;
    let timer = 0;
    const flicker = () => {
        if (timer || STILL.matches) return;
        let frame = 0;
        timer = setInterval(() => {
            frame++;
            if (frame > FRAMES) {
                clearInterval(timer);
                timer = 0;
                text.data = original;
                return;
            }
            text.data = mutate(original, FRAMES - frame + 1);
        }, FRAME_MS);
    };
    row.addEventListener("mouseenter", flicker);
    title.addEventListener("focus", () => {
        if (title.matches(":focus-visible")) flicker();
    });
}

// ---- Filter by tag ----

/** The tags as buttons: blog-gen writes them as text, so they read as plain
 *  labels where this script does not run. */
function tagButtons(rows) {
    for (const tag of rows.flatMap((row) => [...row.querySelectorAll(".post-list-tag")])) {
        const button = document.createElement("button");
        button.type = "button";
        button.className = tag.className;
        button.dataset.tag = tag.dataset.tag;
        button.textContent = tag.textContent;
        button.setAttribute("aria-pressed", "false");
        tag.replaceWith(button);
    }
}

function filterBy(rows, tags, status) {
    const known = new Set(tags.map((t) => t.dataset.tag));

    const apply = (tag) => {
        const active = known.has(tag) ? tag : null;
        let shown = 0;
        for (const row of rows) {
            row.hidden = active !== null && !row.querySelector(`[data-tag="${CSS.escape(active)}"]`);
            if (!row.hidden) shown++;
        }
        for (const t of tags) t.setAttribute("aria-pressed", String(t.dataset.tag === active));

        status.hidden = active === null;
        if (active !== null) {
            const clear = document.createElement("button");
            clear.type = "button";
            clear.className = "post-list-filter-clear";
            clear.textContent = "x clear";
            clear.addEventListener("click", () => apply(null));
            status.replaceChildren(`showing ${active}: ${shown} of ${rows.length} `, clear);
        }

        const url = new URL(location.href);
        if (active === null) url.searchParams.delete("tag");
        else url.searchParams.set("tag", active);
        history.replaceState(null, "", url);
    };

    // A second click on the active tag clears it.
    for (const t of tags) {
        t.addEventListener("click", () => {
            apply(t.getAttribute("aria-pressed") === "true" ? null : t.dataset.tag);
        });
    }
    apply(new URLSearchParams(location.search).get("tag"));
}

const rows = [...document.querySelectorAll(".post-list-row")];
rows.forEach(flickerOnArrival);

const list = document.querySelector(".post-list");
if (list) {
    tagButtons(rows);
    const status = document.createElement("p");
    status.className = "post-list-filter";
    status.setAttribute("role", "status");
    list.before(status);
    filterBy(rows, [...list.querySelectorAll(".post-list-tag")], status);
}
