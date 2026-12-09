// Keyboard shortcuts: j / k step through the post list, t switches theme,
// ? lists these, Esc closes the list.

const HELP = `+-- keys ---------------------------+
|                                   |
|   j  k    next / previous post    |
|   t       switch theme            |
|   ?       this list               |
|   esc     close                   |
|                                   |
+-----------------------------------+`;

/** Moves focus to the next (+1) or previous (-1) post the list is showing. */
function step(by) {
    const posts = [...document.querySelectorAll(".ledger-row:not([hidden]) .ledger-title")];
    if (posts.length === 0) return false;
    const at = posts.indexOf(document.activeElement);
    const next = at === -1 ? 0 : Math.min(posts.length - 1, Math.max(0, at + by));
    posts[next].focus();
    return true;
}

let help = null;

function toggleHelp() {
    if (!help) {
        help = document.createElement("dialog");
        help.className = "keys-help";
        help.setAttribute("aria-label", "Keyboard shortcuts");
        const art = document.createElement("pre");
        art.textContent = HELP;
        help.append(art);
        // A click on the backdrop lands on the dialog itself: close.
        help.addEventListener("click", (event) => {
            if (event.target === help) help.close();
        });
        document.body.append(help);
    }
    if (help.open) help.close();
    else help.showModal();
}

addEventListener("keydown", (event) => {
    if (event.defaultPrevented || event.ctrlKey || event.metaKey || event.altKey) return;
    if (event.target.closest?.("input, textarea, select, [contenteditable]")) return;

    let handled = true;
    switch (event.key) {
        case "j":
            handled = step(1);
            break;
        case "k":
            handled = step(-1);
            break;
        case "t":
            document.querySelector(".theme-toggle")?.click();
            break;
        case "?":
            toggleHelp();
            break;
        default:
            handled = false;
    }
    if (handled) event.preventDefault();
});
