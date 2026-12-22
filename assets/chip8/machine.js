// An emuchip-8 machine on a canvas: the WebAssembly module (chip8-wasm/) and the
// painting of its screen. Timing and keys belong to the page that runs it: the
// 404 page (chip8.js) or the honeypot's (bots.js).

const WASM_URL = "/chip8/chip8.wasm";
export const TETRIS_URL = "/chip8/tetris.ch8";

export async function fetchBytes(url) {
    const response = await fetch(url);
    if (!response.ok) throw new Error(`${url}: HTTP ${response.status}`);
    return new Uint8Array(await response.arrayBuffer());
}

/** Lit pixels in the canvas's CSS color, dark ones transparent over its background. */
function painter(canvas, width, height) {
    canvas.width = width;
    canvas.height = height;
    const ctx = canvas.getContext("2d");
    const image = ctx.createImageData(width, height);
    const pixels = new Uint32Array(image.data.buffer);
    let lit = 0;
    let shown = null;

    const paint = () => {
        for (let i = 0; i < pixels.length; i++) pixels[i] = shown[i] ? lit : 0;
        ctx.putImageData(image, 0, 0);
    };
    const readLitColor = () => {
        const [r, g, b] = getComputedStyle(canvas).color.match(/\d+/g).map(Number);
        lit = ((255 << 24) | (b << 16) | (g << 8) | r) >>> 0; // RGBA bytes, little-endian
        // A machine at rest is not redrawn by its page.
        if (shown) paint();
    };
    readLitColor();
    new MutationObserver(readLitColor).observe(document.documentElement, { attributeFilter: ["data-theme"] });
    matchMedia("(prefers-color-scheme: dark)").addEventListener("change", readLitColor);

    return (display) => {
        shown = display.slice(); // the view goes stale when wasm memory grows
        paint();
    };
}

export async function openMachine(canvas) {
    const { instance } = await WebAssembly.instantiateStreaming(fetch(WASM_URL));
    const wasm = instance.exports;
    const size = wasm.display_width() * wasm.display_height();
    const paint = painter(canvas, wasm.display_width(), wasm.display_height());

    /** The framebuffer, one byte per pixel: valid until the next call. */
    const display = () => new Uint8Array(wasm.memory.buffer, wasm.display_ptr(), size);

    return {
        /** Boots `bytes`, its random numbers drawn from `seed`: false if refused. */
        boot(bytes, seed) {
            // Views over wasm memory go stale when it grows, so take them right after each call.
            const ptr = wasm.rom_buffer(bytes.length);
            new Uint8Array(wasm.memory.buffer, ptr, bytes.length).set(bytes);
            return Boolean(wasm.load(seed));
        },
        /** Runs a 60th of a second: false if the ROM faulted. */
        step: () => Boolean(wasm.step_frame()),
        /** Why `boot` or `step` last returned false. */
        error: () => new TextDecoder().decode(new Uint8Array(wasm.memory.buffer, wasm.error_ptr(), wasm.error_len())),
        press: (key, down) => wasm.set_key(key, down ? 1 : 0),
        display,
        draw: () => paint(display()),
    };
}
