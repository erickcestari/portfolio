# erickcestari.dev

My personal website. I write there about the Bitcoin and Lightning bugs I find, and I use it to try things out.

I wrote the web server and the site generator myself, in Rust:

- `jatai`: the web server. It serves static files over HTTP/1.1, HTTP/2 and HTTP/3, and has a honeypot for bots.
- `blog-gen`: turns the posts in `content/` and the pages in `templates/` into HTML in `static/`. It runs on every build.
- `cover-gen`: turns a generated image into a post's cover.
- `chip8-wasm`: my CHIP-8 emulator, [emuchip-8](https://github.com/erickcestari/emuchip-8.rs), compiled to WebAssembly for the 404 page.
- `assets/`: the CSS and JavaScript.

[![The honeypot page, with a chart of the requests caught per day](.github/honeypot.png)](https://erickcestari.dev/honeypot)

## Running it

You need [Rust](https://rustup.rs) and [just](https://github.com/casey/just).

```sh
rustup target add wasm32-unknown-unknown
cp .env.example .env
just run
```

Then open <http://localhost:8080> or <https://localhost:8443>. The certificate in `example/` is self-signed, so the browser will warn you.

Other commands:

- `just blog` regenerates the site. The server loads files when it starts, so restart it to see the changes.
- `just test` runs the tests.
- `just check` checks formatting and lints.

## Writing a post

Create `content/blog/<slug>/index.md`, with a `*-cover.webp` for the post and a `*-card.png` for link previews in the same folder.

To make both files from a generated image, run `just cover image.png <slug> <name>`. It cuts the edges that don't fit in the frame. Add `--keep-x right` or `--keep-y top` to choose the side it keeps.
