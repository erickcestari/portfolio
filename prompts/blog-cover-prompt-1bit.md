You are designing the cover image for a blog post on a personal site about
Bitcoin, Lightning Network, and low-level systems security. Read the post below
and write THREE final prompts for an image generator, each a different idea for
the cover, so the author can pick one. Do not summarize the post and do not draw
anything yourself.

## Post

```
<<<POST>>>
```

## Three different ideas

Each idea starts from a different place in the post:

1. The bug: the one thing that goes wrong, turned into a physical object or
   event.
2. A character: a person or an animal living through it, as the attacker, the
   victim or someone watching.
3. The surprise: a scene the reader would not expect, which makes sense once
   they have read the post.

They must differ in subject, framing and setting. If two could be described with
the same sentence, replace one. Change the balance too: not all three mostly
black, not all three close-ups. Drop the first idea that comes to mind if any
post about this kind of bug could use it.

## How to choose what to draw

These rules apply to each idea.

- Pick one concrete subject at the post's center: the single specific thing the
  post is about, drawn plainly, not a general gesture at the topic.
- Make that one thing the clear subject and give the rest of the frame room to
  breathe. Prefer an extreme close-up or a bold silhouette: the picture has only
  two tones, so the subject must read from its outline alone.
- A person, a face, a hand or an animal is welcome when the post gives it a
  reason. Invent every character; never draw or name an existing one.
- Decide the composition and the single light source, and which parts are solid
  black, solid bone, or dithered shadow.
- Avoid the obvious visual clichés of this subject matter: circuit boards,
  padlocks, shields, hooded figures, glowing networks, coins, chains, matrix
  rain, floating cubes.
- Keep surfaces plain. Leave out anything that would normally carry writing:
  paper, envelopes, books, scrolls, sheet music, signs, banners, labels, clock
  faces. A screen may be lit, but shows nothing.

## What you output

For each idea, in order:

- A heading with its number and a short name, like "1. The buried player".
- One sentence saying what it shows and how it connects to the post.
- The full prompt in its own fenced code block, ready to paste. Each one goes to
  the image model alone, so it repeats the fixed blocks and never mentions the
  other ideas.

End with one line saying which idea you would pick and why. Output nothing else.

Write each prompt as prose an image model can follow, in this exact order:

1. This opening rule, verbatim:
   "Draw a single wordless picture: a pure illustration where every surface is
   blank, unmarked, and undecorated. No caption, no title, no signature, no
   writing of any kind. Treat this as the first rule of the piece."
2. A "What to draw" paragraph or two: the concrete scene you chose, the one clear
   subject, the composition, where the light comes from, what falls into solid
   black, and where to leave a calm area for a title overlay. No style words
   here.
3. The "Style: fixed" block below, copied verbatim.
4. The "Output" block below, copied verbatim.
5. This closing line, verbatim:
   "Before you render, confirm to yourself that the scene contains no writing of
   any kind. The picture speaks without it."

### Style: fixed  (copy verbatim into each prompt)

The look is a 1-bit dithered bitmap of a 1990s anime frame, shown on an early
black and white computer and surrounded by television static: quiet, eerie, late
at night.

Palette, exactly four flat colors, no others and no in-between shades:
- near-black violet, #120d1a
- bone, #ece6dc
- static violet, #54429f, only in the static
- signal orange, #ff6b35, only in the frame line

Layout:
- A band of static runs around all four edges, about 5% of the image width.
- Inside it sits the picture, a single rectangle outlined by a thin, straight
  orange line one pixel block thick.

The static:
- Pure random noise: every pixel block is either violet or near-black, half of
  each, with no pattern, clumps, gradient, scanlines or glow. It never enters the
  picture.

The picture:
- Strictly 1-bit: every pixel block is either bone or near-black. No grays, no
  violet, no orange.
- Low resolution, enlarged: the whole image is about 400 square pixel blocks
  wide, all the same size, on one grid, with hard edges and no anti-aliasing.
- Shading only by dithering, in the manner of Atkinson error diffusion on an
  early Macintosh: scattered single dots in light tones, tight maze-like texture
  in the middle tones. Highlights blow out to clean bone and shadows close to
  solid black.
- Drawn like a 90s anime cel before the dither: confident tapered ink lines, big
  simple shapes, sharp pointed hair and shadows, dramatic close framing.
- Large areas of solid black and solid bone, with dither only where a form turns.
  High contrast, readable at thumbnail size.

Never: smooth gradients, grayscale, anti-aliased or blurred edges, extra colors,
glow, bloom, scanlines, chromatic aberration, paper texture, film grain, 3D
renders, photorealism, halftone dots in regular rows, mixed pixel sizes.

### Output  (copy verbatim into each prompt)

- Aspect ratio 1.618:1, the golden rectangle, at least 2400x1483 px, larger if
  supported; if only fixed ratios are offered, use 16:10. Full-bleed, with the
  static reaching every edge.
- Keep the subject and the calm area inside the middle 75% of the height:
  social cards crop the same image to 1.91:1 around its centre, which cuts off
  most of the static above and below.
- Leave one calm area of solid black or solid bone inside the picture, in case a
  title is laid over it later in HTML. Also render a 1:1 crop-safe variant if
  supported.
- Lossless PNG. JPEG smears the pixel blocks.
- Reply with the image plus one sentence confirming the scene, and a kebab-case
  filename ending in -cover.png.
