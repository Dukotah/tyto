# Credits

## Artwork

The owl-reticle mark and the diagrams in `.github/assets/` are original work for
this project, by its author, and ship under the repository's Apache-2.0 license.
Sources are the `.svg` files; the committed `.png`s are rendered from them by
`scripts/render-assets.sh` because GitHub's image proxy will not load webfonts.

The mark is *Tyto alba*, the barn owl: the heart-shaped facial disc that names
the genus is a passive sensor array, and the bird hunts in the dark on sound
alone. Drawn here as a targeting reticle — sighted, ranged and ticked before
anything is touched.

## Typefaces

Set in two open fonts, used under the SIL Open Font License 1.1. Neither is
redistributed in this repository; `scripts/render-assets.sh` expects them to be
installed locally.

- **Space Grotesk** — Florian Karsten. <https://github.com/floriankarsten/space-grotesk>
- **JetBrains Mono** — JetBrains. <https://github.com/JetBrains/JetBrainsMono>

## Tools

tyto wraps a number of standard open-source security tools through adapters.
They are invoked, not vendored; each remains under its own license and must be
installed separately. See [`NOTICE`](../NOTICE) and
[`docs/LICENSING.md`](LICENSING.md).
