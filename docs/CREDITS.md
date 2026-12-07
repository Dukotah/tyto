# Credits

## Artwork

**Nothing in this repository is generated imagery, and nothing in it is drawn
here.** The project ships two pieces of art, both borrowed from sources older
than it, committed as plain text, and credited below. There are no raster or
vector assets in the tree: a diagram in these docs is a diagram, written in
ASCII next to the thing it explains, so it can be read in a terminal, diffed in
a pull request, and never go stale against an image nobody re-rendered.

### The owl

```
  ,___,
 ( o,o )
 /)___(\
  " " "
```

The traditional ASCII owl: folk art of unknown authorship, in circulation since
the Usenet signature era and reproduced in thousands of READMEs, `.plan` files
and mail signatures since. No author has ever been attributable to it, and no
claim is made over it here. If you know who drew it first, open an issue and it
will be credited by name.

It is kept because it is the right bird. *Tyto alba*, the barn owl: the
heart-shaped facial disc that names the genus is a passive sensor array, and the
bird hunts in the dark on sound alone.

### The wordmark

```
   __        __
  / /___  __/ /_____
 / __/ / / / __/ __ \
/ /_/ /_/ / /_/ /_/ /
\__/\__, /\__/\____/
   /____/
```

Rendered once with **FIGlet** and committed as text — the repository does not
depend on FIGlet at build time, and the banner cannot drift from what is
printed.

- **Font: "Slant"** — Glenn Chappell, 3/93, based on "Standard" by Glenn
  Chappell & Ian Chai. Shipped with FIGlet since release 2.1 and distributed in
  Debian's `figlet` package as `/usr/share/figlet/slant.flf`. The font's own
  header grants permission to modify it provided the modifier is named; it is
  not modified here, and it is not vendored — only its output is.
- **FIGlet** — <http://www.figlet.org>. To re-render:
  `figlet -f slant tyto`.

## Typefaces

None. There is no webfont, no font file and no font dependency anywhere in the
tree; everything renders in whatever monospace face the reader already has.

## Tools

tyto wraps a number of standard open-source security tools through adapters.
They are invoked, not vendored; each remains under its own license and must be
installed separately. See [`NOTICE`](../NOTICE) and
[`docs/LICENSING.md`](LICENSING.md).
