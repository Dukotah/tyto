#!/usr/bin/env bash
# Render the repo's SVG artwork to the PNGs the README embeds.
#
# GitHub renders README images through a proxy that will not load webfonts, so
# the SVGs are rasterised here, where the real typefaces are available, and the
# PNGs are committed next to their sources. Edit the SVG, re-run this, commit both.
#
# Needs: rsvg-convert (librsvg2-bin), plus Space Grotesk and JetBrains Mono
# installed for the user running it. Both are OFL; see docs/CREDITS.md.
set -euo pipefail

cd "$(dirname "$0")/.."
A=.github/assets

command -v rsvg-convert >/dev/null || {
  echo "rsvg-convert not found — install librsvg2-bin" >&2; exit 1; }

for f in "Space Grotesk" "JetBrains Mono"; do
  fc-list : family 2>/dev/null | grep -qi "${f}" || \
    echo "warning: '${f}' is not installed; text will render in a fallback face" >&2
done

render() { # svg  width  [extra args]
  local src="$A/$1.svg" out="$A/$1.png" w="$2"; shift 2
  rsvg-convert -w "$w" "$@" "$src" -o "$out"
  echo "  $out  ($(identify -format '%wx%h' "$out" 2>/dev/null || echo "${w}w"))"
}

echo "rendering artwork:"
render hero   2560                    # README banner, 2x of 1280
render loop   2560                    # the plan -> guard -> act -> observe loop
render range  2000                    # the proving-ground range map
render social 1280                    # GitHub social preview (upload in repo settings)
render mark    512 -b none            # square mark, transparent
echo "done."
