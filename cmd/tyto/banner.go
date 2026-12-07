package main

import "github.com/dukotah/tyto/pkg/version"

// bannerArt is the wordmark printed by the root command's help.
//
// Both halves are borrowed rather than drawn here, on purpose: no generated
// imagery ships in this repository, and nothing in it pretends to be art it is
// not. The bird is the traditional ASCII owl — folk art of unknown authorship,
// in circulation since the Usenet signature era. The letters are FIGlet's
// "Slant" font (Glenn Chappell, 1993), rendered once and committed as text.
// See docs/CREDITS.md.
//
// Tyto alba: the barn owl. It hunts in the dark and it is quiet about it.
const bannerArt = `
               __        __      
  ,___,      / /___  __/ /_____ 
 ( o,o )    / __/ / / / __/ __ \
 /)___(\   / /_/ /_/ / /_/ /_/ /
  " " "    \__/\__, /\__/\____/ 
               /____/
`

// banner returns the art plus a one-line identity strip.
func banner() string {
	return bannerArt + "\n   v" + version.Version +
		"  ·  55 tools  ·  a model in the seat, the log on the record\n"
}
