package main

import "github.com/dukotah/tyto/pkg/version"

// bannerArt is the hand-drawn wordmark printed by the root command's help.
// Tyto alba: the barn owl. It hunts in the dark and it is quiet about it.
const bannerArt = `
   ,___,     _____  __   __  _____   _____
  ( o,o )   |_   _| \ \ / / |_   _| /  _  \
  /)___(\     | |    \ V /    | |   | | | |
   " " "      | |     | |     | |   | |_| |
              |_|     |_|     |_|   \_____/
`

// banner returns the art plus a one-line identity strip.
func banner() string {
	return bannerArt + "              v" + version.Version +
		"  ·  55 tools  ·  a model in the seat, the log on the record\n"
}
