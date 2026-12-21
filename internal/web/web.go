// Package web embeds the Command Deck page so the app ships as one binary.
package web

import _ "embed"

//go:embed static/index.html
var Index []byte
