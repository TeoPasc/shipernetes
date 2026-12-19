// Package web embeds the cockpit page so the whole app ships as one binary.
package web

import _ "embed"

//go:embed static/index.html
var Index []byte
