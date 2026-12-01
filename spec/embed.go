// Package schemas embeds the Seamline JSON Schemas so binaries can validate
// documents without reading files at run time.
package schemas

import "embed"

// FS holds every *.schema.json file in this directory.
//
//go:embed *.schema.json
var FS embed.FS
