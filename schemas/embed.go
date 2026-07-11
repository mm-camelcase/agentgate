package schemas

import "embed"

// FS embeds schema files from this directory. The JSON/Markdown files remain
// the source of truth; packages import this only to validate against them.
//
//go:embed *.json *.md
var FS embed.FS
