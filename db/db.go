// Package db holds the SQL schema. It lives in its own package because
// //go:embed can only read files in the package's own directory.
package db

import _ "embed" // needed for the //go:embed directive below

// Schema is db/schema.sql, compiled into every binary that needs it, so the
// programs never depend on the working directory.
//
//go:embed schema.sql
var Schema string
