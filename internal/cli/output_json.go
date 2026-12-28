package cli

import (
	"bytes"
	"encoding/json"

	"github.com/dusansimic/multibird/internal/text"
)

// printValue writes v as JSON. Server text in it has no control characters that
// a terminal reads. escapeHTML is the option of encoding/json.
func (a *app) printValue(v any, escapeHTML bool) error {
	var b bytes.Buffer
	e := json.NewEncoder(&b)
	e.SetIndent("", "  ")
	e.SetEscapeHTML(escapeHTML)
	if err := e.Encode(v); err != nil {
		return err
	}
	_, err := a.stdout.Write(text.JSON(b.Bytes()))
	return err
}
