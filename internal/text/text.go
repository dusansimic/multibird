// Package text makes text from other programs and from servers safe for a
// terminal and the journal. Names, identifiers and error messages can come from
// a remote server, and control characters in them must not reach a terminal.
package text

import (
	"bytes"
	"fmt"
	"io"
	"slices"
	"strings"
	"unicode"
	"unicode/utf16"
	"unicode/utf8"
)

// Line returns s with "?" in the place of each character that is not printable,
// also a line break. Use it for one value.
func Line(s string) string {
	return strings.Map(printable, s)
}

// Lines is Line for a text with more than one line: it keeps line breaks and
// tabs, and drops carriage returns.
func Lines(s string) string {
	return strings.Map(func(r rune) rune {
		switch r {
		case '\n', '\t':
			return r
		case '\r':
			return -1
		default:
			return printable(r)
		}
	}, s)
}

func printable(r rune) rune {
	// Invalid bytes arrive as the replacement character. Format characters,
	// such as those that change the direction of text, are not graphic.
	if r == utf8.RuneError || !unicode.IsGraphic(r) {
		return '?'
	}
	return r
}

// JSON escapes the characters that are not printable in encoded JSON. The data
// stays the same: encoding/json writes such characters only inside strings, and
// it does not escape all of them.
func JSON(data []byte) []byte {
	var b bytes.Buffer
	for _, r := range string(data) {
		switch {
		case r < 0x7f || unicode.IsGraphic(r):
			b.WriteRune(r)
		case r > 0xffff:
			high, low := utf16.EncodeRune(r)
			fmt.Fprintf(&b, `\u%04x\u%04x`, high, low)
		default:
			fmt.Fprintf(&b, `\u%04x`, r)
		}
	}
	return b.Bytes()
}

// Writer passes text on as Lines does. It is for the output of another program,
// and it is not safe for concurrent use.
type Writer struct {
	to io.Writer
	// rest is the start of a character that the next write completes.
	rest []byte
}

// NewWriter returns a Writer to w.
func NewWriter(w io.Writer) *Writer { return &Writer{to: w} }

// Write implements io.Writer.
func (w *Writer) Write(p []byte) (int, error) {
	data := slices.Concat(w.rest, p)
	end := len(data)
	for i := max(0, len(data)-utf8.UTFMax+1); i < len(data); i++ {
		if utf8.RuneStart(data[i]) && !utf8.FullRune(data[i:]) {
			end = i
			break
		}
	}
	w.rest = append([]byte(nil), data[end:]...)
	if _, err := io.WriteString(w.to, Lines(string(data[:end]))); err != nil {
		return 0, err
	}
	return len(p), nil
}

// ShellWord returns s as one word of a shell command, with quotes if they are
// necessary, for a command that the user copies.
func ShellWord(s string) string {
	s = Line(s)
	plain := func(r rune) bool {
		return r < unicode.MaxASCII && (unicode.IsLetter(r) || unicode.IsDigit(r) || strings.ContainsRune("-_.:/", r))
	}
	if s != "" && strings.IndexFunc(s, func(r rune) bool { return !plain(r) }) < 0 {
		return s
	}
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}
