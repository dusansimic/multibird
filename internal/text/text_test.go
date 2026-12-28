package text

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestLine(t *testing.T) {
	for in, want := range map[string]string{
		"Office LAN, Belgrade": "Office LAN, Belgrade",
		"Zürich\u00a0office":   "Zürich\u00a0office",
		"a\x1b]0;x\x07b":       "a?]0;x?b",
		"a\nb\rc\td":           "a?b?c?d",
		"a\u009bb\u202ec\x7f":  "a?b?c?",
		"bad \xff byte":        "bad ? byte",
	} {
		if got := Line(in); got != want {
			t.Errorf("Line(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestLines(t *testing.T) {
	if got, want := Lines("a\r\n\tb\x1b[2J\u009b\n"), "a\n\tb?[2J?\n"; got != want {
		t.Errorf("Lines() = %q, want %q", got, want)
	}
}

// JSON output keeps the data, but a terminal gets no control characters.
func TestJSON(t *testing.T) {
	in := map[string]string{"name": "a\u009bb\x7fc\u202ed\U000e0001é"}
	data, err := json.Marshal(in)
	if err != nil {
		t.Fatal(err)
	}
	got := JSON(data)
	if strings.ContainsAny(string(got), "\u009b\x7f\u202e\U000e0001") || !strings.Contains(string(got), "é") {
		t.Errorf("JSON() = %q", got)
	}
	var out map[string]string
	if err := json.Unmarshal(got, &out); err != nil || out["name"] != in["name"] {
		t.Errorf("decoded %q, %v, want %q", out["name"], err, in["name"])
	}
}

// Output can arrive in parts that cut a character in two.
func TestWriter(t *testing.T) {
	var b strings.Builder
	w := NewWriter(&b)
	in := []byte("é \x1b[31m ü\u009b\n")
	for i := range in {
		if n, err := w.Write(in[i : i+1]); n != 1 || err != nil {
			t.Fatal(n, err)
		}
	}
	if got, want := b.String(), "é ?[31m ü?\n"; got != want {
		t.Errorf("written = %q, want %q", got, want)
	}
}

// A shell must read a quoted word as the same word.
func TestShellWord(t *testing.T) {
	for in, want := range map[string]string{
		"office-lan":   "office-lan",
		"a b":          "'a b'",
		"it's":         `'it'\''s'`,
		"x,y":          "'x,y'",
		`say "hi" $x`:  `'say "hi" $x'`,
		"":             "''",
		"a\x1bb;rm -r": "'a?b;rm -r'",
	} {
		if got := ShellWord(in); got != want {
			t.Errorf("ShellWord(%q) = %s, want %s", in, got, want)
		}
	}
}
