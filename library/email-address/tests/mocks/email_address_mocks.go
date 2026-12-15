package mocks

import "strings"

const (
	maxLocal  = 64
	maxLabel  = 63
	lastLabel = 61
)

func LongestEmail() string {
	label := strings.Repeat("B", maxLabel)
	return strings.Repeat("A", maxLocal) + "@" + label + "." + label + "." + strings.Repeat("B", lastLabel)
}

func InvalidEmails() []struct{ Name, Email string } {
	return []struct{ Name, Email string }{
		{"a leading space", " user@example.com"},
		{"a trailing space", "user@example.com "},
		{"a leading local dot", ".u@a.co"},
		{"a zero width space", "u\u200br@a.co"},
		{"a non ASCII letter", "Ⱥ@a.co"},
		{"a single label domain", "u@localhost"},
		{"a domain underscore", "u@a_b.co"},
		{"a leading label hyphen", "u@-a.co"},
		{"a trailing label hyphen", "u@a-.co"},
		{"a local part over 64 bytes", strings.Repeat("a", maxLocal+1) + "@a.co"},
		{"a label over 63 bytes", "u@" + strings.Repeat("b", maxLabel+1) + ".co"},
		{"an address over 254 bytes", LongestEmail() + "B"},
	}
}
