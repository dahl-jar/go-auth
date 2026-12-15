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
		{"an empty address", ""},
		{"a leading space", " user@example.com"},
		{"a trailing space", "user@example.com "},
		{"a display name", "User <user@example.com>"},
		{"a quoted local part", "\"user\"@example.com"},
		{"multiple addresses", "u@a.co,v@b.co"},
		{"two at signs", "u@@a.co"},
		{"a leading local dot", ".u@a.co"},
		{"consecutive local dots", "u..r@a.co"},
		{"a trailing local dot", "u.@a.co"},
		{"a trailing nonbreaking space", "u@a.co\u00a0"},
		{"a zero width space", "u\u200br@a.co"},
		{"a non ASCII letter", "Ⱥ@a.co"},
		{"a single label domain", "u@localhost"},
		{"a domain underscore", "u@a_b.co"},
		{"a leading label hyphen", "u@-a.co"},
		{"a trailing label hyphen", "u@a-.co"},
		{"an IPv4 literal", "u@[127.0.0.1]"},
		{"an IPv6 literal", "u@[IPv6:2001:db8::1]"},
		{"invalid UTF-8", "\xff@a.co"},
		{"a local part over 64 bytes", strings.Repeat("a", maxLocal+1) + "@a.co"},
		{"a label over 63 bytes", "u@" + strings.Repeat("b", maxLabel+1) + ".co"},
		{"an address over 254 bytes", LongestEmail() + "B"},
	}
}
