package mocks

import "strings"

const (
	Accent         = "é"
	Suffix         = "x"
	Listed         = "password"
	Mixed          = " pAsSwOrD e\u0301 "
	LongListed     = "password123"
	FirstEntry     = "!@#$%^&*"
	MiddleEntry    = "george99"
	LastEntry      = "ятебялюблю"
	EntryPrefix    = "georgeto"
	BetweenEntries = "george88"
	Spaced         = " password "
	MixedCase      = "pAsSwOrD"
	Embedded       = "prefix-password-suffix"
)

func Phrase() string {
	return strings.Join([]string{"green", "field"}, "")
}

func BcryptLimit() string {
	const accentCount = 36
	return strings.Repeat(Accent, accentCount)
}
