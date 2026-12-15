package mocks

import "strings"

const (
	Accent      = "é"
	Suffix      = "x"
	Listed      = "password"
	Mixed       = " pAsSwOrD e\u0301 "
	LongListed  = "password123"
	FirstEntry  = "!@#$%^&*"
	EntryPrefix = "georgeto"
	Spaced      = " password "
	MixedCase   = "pAsSwOrD"
	LastEntry   = "ятебялюблю"
)

func Phrase() string {
	return strings.Join([]string{"green", "field"}, "")
}

func BcryptLimit() string {
	const accentCount = 36
	return strings.Repeat(Accent, accentCount)
}
