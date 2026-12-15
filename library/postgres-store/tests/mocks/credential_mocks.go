package mocks

import "time"

const (
	ReplacementHash    = "hash-two"
	ResetLifetime      = 15 * time.Minute
	ResetSeal          = "sealed-reset"
	ResetInterval      = "chk_password_reset_token_expires_after_issued"
	MissingRelation    = "42P01"
	AbortedTransaction = "25P02"
)
