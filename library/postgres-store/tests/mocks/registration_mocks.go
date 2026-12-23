package mocks

import "time"

const (
	MixedEmail        = "User@Example.com"
	RegistrationUser  = "User"
	RegistrationEmail = "user@example.com"
	OtherUser         = "otherUser"
	OtherEmail        = "other@example.com"
)

const (
	FirstHash     = "hash-one"
	FirstDigest   = "digest-one"
	NextDigest    = "digest-two"
	OtherDigest   = "digest-other"
	ThirdDigest   = "digest-three"
	UnknownDigest = "unknown"
	RawLink       = "raw-link"
)

const (
	LinkLifetime              = 24 * time.Hour
	LinkInterval              = time.Minute
	LockDeadline              = 5 * time.Second
	AttemptLimit              = 3
	MissingID           int64 = -1
	CheckViolation            = "23514"
	SealedCheck               = "chk_outbox_sealed_token"
	ValueTooLong              = "22001"
	registrationInstant       = "2026-01-10T12:00:00.123456Z"
)

func RegistrationTime() time.Time {
	registrationTime, err := time.Parse(time.RFC3339Nano, registrationInstant)
	if err != nil {
		panic(err)
	}
	return registrationTime
}
