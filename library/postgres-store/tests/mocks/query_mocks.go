package mocks

import (
	_ "embed"
	"time"
)

const (
	LockUnavailable = "55P03"
	DuplicateKey    = "23505"
	Contenders      = 2
	TestTimeout     = 10 * time.Second
	Version         = 7
	Domain          = "@example.test"
	ForeignKey      = "23503"
)

//go:embed queries/session/seed_token.sql
var SeedToken string

//go:embed queries/session/probe_user.sql
var ProbeUser string

//go:embed queries/session/probe_token.sql
var ProbeToken string

//go:embed queries/session/read_user.sql
var ReadUser string

//go:embed queries/session/read_tokens.sql
var ReadTokens string

//go:embed queries/session/hold_user.sql
var HoldUser string

//go:embed queries/session/waiting.sql
var Waiting string

//go:embed queries/session/offset.sql
var Offset string

//go:embed queries/session/delete_next.sql
var DeleteNext string

//go:embed queries/session/delete_both.sql
var DeleteBoth string

//go:embed queries/session/delete_owner.sql
var DeleteOwner string
