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

//go:embed queries/session/probe_token.sql
var ProbeToken string

//go:embed queries/session/hold_user.sql
var HoldUser string

//go:embed queries/session/offset.sql
var Offset string

//go:embed queries/session/delete_next.sql
var DeleteNext string
