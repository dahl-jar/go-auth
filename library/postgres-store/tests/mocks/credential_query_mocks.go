package mocks

import _ "embed"

//go:embed queries/credentials/token/seed_reset_token.sql
var SeedResetToken string

//go:embed queries/credentials/token/read_reset_tokens.sql
var ReadResetTokens string

//go:embed queries/credentials/token/probe_reset_token.sql
var ProbeResetToken string

//go:embed queries/credentials/token/waiting_reset_writers.sql
var WaitingResetWriters string

//go:embed queries/credentials/user/change_user_hash.sql
var ChangeUserHash string

//go:embed queries/credentials/session/revoke_refresh_token.sql
var RevokeRefreshToken string
