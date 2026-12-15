package testlocks

import _ "embed"

const (
	NoRevokeConstraint     = "no_revoke"
	RejectOutboxConstraint = "reject_registration_mail"
)

//go:embed queries/block_refresh_revocation.sql
var BlockRefreshRevocation string

//go:embed queries/reject_outbox_insert.sql
var RejectOutboxInsert string
