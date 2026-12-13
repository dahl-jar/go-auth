package mocks

import _ "embed"

//go:embed queries/outbox/lock_outbox_row.sql
var LockOutboxRow string

//go:embed queries/outbox/set_outbox_boundary.sql
var SetOutboxBoundary string
