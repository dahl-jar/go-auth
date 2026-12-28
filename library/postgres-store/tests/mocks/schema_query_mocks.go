package mocks

import _ "embed"

//go:embed queries/schema/schema_catalog.sql
var SchemaCatalog string

//go:embed queries/schema/seed_old_sessions.sql
var SeedOldSessions string

//go:embed queries/schema/rotate_old_session.sql
var RotateOldSession string
