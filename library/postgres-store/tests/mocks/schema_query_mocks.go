package mocks

import _ "embed"

//go:embed queries/schema/schema_catalog.sql
var SchemaCatalog string

//go:embed queries/schema/seed_old_sessions.sql
var SeedOldSessions string

//go:embed queries/schema/rotate_old_session.sql
var RotateOldSession string

//go:embed queries/schema/extend_session_end.sql
var ExtendSessionEnd string

//go:embed queries/schema/read_session_ends.sql
var ReadSessionEnds string
