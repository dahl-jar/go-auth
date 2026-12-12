package mocks

import _ "embed"

//go:embed queries/read_rows.sql
var ReadRows string

//go:embed queries/read_hash.sql
var ReadHash string

//go:embed queries/bump.sql
var Bump string

//go:embed queries/soft_delete.sql
var SoftDelete string

//go:embed queries/require_persistent.sql
var RequirePersistent string

//go:embed queries/require_unique.sql
var RequireUnique string

//go:embed queries/require_unlinked.sql
var RequireUnlinked string

//go:embed queries/require_active.sql
var RequireActive string

//go:embed queries/corrupt.sql
var Corrupt string

//go:embed queries/bcrypt_only.sql
var BcryptOnly string

//go:embed queries/state.sql
var State string

//go:embed queries/rename.sql
var Rename string

//go:embed queries/probe.sql
var Probe string

//go:embed queries/replace.sql
var Replace string

//go:embed queries/unverify.sql
var Unverify string
