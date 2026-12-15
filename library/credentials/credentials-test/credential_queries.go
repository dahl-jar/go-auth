package credentialstest

import _ "embed"

//go:embed queries/reject_commit.sql
var RejectCommit string

//go:embed queries/set_credential_user.sql
var SetUser string

//go:embed queries/remove_credential_user.sql
var RemoveUser string

//go:embed queries/set_reset_link.sql
var SetLink string

//go:embed queries/seed_reset_links.sql
var SeedLinks string
