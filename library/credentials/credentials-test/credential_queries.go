package credentialstest

import _ "embed"

//go:embed queries/read_users.sql
var ReadUsers string

//go:embed queries/read_links.sql
var ReadLinks string

//go:embed queries/read_sessions.sql
var ReadSessions string

//go:embed queries/read_wait.sql
var ReadWait string

//go:embed queries/reject_commit.sql
var RejectCommit string

//go:embed queries/set_credential_user.sql
var SetUser string

//go:embed queries/remove_credential_user.sql
var RemoveUser string

//go:embed queries/set_reset_link.sql
var SetLink string

//go:embed queries/set_refresh_session.sql
var SetSession string

//go:embed queries/seed_reset_links.sql
var SeedLinks string

//go:embed queries/read_credential_mail.sql
var ReadCredentialMail string
