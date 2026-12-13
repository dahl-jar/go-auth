package registrationtest

import _ "embed"

//go:embed queries/read_accounts.sql
var ReadAccounts string

//go:embed queries/read_tokens.sql
var ReadTokens string

//go:embed queries/delete_account.sql
var DeleteAccount string

//go:embed queries/refuse_message.sql
var RefuseMessage string

//go:embed queries/rename_username.sql
var RenameUsername string

//go:embed queries/rename_notice.sql
var RenameNotice string

//go:embed queries/rename_digest.sql
var RenameDigest string

//go:embed queries/read_email_lock.sql
var ReadEmailLock string

//go:embed queries/read_wait.sql
var ReadWait string
