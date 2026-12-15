package registrationtest

import _ "embed"

//go:embed queries/delete_account.sql
var DeleteAccount string

//go:embed queries/rename_username.sql
var RenameUsername string

//go:embed queries/rename_notice.sql
var RenameNotice string

//go:embed queries/read_wait.sql
var ReadWait string
