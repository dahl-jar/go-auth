package mocks

import _ "embed"

//go:embed queries/read_refresh_token_ids.sql
var ReadRefreshTokenIDs string

//go:embed queries/bump_credential_version.sql
var BumpCredentialVersion string

//go:embed queries/block_token_revocation.sql
var BlockTokenRevocation string
