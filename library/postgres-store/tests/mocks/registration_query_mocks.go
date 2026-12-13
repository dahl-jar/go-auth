package mocks

import _ "embed"

//go:embed queries/registration/user/has_registration_user.sql
var HasRegistrationUser string

//go:embed queries/registration/link/delete_verification_token.sql
var DeleteVerificationToken string

//go:embed queries/registration/user/seed_registration_user.sql
var SeedRegistrationUser string

//go:embed queries/registration/user/read_registration_user.sql
var ReadRegistrationUser string

//go:embed queries/registration/link/seed_verification_token.sql
var SeedVerificationToken string

//go:embed queries/registration/link/read_verification_token.sql
var ReadVerificationToken string

//go:embed queries/registration/lock/waiting_registration_writer.sql
var WaitingRegistrationWriter string

//go:embed queries/registration/link/hold_registration_email.sql
var HoldRegistrationEmail string

//go:embed queries/registration/lock/limit_registration_wait.sql
var LimitRegistrationWait string

//go:embed queries/registration/link/probe_verification_token.sql
var ProbeVerificationToken string

//go:embed queries/registration/mail/reject_registration_mail.sql
var RejectRegistrationMail string

//go:embed queries/registration/mail/block_registration_mail_delete.sql
var BlockRegistrationMailDelete string

//go:embed queries/registration/mail/retain_registration_mail.sql
var RetainRegistrationMail string
