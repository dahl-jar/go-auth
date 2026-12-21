package ratelimit

import "time"

type Action string

const (
	ActionLogin           Action = "login"
	ActionSignup          Action = "signup"
	ActionResend          Action = "resend"
	ActionVerification    Action = "verification"
	ActionResetRequest    Action = "reset_request"
	ActionResetConfirm    Action = "reset_confirm"
	ActionPasswordChange  Action = "password_change"
	ActionAccountDeletion Action = "account_deletion"
)

const (
	loginCapacity       = 10
	loginRefillPeriod   = 6 * time.Second
	accountCapacity     = 5
	accountRefillPeriod = time.Minute
	mailCapacity        = 3
	mailRefillPeriod    = 5 * time.Minute
	defaultRefillTokens = 1
)

func defaultLimits() map[Action]Limit {
	return map[Action]Limit{
		ActionLogin:           {Capacity: loginCapacity, RefillTokens: defaultRefillTokens, RefillPeriod: loginRefillPeriod},
		ActionSignup:          {Capacity: accountCapacity, RefillTokens: defaultRefillTokens, RefillPeriod: accountRefillPeriod},
		ActionResend:          {Capacity: mailCapacity, RefillTokens: defaultRefillTokens, RefillPeriod: mailRefillPeriod},
		ActionVerification:    {Capacity: accountCapacity, RefillTokens: defaultRefillTokens, RefillPeriod: accountRefillPeriod},
		ActionResetRequest:    {Capacity: mailCapacity, RefillTokens: defaultRefillTokens, RefillPeriod: mailRefillPeriod},
		ActionResetConfirm:    {Capacity: accountCapacity, RefillTokens: defaultRefillTokens, RefillPeriod: accountRefillPeriod},
		ActionPasswordChange:  {Capacity: accountCapacity, RefillTokens: defaultRefillTokens, RefillPeriod: accountRefillPeriod},
		ActionAccountDeletion: {Capacity: accountCapacity, RefillTokens: defaultRefillTokens, RefillPeriod: accountRefillPeriod},
	}
}
