package testsetup

import postgresstoretest "github.com/dahl-jar/go-auth/library/postgres-store/postgres-store-test"

const defaultCredentialVersion = 7

func VerifiedUser(passwordHash string) postgresstoretest.User {
	return postgresstoretest.User{
		Username:          "verified",
		Email:             "verified@example.test",
		PasswordHash:      passwordHash,
		EmailVerified:     true,
		CredentialVersion: defaultCredentialVersion,
	}
}

func UnverifiedUser(passwordHash string) postgresstoretest.User {
	user := VerifiedUser(passwordHash)
	user.Username = "pending"
	user.Email = "pending@example.test"
	user.EmailVerified = false
	return user
}
