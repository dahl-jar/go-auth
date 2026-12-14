package mocks

import postgresstoretest "github.com/dahl-jar/go-auth/library/postgres-store/postgres-store-test"

const credentialVersion = 7

func Verified(hash string) postgresstoretest.User {
	return postgresstoretest.User{Username: "verified", Email: "verified@example.test", PasswordHash: hash, EmailVerified: true, CredentialVersion: credentialVersion}
}

func Unverified(hash string) postgresstoretest.User {
	user := Verified(hash)
	user.Username = "pending"
	user.Email = "pending@example.test"
	user.EmailVerified = false
	return user
}
