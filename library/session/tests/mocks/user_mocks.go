package mocks

import postgresstoretest "github.com/dahl-jar/go-auth/library/postgres-store/postgres-store-test"

func Bcrypt(hash string) postgresstoretest.User {
	return postgresstoretest.User{Username: "legacy", Email: "legacy@example.test", PasswordHash: hash, EmailVerified: true, CredentialVersion: 7}
}
