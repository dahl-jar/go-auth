package mocks

import postgresstoretest "github.com/dahl-jar/go-auth/library/postgres-store/postgres-store-test"

func newUser(name, hash string) postgresstoretest.User {
	return postgresstoretest.User{Username: name, Email: name + "@example.test", PasswordHash: hash, EmailVerified: true, CredentialVersion: 7}
}
func Verified(hash string) postgresstoretest.User { return newUser("verified", hash) }
func Unverified(hash string) postgresstoretest.User {
	account := newUser("pending", hash)
	account.EmailVerified = false
	return account
}

func Deleted(hash string) postgresstoretest.User {
	account := newUser("deleted", hash)
	account.Deleted = true
	return account
}
func Bcrypt(hash string) postgresstoretest.User { return newUser("legacy", hash) }
