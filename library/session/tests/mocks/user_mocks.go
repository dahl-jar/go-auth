package mocks

import postgresstoretest "github.com/dahl-jar/go-auth/library/postgres-store/postgres-store-test"

func user(name, hash string) postgresstoretest.User {
	return postgresstoretest.User{Username: name, Email: name + "@example.test", PasswordHash: hash, EmailVerified: true, CredentialVersion: 7}
}
func Verified(hash string) postgresstoretest.User { return user("verified", hash) }
func Unverified(hash string) postgresstoretest.User {
	u := user("pending", hash)
	u.EmailVerified = false
	return u
}

func Deleted(hash string) postgresstoretest.User {
	u := user("deleted", hash)
	u.Deleted = true
	return u
}
func Bcrypt(hash string) postgresstoretest.User { return user("legacy", hash) }
