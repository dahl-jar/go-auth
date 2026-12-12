package mocks

import postgresstoretest "github.com/dahl-jar/go-auth/library/postgres-store/postgres-store-test"

const (
	version    = 7
	domain     = "@example.test"
	verified   = "verified"
	unverified = "pending"
	deleted    = "deleted"
	bcrypt     = "legacy"
)

func user(name, hash string) postgresstoretest.User {
	return postgresstoretest.User{Username: name, Email: name + domain, PasswordHash: hash, EmailVerified: true, CredentialVersion: version}
}
func Verified(hash string) postgresstoretest.User { return user(verified, hash) }
func Unverified(hash string) postgresstoretest.User {
	u := user(unverified, hash)
	u.EmailVerified = false
	return u
}

func Deleted(hash string) postgresstoretest.User {
	u := user(deleted, hash)
	u.Deleted = true
	return u
}
func Bcrypt(hash string) postgresstoretest.User { return user(bcrypt, hash) }
