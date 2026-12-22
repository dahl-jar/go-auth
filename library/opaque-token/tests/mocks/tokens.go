package mocks

import "bytes"

const (
	MinimumKeyBytes  = 32
	KeySize          = 131
	KeyByte          = 0xaa
	Message          = "Test Using Larger Than Block-Size Key - Hash Key First"
	Digest           = "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54"
	MinimumKeyDigest = "e0c56032d9053afe4787b467b28418c8207a241652c851d9f590fc486e42fc80"
	SpacedDigest     = "398469a6140101269e9baf4b80a944396f76e7ff59b547885d33fe1450d1f1f5"
	Binding          = "email_verification\nuser@example.com"
	OtherRecipient   = "email_verification\nother@example.com"
)

func HashKey(size int) []byte { return bytes.Repeat([]byte{KeyByte}, size) }

func DerivedToken() string { return "imXwQndHE-AB1aqiKqT2EBRMaA-IoNeuQR77uACe7xE" }
