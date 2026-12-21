package mocks

const (
	Client       = "192.0.2.1"
	Other        = "192.0.2.2"
	Forged       = "203.0.113.9"
	Peer         = "10.0.0.1"
	Hop          = "10.1.0.2"
	PeerRange    = "10.0.0.0/24"
	HopRange     = "10.1.0.0/24"
	Port         = "443"
	MappedClient = "::ffff:" + Client
	MappedHop    = "::ffff:" + Hop
)

const (
	FirstHost    = "2001:db8:1:2::1"
	SecondHost   = "2001:db8:1:2:ffff::9"
	FirstNetwork = "2001:db8:1:2::/64"
	ZonedPeer    = "fe80::1%en0"
	ZonedRange   = "fe80::/64"
	InvalidPeer  = "192.0.2"
)
