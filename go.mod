module golang.zx2c4.com/wireguard

go 1.25.0

require (
	github.com/apernet/quic-go v0.60.1-0.20260618182935-599b15a1fa26
	github.com/pelletier/go-toml/v2 v2.4.3
	golang.org/x/crypto v0.51.0
	golang.org/x/net v0.55.0
	golang.org/x/sys v0.45.0
	golang.zx2c4.com/wintun v0.0.0-20230126152724-0fa3db229ce2
	gvisor.dev/gvisor v0.0.0-20250503011706-39ed1f5ac29c
)

require (
	github.com/google/btree v1.1.2 // indirect
	github.com/quic-go/qpack v0.6.0 // indirect
	golang.org/x/text v0.37.0 // indirect
	golang.org/x/time v0.7.0 // indirect
)

replace github.com/apernet/quic-go => github.com/syx0310/quic-go-hysteria v0.60.1-0.20260718142611-caffbe27719c
