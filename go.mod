module github.com/syx0310/hysteriaguard

go 1.26.0

require (
	github.com/apernet/quic-go v0.65.1-0.20261109005002-2895f039137a
	golang.org/x/crypto v0.54.0
	golang.org/x/net v0.56.0
	golang.org/x/sys v0.47.0
	golang.zx2c4.com/wintun v0.0.0-20230126152724-0fa3db229ce2
)

require (
	github.com/andybalholm/brotli v1.0.6 // indirect
	github.com/klauspost/compress v1.17.4 // indirect
	github.com/quic-go/qpack v0.6.0 // indirect
	github.com/refraction-networking/utls v1.8.2 // indirect
	golang.org/x/text v0.40.0 // indirect
)

replace github.com/apernet/quic-go => github.com/syx0310/quic-go-hysteria v0.65.1-0.20261204155727-57fe59be5378
