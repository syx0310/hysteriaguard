package tun

import (
	"errors"
)

var (
	// ErrTooManySegments is returned by Device.Read() when segmentation
	// overflows the length of supplied buffers. This error should not cause
	// reads to cease.
	ErrTooManySegments = errors.New("too many segments")

	// ErrPacketDrop is returned by Device.Read() when a single packet or virtio
	// header is malformed or exceeds buffer bounds without invalidating the TUN fd.
	ErrPacketDrop = errors.New("malformed or oversized TUN packet")
)
