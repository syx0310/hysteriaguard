package connectip

import "errors"

var (
	ErrLimitExceeded = errors.New("connect-ip: resource limit exceeded")
	ErrMalformed     = errors.New("connect-ip: malformed input")
	ErrPolicyDenied  = errors.New("connect-ip: packet denied by policy")
	ErrSessionReplay = errors.New("connect-ip: session marker already used")
)
