package connectip

import (
	"bytes"
	"errors"
	"io"
	"net/netip"
	"reflect"
	"sync"
	"testing"
)

func TestCapsuleRoundTrip(t *testing.T) {
	limits := DefaultCapsuleLimits()
	capsules := []Capsule{
		&AddressAssign{Addresses: []Address{
			{RequestID: 0, Prefix: netip.MustParsePrefix("10.0.0.0/24")},
			{RequestID: 42, Prefix: netip.MustParsePrefix("2001:db8::1/128")},
		}},
		&AddressRequest{Addresses: []Address{
			{RequestID: 1, Prefix: netip.MustParsePrefix("10.1.0.0/16")},
			{RequestID: maxVarint, Prefix: netip.MustParsePrefix("2001:db8:1::/48")},
		}},
		&RouteAdvertisement{Routes: []Route{
			{Start: netip.MustParseAddr("10.0.0.0"), End: netip.MustParseAddr("10.0.0.10"), Protocol: 0},
			{Start: netip.MustParseAddr("10.0.0.20"), End: netip.MustParseAddr("10.0.0.30"), Protocol: 6},
			{Start: netip.MustParseAddr("2001:db8::"), End: netip.MustParseAddr("2001:db8::ffff"), Protocol: 17},
		}},
		&UnknownCapsule{CapsuleType: 0x40, Payload: []byte("extension")},
		&UnknownCapsule{CapsuleType: 0, Payload: []byte("zero-extension")},
	}
	for _, want := range capsules {
		encoded, err := MarshalCapsule(want, limits)
		if err != nil {
			t.Fatalf("MarshalCapsule(%T): %v", want, err)
		}
		data := append(encoded, 0xaa, 0xbb)
		got, consumed, err := ParseCapsule(data, limits)
		if err != nil {
			t.Fatalf("ParseCapsule(%T): %v", want, err)
		}
		if consumed != len(encoded) {
			t.Fatalf("consumed=%d, want %d", consumed, len(encoded))
		}
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("round trip mismatch: got %#v, want %#v", got, want)
		}
	}
}

func TestCapsuleStreamEncoderDecoder(t *testing.T) {
	limits := DefaultCapsuleLimits()
	want := []Capsule{
		&AddressAssign{Addresses: []Address{{Prefix: netip.MustParsePrefix("10.0.0.0/8")}}},
		&RouteAdvertisement{Routes: []Route{}},
	}
	var stream bytes.Buffer
	encoder, err := NewEncoder(&shortWriter{w: &stream, max: 3}, limits)
	if err != nil {
		t.Fatal(err)
	}
	for _, capsule := range want {
		if err := encoder.Encode(capsule); err != nil {
			t.Fatal(err)
		}
	}
	decoder, err := NewDecoder(&stream, limits)
	if err != nil {
		t.Fatal(err)
	}
	for _, expected := range want {
		got, err := decoder.Decode()
		if err != nil {
			t.Fatal(err)
		}
		if !reflect.DeepEqual(got, expected) {
			t.Fatalf("got %#v, want %#v", got, expected)
		}
	}
	if _, err := decoder.Decode(); !errors.Is(err, io.EOF) {
		t.Fatalf("stream end got %v, want EOF", err)
	}
}

func TestCapsuleDecoderRejectsLengthBeforeBodyRead(t *testing.T) {
	limits := DefaultCapsuleLimits()
	limits.MaxPayloadBytes = 8
	limits.MaxUnknownPayload = 8
	header, _ := appendVarint(nil, uint64(CapsuleTypeAddressAssign))
	header, _ = appendVarint(header, 1024)
	decoder, err := NewDecoder(io.MultiReader(bytes.NewReader(header), panicReader{}), limits)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := decoder.Decode(); !errors.Is(err, ErrLimitExceeded) {
		t.Fatalf("got %v, want ErrLimitExceeded", err)
	}
}

func TestCapsuleRejectsMalformedAddresses(t *testing.T) {
	limits := DefaultCapsuleLimits()
	tests := map[string][]byte{
		"invalid version":  capsuleFrame(CapsuleTypeAddressAssign, []byte{0, 5, 1, 2, 3, 4, 32}),
		"host bits":        capsuleFrame(CapsuleTypeAddressAssign, []byte{0, 4, 10, 0, 0, 1, 24}),
		"prefix too long":  capsuleFrame(CapsuleTypeAddressAssign, []byte{0, 4, 10, 0, 0, 0, 33}),
		"truncated prefix": capsuleFrame(CapsuleTypeAddressAssign, []byte{0, 6, 1, 2}),
		"empty request":    capsuleFrame(CapsuleTypeAddressRequest, nil),
		"zero request ID":  capsuleFrame(CapsuleTypeAddressRequest, []byte{0, 4, 10, 0, 0, 0, 24}),
	}
	duplicate := []byte{1, 4, 10, 0, 0, 0, 24, 1, 4, 10, 1, 0, 0, 16}
	tests["duplicate request ID"] = capsuleFrame(CapsuleTypeAddressRequest, duplicate)
	for name, data := range tests {
		t.Run(name, func(t *testing.T) {
			if _, _, err := ParseCapsule(data, limits); !errors.Is(err, ErrMalformed) {
				t.Fatalf("got %v, want ErrMalformed", err)
			}
		})
	}
}

func TestCapsuleLimitsCheckedBeforeAllocation(t *testing.T) {
	limits := DefaultCapsuleLimits()
	limits.MaxPayloadBytes = 64
	limits.MaxUnknownPayload = 8
	data, _ := appendVarint(nil, uint64(CapsuleTypeAddressAssign))
	data, _ = appendVarint(data, 1<<30)
	if _, _, err := ParseCapsule(data, limits); !errors.Is(err, ErrLimitExceeded) {
		t.Fatalf("oversized declaration got %v", err)
	}

	limits = DefaultCapsuleLimits()
	limits.MaxAssignedAddresses = 1
	payload := []byte{0, 4, 10, 0, 0, 0, 24, 0, 4, 10, 1, 0, 0, 16}
	if _, _, err := ParseCapsule(capsuleFrame(CapsuleTypeAddressAssign, payload), limits); !errors.Is(err, ErrLimitExceeded) {
		t.Fatalf("entry limit got %v", err)
	}

	limits = DefaultCapsuleLimits()
	limits.MaxUnknownPayload = 2
	if _, _, err := ParseCapsule(capsuleFrame(0x40, []byte{1, 2, 3}), limits); !errors.Is(err, ErrLimitExceeded) {
		t.Fatalf("unknown payload limit got %v", err)
	}
}

func TestCapsuleLimitsAbsoluteBounds(t *testing.T) {
	maximum := CapsuleLimits{
		MaxPayloadBytes:       AbsoluteMaxCapsulePayloadBytes,
		MaxAssignedAddresses:  AbsoluteMaxAssignedAddresses,
		MaxRequestedAddresses: AbsoluteMaxRequestedAddresses,
		MaxRoutes:             AbsoluteMaxRoutes,
		MaxRequestIDs:         AbsoluteMaxRequestIDs,
		MaxStateBytes:         AbsoluteMaxCapsuleStateBytes,
		MaxUnknownPayload:     AbsoluteMaxUnknownCapsulePayloadBytes,
	}
	if err := maximum.Validate(); err != nil {
		t.Fatalf("absolute capsule limits rejected: %v", err)
	}
	tests := map[string]func(*CapsuleLimits){
		"payload":             func(l *CapsuleLimits) { l.MaxPayloadBytes = AbsoluteMaxCapsulePayloadBytes + 1 },
		"assigned addresses":  func(l *CapsuleLimits) { l.MaxAssignedAddresses = AbsoluteMaxAssignedAddresses + 1 },
		"requested addresses": func(l *CapsuleLimits) { l.MaxRequestedAddresses = AbsoluteMaxRequestedAddresses + 1 },
		"routes":              func(l *CapsuleLimits) { l.MaxRoutes = AbsoluteMaxRoutes + 1 },
		"request IDs":         func(l *CapsuleLimits) { l.MaxRequestIDs = AbsoluteMaxRequestIDs + 1 },
		"state":               func(l *CapsuleLimits) { l.MaxStateBytes = AbsoluteMaxCapsuleStateBytes + 1 },
		"unknown payload":     func(l *CapsuleLimits) { l.MaxUnknownPayload = AbsoluteMaxUnknownCapsulePayloadBytes + 1 },
	}
	for name, mutate := range tests {
		t.Run(name, func(t *testing.T) {
			limits := maximum
			mutate(&limits)
			if err := limits.Validate(); !errors.Is(err, ErrLimitExceeded) {
				t.Fatalf("Validate() error = %v, want ErrLimitExceeded", err)
			}
		})
	}
}

func TestCapsulePolicyAbsoluteBounds(t *testing.T) {
	limits := DefaultCapsuleLimits()
	tests := map[string]CapsulePolicy{
		"assigned prefixes":  {AssignedPrefixCeiling: make([]netip.Prefix, AbsoluteMaxAssignedAddresses+1)},
		"requested prefixes": {RequestedPrefixCeiling: make([]netip.Prefix, AbsoluteMaxRequestedAddresses+1)},
		"routes":             {RouteCeiling: make([]Route, AbsoluteMaxRoutes+1)},
	}
	for name, policy := range tests {
		t.Run(name, func(t *testing.T) {
			if _, err := NewCapsuleState(limits, policy); !errors.Is(err, ErrLimitExceeded) {
				t.Fatalf("NewCapsuleState() error = %v, want ErrLimitExceeded", err)
			}
		})
	}
}

func FuzzCapsuleLimitsValidate(f *testing.F) {
	defaults := DefaultCapsuleLimits()
	f.Add(defaults.MaxPayloadBytes, defaults.MaxAssignedAddresses, defaults.MaxRequestedAddresses, defaults.MaxRoutes, defaults.MaxRequestIDs, defaults.MaxStateBytes, defaults.MaxUnknownPayload)
	f.Add(AbsoluteMaxCapsulePayloadBytes, AbsoluteMaxAssignedAddresses, AbsoluteMaxRequestedAddresses, AbsoluteMaxRoutes, AbsoluteMaxRequestIDs, AbsoluteMaxCapsuleStateBytes, AbsoluteMaxUnknownCapsulePayloadBytes)
	f.Add(AbsoluteMaxCapsulePayloadBytes+1, AbsoluteMaxAssignedAddresses+1, AbsoluteMaxRequestedAddresses+1, AbsoluteMaxRoutes+1, AbsoluteMaxRequestIDs+1, AbsoluteMaxCapsuleStateBytes+1, AbsoluteMaxUnknownCapsulePayloadBytes+1)
	f.Add(-1, -1, -1, -1, -1, -1, -1)
	f.Fuzz(func(t *testing.T, payload, assigned, requested, routes, requestIDs, state, unknown int) {
		limits := CapsuleLimits{
			MaxPayloadBytes:       payload,
			MaxAssignedAddresses:  assigned,
			MaxRequestedAddresses: requested,
			MaxRoutes:             routes,
			MaxRequestIDs:         requestIDs,
			MaxStateBytes:         state,
			MaxUnknownPayload:     unknown,
		}
		err := limits.Validate()
		valid := payload >= 0 && payload <= AbsoluteMaxCapsulePayloadBytes &&
			assigned >= 0 && assigned <= AbsoluteMaxAssignedAddresses &&
			requested >= 0 && requested <= AbsoluteMaxRequestedAddresses &&
			routes >= 0 && routes <= AbsoluteMaxRoutes && requestIDs >= 0 && requestIDs <= AbsoluteMaxRequestIDs &&
			state >= 0 && state <= AbsoluteMaxCapsuleStateBytes && unknown >= 0 &&
			unknown <= AbsoluteMaxUnknownCapsulePayloadBytes && unknown <= payload
		if (err == nil) != valid {
			t.Fatalf("Validate() error = %v, valid = %t, limits = %#v", err, valid, limits)
		}
	})
}

func TestCapsuleRejectsTypedNil(t *testing.T) {
	limits := DefaultCapsuleLimits()
	for _, capsule := range []Capsule{
		(*AddressAssign)(nil),
		(*AddressRequest)(nil),
		(*RouteAdvertisement)(nil),
		(*UnknownCapsule)(nil),
	} {
		if _, err := MarshalCapsule(capsule, limits); !errors.Is(err, ErrMalformed) {
			t.Fatalf("MarshalCapsule(%T) got %v", capsule, err)
		}
	}
}

func TestAddressAssignEncodingRejectsZeroRequestIDRejections(t *testing.T) {
	limits := DefaultCapsuleLimits()
	for _, prefix := range []netip.Prefix{
		netip.MustParsePrefix("0.0.0.0/32"),
		netip.MustParsePrefix("::/128"),
	} {
		address := Address{Prefix: prefix}
		capsule := &AddressAssign{Addresses: []Address{address}}
		if _, err := MarshalCapsule(capsule, limits); !errors.Is(err, ErrMalformed) {
			t.Fatalf("MarshalCapsule accepted zero-ID rejection %s: %v", prefix, err)
		}
		var stream bytes.Buffer
		encoder, err := NewEncoder(&stream, limits)
		if err != nil {
			t.Fatal(err)
		}
		if err := encoder.Encode(capsule); !errors.Is(err, ErrMalformed) {
			t.Fatalf("Encoder accepted zero-ID rejection %s: %v", prefix, err)
		}
		if stream.Len() != 0 {
			t.Fatalf("Encoder wrote %d bytes for zero-ID rejection %s", stream.Len(), prefix)
		}
		payload, err := appendAddress(nil, address, false)
		if err != nil {
			t.Fatal(err)
		}
		if _, _, err := ParseCapsule(capsuleFrame(CapsuleTypeAddressAssign, payload), limits); !errors.Is(err, ErrMalformed) {
			t.Fatalf("ParseCapsule accepted zero-ID rejection %s: %v", prefix, err)
		}
	}
}

func TestRouteAdvertisementOrdering(t *testing.T) {
	limits := DefaultCapsuleLimits()
	tests := []RouteAdvertisement{
		{Routes: []Route{
			{Start: netip.MustParseAddr("2001:db8::"), End: netip.MustParseAddr("2001:db8::1"), Protocol: 6},
			{Start: netip.MustParseAddr("10.0.0.0"), End: netip.MustParseAddr("10.0.0.1"), Protocol: 6},
		}},
		{Routes: []Route{
			{Start: netip.MustParseAddr("10.0.0.0"), End: netip.MustParseAddr("10.0.0.10"), Protocol: 6},
			{Start: netip.MustParseAddr("10.0.0.10"), End: netip.MustParseAddr("10.0.0.20"), Protocol: 6},
		}},
		{Routes: []Route{
			{Start: netip.MustParseAddr("10.0.0.0"), End: netip.MustParseAddr("10.0.0.100"), Protocol: 0},
			{Start: netip.MustParseAddr("10.0.0.50"), End: netip.MustParseAddr("10.0.0.60"), Protocol: 6},
		}},
	}
	for i := range tests {
		if _, err := MarshalCapsule(&tests[i], limits); !errors.Is(err, ErrMalformed) {
			t.Fatalf("case %d got %v, want ErrMalformed", i, err)
		}
	}
}

func BenchmarkValidateRouteAdvertisement1024(b *testing.B) {
	routes := make([]Route, 0, 1024)
	routes = append(routes, Route{
		Start:    benchmarkIPv4(0),
		End:      benchmarkIPv4(0),
		Protocol: 0,
	})
	for protocol := 1; protocol <= 255; protocol++ {
		count := 4
		if protocol <= 3 {
			count++
		}
		for offset := 1; offset <= count; offset++ {
			address := benchmarkIPv4(uint32(offset))
			routes = append(routes, Route{
				Start:    address,
				End:      address,
				Protocol: uint8(protocol),
			})
		}
	}
	if len(routes) != 1024 {
		b.Fatalf("built %d routes, want 1024", len(routes))
	}
	if err := validateRouteOrder(routes); err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	b.ResetTimer()
	for range b.N {
		if err := validateRouteOrder(routes); err != nil {
			b.Fatal(err)
		}
	}
}

func benchmarkIPv4(value uint32) netip.Addr {
	return netip.AddrFrom4([4]byte{
		byte(value >> 24),
		byte(value >> 16),
		byte(value >> 8),
		byte(value),
	})
}

func TestCapsuleStateReplacementPolicyAndBounds(t *testing.T) {
	limits := DefaultCapsuleLimits()
	state, err := NewCapsuleState(limits, CapsulePolicy{
		EnforceAssignedPrefixes:  true,
		AssignedPrefixCeiling:    []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")},
		EnforceRequestedPrefixes: true,
		RequestedPrefixCeiling:   []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")},
		EnforceRoutes:            true,
		RouteCeiling: []Route{{
			Start: netip.MustParseAddr("192.0.2.0"), End: netip.MustParseAddr("192.0.2.255"), Protocol: 0,
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := state.Apply(&AddressAssign{Addresses: []Address{{Prefix: netip.MustParsePrefix("10.1.0.0/16")}}}); err != nil {
		t.Fatal(err)
	}
	if err := state.Apply(&AddressAssign{}); err != nil {
		t.Fatal(err)
	}
	if got := state.Snapshot(); len(got.Assigned) != 0 {
		t.Fatalf("ADDRESS_ASSIGN did not replace prior state: %#v", got)
	}
	if err := state.Apply(&AddressAssign{Addresses: []Address{{Prefix: netip.MustParsePrefix("11.0.0.0/8")}}}); !errors.Is(err, ErrPolicyDenied) {
		t.Fatalf("assigned expansion got %v", err)
	}
	request := &AddressRequest{Addresses: []Address{{RequestID: 7, Prefix: netip.MustParsePrefix("10.2.0.0/16")}}}
	if err := state.Apply(request); err != nil {
		t.Fatal(err)
	}
	if err := state.Apply(request); !errors.Is(err, ErrMalformed) {
		t.Fatalf("request ID reuse got %v", err)
	}
	if err := state.Apply(&RouteAdvertisement{Routes: []Route{{
		Start: netip.MustParseAddr("192.0.2.10"), End: netip.MustParseAddr("192.0.2.20"), Protocol: 17,
	}}}); err != nil {
		t.Fatal(err)
	}
	if err := state.Apply(&RouteAdvertisement{Routes: []Route{{
		Start: netip.MustParseAddr("192.0.2.0"), End: netip.MustParseAddr("198.51.100.1"), Protocol: 17,
	}}}); !errors.Is(err, ErrPolicyDenied) {
		t.Fatalf("route expansion got %v", err)
	}
}

func TestCapsuleStateMatchesLocalAddressRequestsAndRejections(t *testing.T) {
	state, err := NewCapsuleState(DefaultCapsuleLimits(), CapsulePolicy{})
	if err != nil {
		t.Fatal(err)
	}
	request := &AddressRequest{Addresses: []Address{
		{RequestID: 1, Prefix: netip.MustParsePrefix("10.0.0.0/8")},
		{RequestID: 2, Prefix: netip.MustParsePrefix("2001:db8::/32")},
	}}
	if err := state.RegisterAddressRequest(request); err != nil {
		t.Fatal(err)
	}
	if got := state.Snapshot(); !reflect.DeepEqual(got.OutstandingRequests, map[uint64]netip.Prefix{
		1: netip.MustParsePrefix("10.0.0.0/8"),
		2: netip.MustParsePrefix("2001:db8::/32"),
	}) {
		t.Fatalf("unexpected outstanding requests: %#v", got.OutstandingRequests)
	}

	assign := &AddressAssign{Addresses: []Address{
		{RequestID: 1, Prefix: netip.MustParsePrefix("0.0.0.0/32")},
		{RequestID: 2, Prefix: netip.MustParsePrefix("::/128")},
		{RequestID: 0, Prefix: netip.MustParsePrefix("192.0.2.1/32")},
	}}
	if err := state.Apply(assign); err != nil {
		t.Fatal(err)
	}
	got := state.Snapshot()
	if want := []Address{{RequestID: 0, Prefix: netip.MustParsePrefix("192.0.2.1/32")}}; !reflect.DeepEqual(got.Assigned, want) {
		t.Fatalf("rejection sentinels entered assigned state: got %#v, want %#v", got.Assigned, want)
	}
	if len(got.OutstandingRequests) != 0 {
		t.Fatalf("responses did not settle outstanding requests: %#v", got.OutstandingRequests)
	}
	if want := map[uint64]netip.Prefix{
		1: netip.MustParsePrefix("10.0.0.0/8"),
		2: netip.MustParsePrefix("2001:db8::/32"),
	}; !reflect.DeepEqual(got.RejectedRequests, want) {
		t.Fatalf("unexpected rejected requests: got %#v, want %#v", got.RejectedRequests, want)
	}
	if err := state.Apply(&AddressAssign{Addresses: []Address{{
		RequestID: 0,
		Prefix:    netip.MustParsePrefix("192.0.2.1/32"),
	}}}); err != nil {
		t.Fatal(err)
	}
	if got := state.Snapshot(); len(got.RejectedRequests) != 2 {
		t.Fatalf("later full assignment lost rejection results: %#v", got.RejectedRequests)
	}
	if err := state.RegisterAddressRequest(request); !errors.Is(err, ErrMalformed) {
		t.Fatalf("local request ID reuse got %v, want ErrMalformed", err)
	}
}

func TestCapsuleStateRejectsZeroRequestIDRejectionSentinels(t *testing.T) {
	state, err := NewCapsuleState(DefaultCapsuleLimits(), CapsulePolicy{})
	if err != nil {
		t.Fatal(err)
	}
	if err := state.Apply(&AddressAssign{Addresses: []Address{{
		RequestID: 0,
		Prefix:    netip.MustParsePrefix("192.0.2.1/32"),
	}}}); err != nil {
		t.Fatal(err)
	}
	before := state.Snapshot()
	for _, prefix := range []netip.Prefix{
		netip.MustParsePrefix("0.0.0.0/32"),
		netip.MustParsePrefix("::/128"),
	} {
		if err := state.Apply(&AddressAssign{Addresses: []Address{{
			RequestID: 0,
			Prefix:    prefix,
		}}}); !errors.Is(err, ErrMalformed) {
			t.Fatalf("zero-ID rejection %s got %v, want ErrMalformed", prefix, err)
		}
		if after := state.Snapshot(); !reflect.DeepEqual(after, before) {
			t.Fatalf("zero-ID rejection %s changed state: before %#v, after %#v", prefix, before, after)
		}
	}
}

func TestCapsuleStateAcceptedAndUnmatchedAddressResponses(t *testing.T) {
	state, err := NewCapsuleState(DefaultCapsuleLimits(), CapsulePolicy{})
	if err != nil {
		t.Fatal(err)
	}
	request := &AddressRequest{Addresses: []Address{{
		RequestID: 7,
		Prefix:    netip.MustParsePrefix("10.0.0.0/8"),
	}}}
	if err := state.RegisterAddressRequest(request); err != nil {
		t.Fatal(err)
	}
	before := state.Snapshot()
	if err := state.Apply(&AddressAssign{Addresses: []Address{{
		RequestID: 8,
		Prefix:    netip.MustParsePrefix("0.0.0.0/32"),
	}}}); !errors.Is(err, ErrMalformed) {
		t.Fatalf("unmatched response got %v, want ErrMalformed", err)
	}
	if after := state.Snapshot(); !reflect.DeepEqual(after, before) {
		t.Fatalf("failed unmatched response changed state: before %#v, after %#v", before, after)
	}
	if err := state.Apply(&AddressAssign{Addresses: []Address{{
		RequestID: 7,
		Prefix:    netip.MustParsePrefix("::/128"),
	}}}); !errors.Is(err, ErrMalformed) {
		t.Fatalf("cross-family response got %v, want ErrMalformed", err)
	}
	if after := state.Snapshot(); !reflect.DeepEqual(after, before) {
		t.Fatalf("failed cross-family response changed state: before %#v, after %#v", before, after)
	}

	accepted := Address{RequestID: 7, Prefix: netip.MustParsePrefix("10.1.0.0/16")}
	if err := state.Apply(&AddressAssign{Addresses: []Address{accepted}}); err != nil {
		t.Fatal(err)
	}
	got := state.Snapshot()
	if !reflect.DeepEqual(got.Assigned, []Address{accepted}) || len(got.OutstandingRequests) != 0 || len(got.RejectedRequests) != 0 {
		t.Fatalf("unexpected accepted response state: %#v", got)
	}
	if err := state.Apply(&AddressAssign{Addresses: []Address{accepted}}); err != nil {
		t.Fatalf("repeated full assignment rejected: %v", err)
	}
	if err := state.Apply(&AddressAssign{}); err != nil {
		t.Fatal(err)
	}
	reassigned := Address{RequestID: 7, Prefix: netip.MustParsePrefix("10.2.0.0/16")}
	if err := state.Apply(&AddressAssign{Addresses: []Address{reassigned}}); err != nil {
		t.Fatalf("assignment after withdrawal rejected: %v", err)
	}
	if got := state.Snapshot(); !reflect.DeepEqual(got.Assigned, []Address{reassigned}) {
		t.Fatalf("unexpected reassigned state: %#v", got)
	}
}

func TestCapsuleStateMemoryLimitIsAtomic(t *testing.T) {
	limits := DefaultCapsuleLimits()
	limits.MaxStateBytes = 8
	state, err := NewCapsuleState(limits, CapsulePolicy{})
	if err != nil {
		t.Fatal(err)
	}
	if err := state.Apply(&AddressAssign{Addresses: []Address{{Prefix: netip.MustParsePrefix("2001:db8::/64")}}}); !errors.Is(err, ErrLimitExceeded) {
		t.Fatalf("state limit got %v", err)
	}
	if got := state.Snapshot(); got.Bytes != 0 || len(got.Assigned) != 0 {
		t.Fatalf("failed update changed state: %#v", got)
	}
}

func TestCapsuleStateConcurrentSnapshot(t *testing.T) {
	state, err := NewCapsuleState(DefaultCapsuleLimits(), CapsulePolicy{})
	if err != nil {
		t.Fatal(err)
	}
	const workers = 16
	var wg sync.WaitGroup
	for i := range workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			last := byte(i)
			capsule := &AddressAssign{Addresses: []Address{{Prefix: netip.PrefixFrom(netip.AddrFrom4([4]byte{10, last, 0, 0}), 16)}}}
			if err := state.Apply(capsule); err != nil {
				t.Errorf("Apply: %v", err)
			}
			_ = state.Snapshot()
		}()
	}
	wg.Wait()
	if got := state.Snapshot(); len(got.Assigned) != 1 {
		t.Fatalf("unexpected final state: %#v", got)
	}
}

func TestPrefixAndRouteCeilings(t *testing.T) {
	ceiling := []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")}
	if !PrefixWithinCeiling(netip.MustParsePrefix("10.1.0.0/16"), ceiling) {
		t.Fatal("narrow prefix rejected")
	}
	if PrefixWithinCeiling(netip.MustParsePrefix("0.0.0.0/0"), ceiling) {
		t.Fatal("wider prefix accepted")
	}
	routes := []Route{{Start: netip.MustParseAddr("10.0.0.0"), End: netip.MustParseAddr("10.0.0.255"), Protocol: 6}}
	if !RouteWithinCeiling(Route{Start: netip.MustParseAddr("10.0.0.10"), End: netip.MustParseAddr("10.0.0.20"), Protocol: 6}, routes) {
		t.Fatal("narrow route rejected")
	}
	if RouteWithinCeiling(Route{Start: netip.MustParseAddr("10.0.0.10"), End: netip.MustParseAddr("10.0.0.20"), Protocol: 0}, routes) {
		t.Fatal("all-protocol route accepted inside TCP-only ceiling")
	}
}

func capsuleFrame(typ CapsuleType, payload []byte) []byte {
	b, _ := appendVarint(nil, uint64(typ))
	b, _ = appendVarint(b, uint64(len(payload)))
	return append(b, payload...)
}

type shortWriter struct {
	w   io.Writer
	max int
}

func (w *shortWriter) Write(p []byte) (int, error) {
	if len(p) > w.max {
		p = p[:w.max]
	}
	return w.w.Write(p)
}

type panicReader struct{}

func (panicReader) Read([]byte) (int, error) {
	panic("capsule decoder read oversized body")
}

func TestCapsuleDecoderStreamsLargeUnknownAndRejectsTruncatedLength(t *testing.T) {
	limits := DefaultCapsuleLimits()
	limits.MaxPayloadBytes = 64
	limits.MaxUnknownPayload = 8

	var stream bytes.Buffer
	header, _ := appendVarint(nil, 0x55) // unknown capsule type
	header, _ = appendVarint(header, 65536)
	stream.Write(header)
	stream.Write(make([]byte, 65536))

	want := &AddressAssign{Addresses: []Address{{Prefix: netip.MustParsePrefix("10.0.0.0/8")}}}
	encoded, err := MarshalCapsule(want, DefaultCapsuleLimits())
	if err != nil {
		t.Fatal(err)
	}
	stream.Write(encoded)

	decoder, err := NewDecoder(&stream, limits)
	if err != nil {
		t.Fatal(err)
	}
	got, err := decoder.Decode()
	if err != nil {
		t.Fatalf("Decode() after oversized unknown capsule failed: %v", err)
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("Decode() = %#v, want %#v", got, want)
	}

	// Truncated header (type varint without length varint) must fail with ErrMalformed, not clean EOF.
	truncType, _ := appendVarint(nil, uint64(CapsuleTypeAddressAssign))
	truncDec, err := NewDecoder(bytes.NewReader(truncType), limits)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := truncDec.Decode(); !errors.Is(err, ErrMalformed) {
		t.Fatalf("truncated header Decode() = %v, want ErrMalformed", err)
	}
}

func FuzzParseCapsule(f *testing.F) {
	limits := DefaultCapsuleLimits()
	for _, capsule := range []Capsule{
		&AddressAssign{},
		&AddressRequest{Addresses: []Address{{RequestID: 1, Prefix: netip.MustParsePrefix("10.0.0.0/8")}}},
		&RouteAdvertisement{},
		&UnknownCapsule{CapsuleType: 0x40, Payload: []byte("seed")},
	} {
		data, err := MarshalCapsule(capsule, limits)
		if err != nil {
			f.Fatal(err)
		}
		f.Add(data)
	}
	f.Add([]byte{0x01, 0xff, 0xff})
	f.Fuzz(func(t *testing.T, data []byte) {
		capsule, consumed, err := ParseCapsule(data, limits)
		if err != nil {
			return
		}
		if consumed <= 0 || consumed > len(data) {
			t.Fatalf("invalid consumed count %d for %d bytes", consumed, len(data))
		}
		if _, err := MarshalCapsule(capsule, limits); err != nil {
			t.Fatalf("accepted capsule cannot be marshaled: %v", err)
		}
	})
}
