// SPDX-License-Identifier: MIT

package hysteria

import (
	"errors"
	"net/netip"
	"reflect"
	"testing"

	"github.com/syx0310/hysteriaguard/transport/hysteria/connectip"
)

func TestAddressAllocatorConcreteNoPreferenceAndFullReplacement(t *testing.T) {
	pool := []netip.Prefix{
		netip.MustParsePrefix("10.0.0.2/32"),
		netip.MustParsePrefix("10.0.0.3/32"),
		netip.MustParsePrefix("2001:db8::2/128"),
	}
	allocator := newAddressAllocator(pool)
	first, err := allocator.assign(&connectip.AddressRequest{Addresses: []connectip.Address{
		{RequestID: 2, Prefix: netip.MustParsePrefix("0.0.0.0/32")},
		{RequestID: 1, Prefix: netip.MustParsePrefix("10.0.0.3/32")},
	}})
	if err != nil {
		t.Fatal(err)
	}
	wantFirst := []connectip.Address{
		{RequestID: 2, Prefix: pool[0]},
		{RequestID: 1, Prefix: pool[1]},
		{RequestID: 0, Prefix: pool[2]},
	}
	if !reflect.DeepEqual(first.Addresses, wantFirst) {
		t.Fatalf("first assignment = %#v, want %#v", first.Addresses, wantFirst)
	}

	second, err := allocator.assign(&connectip.AddressRequest{Addresses: []connectip.Address{{
		RequestID: 3, Prefix: netip.MustParsePrefix("::/128"),
	}}})
	if err != nil {
		t.Fatal(err)
	}
	wantSecond := []connectip.Address{
		{RequestID: 2, Prefix: pool[0]},
		{RequestID: 1, Prefix: pool[1]},
		{RequestID: 3, Prefix: pool[2]},
	}
	if !reflect.DeepEqual(second.Addresses, wantSecond) {
		t.Fatalf("second full snapshot = %#v, want %#v", second.Addresses, wantSecond)
	}

	exhausted, err := allocator.assign(&connectip.AddressRequest{Addresses: []connectip.Address{
		{RequestID: 5, Prefix: netip.MustParsePrefix("0.0.0.0/24")},
		{RequestID: 4, Prefix: netip.MustParsePrefix("192.0.2.1/32")},
	}})
	if err != nil {
		t.Fatal(err)
	}
	wantExhausted := append(append([]connectip.Address(nil), wantSecond...),
		connectip.Address{RequestID: 4, Prefix: netip.MustParsePrefix("0.0.0.0/32")},
		connectip.Address{RequestID: 5, Prefix: netip.MustParsePrefix("0.0.0.0/32")},
	)
	if !reflect.DeepEqual(exhausted.Addresses, wantExhausted) {
		t.Fatalf("exhausted response = %#v, want %#v", exhausted.Addresses, wantExhausted)
	}

	next, err := allocator.assign(&connectip.AddressRequest{Addresses: []connectip.Address{{
		RequestID: 6, Prefix: netip.MustParsePrefix("::/64"),
	}}})
	if err != nil {
		t.Fatal(err)
	}
	if len(next.Addresses) != len(pool)+1 || next.Addresses[len(pool)].RequestID != 6 ||
		next.Addresses[len(pool)].Prefix != netip.MustParsePrefix("::/128") {
		t.Fatalf("subsequent rejection response = %#v", next.Addresses)
	}
	for _, address := range next.Addresses {
		if address.RequestID == 4 || address.RequestID == 5 {
			t.Fatal("prior rejection leaked into a subsequent full snapshot")
		}
	}
}

func TestAddressAllocatorPrefersRequestedPrefixLength(t *testing.T) {
	pool := []netip.Prefix{
		netip.MustParsePrefix("10.0.0.0/24"),
		netip.MustParsePrefix("10.1.0.2/32"),
	}
	allocator := newAddressAllocator(pool)
	assignment, err := allocator.assign(&connectip.AddressRequest{Addresses: []connectip.Address{
		{RequestID: 1, Prefix: netip.MustParsePrefix("0.0.0.0/32")},
		{RequestID: 2, Prefix: netip.MustParsePrefix("0.0.0.0/24")},
	}})
	if err != nil {
		t.Fatal(err)
	}
	if assignment.Addresses[0].RequestID != 2 || assignment.Addresses[1].RequestID != 1 {
		t.Fatalf("prefix-length preferences were not honored: %#v", assignment.Addresses)
	}
}

func TestAddressAllocatorRejectsEmptyRequest(t *testing.T) {
	allocator := newAddressAllocator(nil)
	if _, err := allocator.assign(nil); !errors.Is(err, ErrInvalidAddressRequest) {
		t.Fatalf("nil request error = %v", err)
	}
	if _, err := allocator.assign(&connectip.AddressRequest{}); !errors.Is(err, ErrInvalidAddressRequest) {
		t.Fatalf("empty request error = %v", err)
	}
	for _, request := range []*connectip.AddressRequest{
		{Addresses: []connectip.Address{{RequestID: 0, Prefix: netip.MustParsePrefix("0.0.0.0/32")}}},
		{Addresses: []connectip.Address{
			{RequestID: 1, Prefix: netip.MustParsePrefix("0.0.0.0/32")},
			{RequestID: 1, Prefix: netip.MustParsePrefix("::/128")},
		}},
	} {
		if _, err := allocator.assign(request); !errors.Is(err, ErrInvalidAddressRequest) {
			t.Fatalf("invalid request %#v error = %v", request, err)
		}
	}
}

func TestCapsuleStateAcceptsNoPreferenceAddressRequest(t *testing.T) {
	state, err := connectip.NewCapsuleState(connectip.DefaultCapsuleLimits(), connectip.CapsulePolicy{
		EnforceRequestedPrefixes: true,
		RequestedPrefixCeiling:   []netip.Prefix{netip.MustParsePrefix("10.0.0.0/24")},
	})
	if err != nil {
		t.Fatal(err)
	}
	request := &connectip.AddressRequest{Addresses: []connectip.Address{
		{RequestID: 1, Prefix: netip.MustParsePrefix("0.0.0.0/32")},
		{RequestID: 2, Prefix: netip.MustParsePrefix("::/64")},
	}}
	if err := state.Apply(request); err != nil {
		t.Fatalf("no-preference request rejected: %v", err)
	}
	if err := state.Apply(request); !errors.Is(err, connectip.ErrMalformed) {
		t.Fatalf("no-preference Request ID reuse error = %v", err)
	}
}
