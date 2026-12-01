// SPDX-License-Identifier: MIT

package hysteria

import (
	"encoding/base64"
	"strings"
)

// Keep ordinary bearer tokens wire-compatible. HTTP field values cannot carry
// arbitrary bytes (including leading/trailing whitespace). Tag encoded forms
// and escape the prefix itself so each credential has an unambiguous value.
const encodedAuthPrefix = "base64:"

func encodeAuthToken(raw []byte) string {
	if len(raw) == 0 {
		return ""
	}
	token := string(raw)
	if strings.HasPrefix(token, encodedAuthPrefix) || token[0] == ' ' || token[len(token)-1] == ' ' {
		return encodedAuthPrefix + base64.RawURLEncoding.EncodeToString(raw)
	}
	for _, b := range raw {
		if b < 0x20 || b > 0x7e {
			return encodedAuthPrefix + base64.RawURLEncoding.EncodeToString(raw)
		}
	}
	return token
}

func decodeAuthToken(header string) []byte {
	encoded, ok := strings.CutPrefix(header, encodedAuthPrefix)
	if !ok {
		return []byte(header)
	}
	token, err := base64.RawURLEncoding.Strict().DecodeString(encoded)
	if err != nil {
		return nil
	}
	return token
}
