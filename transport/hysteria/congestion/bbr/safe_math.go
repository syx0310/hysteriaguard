package bbr

import (
	"math"
	"math/bits"
)

// saturatingMulDiv returns min(a*b/div, limit) using a 128-bit product.
func saturatingMulDiv(a, b, div, limit uint64) uint64 {
	if a == 0 || b == 0 || limit == 0 {
		return 0
	}
	if div == 0 {
		return limit
	}
	hi, lo := bits.Mul64(a, b)
	if hi >= div {
		return limit
	}
	quotient, _ := bits.Div64(hi, lo, div)
	if quotient > limit {
		return limit
	}
	return quotient
}

func saturatingScale(value uint64, scale float64, limit uint64) uint64 {
	if value == 0 || scale <= 0 || math.IsNaN(scale) {
		return 0
	}
	result := float64(value) * scale
	if math.IsInf(result, 1) || result >= float64(limit) {
		return limit
	}
	return uint64(result)
}
