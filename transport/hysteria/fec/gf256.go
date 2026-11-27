// SPDX-License-Identifier: MIT

// Package fec implements adaptive systematic Cauchy Reed-Solomon forward error
// correction over GF(256) for RFC 9484 CONNECT-IP extension datagrams.
package fec

import (
	"errors"
	"fmt"
)

// GF(256) over primitive polynomial x^8 + x^4 + x^3 + x^2 + 1 (0x11d).
var (
	gfExp [512]byte
	gfLog [256]byte
	gfInv [256]byte
	gfMul [256][256]byte
)

func init() {
	x := 1
	for i := 0; i < 255; i++ {
		gfExp[i] = byte(x)
		gfExp[i+255] = byte(x)
		gfLog[x] = byte(i)
		x <<= 1
		if x&0x100 != 0 {
			x ^= 0x11d
		}
	}
	gfExp[510] = gfExp[0]
	gfExp[511] = gfExp[1]
	gfInv[0] = 0
	for a := 1; a < 256; a++ {
		gfInv[a] = gfExp[255-int(gfLog[a])]
	}
	for a := 0; a < 256; a++ {
		for b := 0; b < 256; b++ {
			if a == 0 || b == 0 {
				gfMul[a][b] = 0
			} else {
				gfMul[a][b] = gfExp[int(gfLog[a])+int(gfLog[b])]
			}
		}
	}
}

func gfDiv(a, b byte) byte {
	if a == 0 {
		return 0
	}
	return gfMul[a][gfInv[b]]
}

// mulAddSlice computes dst[i] ^= coeff * src[i] over GF(256).
// dst and src must have the same length.
func mulAddSlice(dst, src []byte, coeff byte) {
	if coeff == 0 {
		return
	}
	n := len(dst)
	if n == 0 {
		return
	}
	if coeff == 1 {
		i := 0
		for ; i+8 <= n; i += 8 {
			dst[i] ^= src[i]
			dst[i+1] ^= src[i+1]
			dst[i+2] ^= src[i+2]
			dst[i+3] ^= src[i+3]
			dst[i+4] ^= src[i+4]
			dst[i+5] ^= src[i+5]
			dst[i+6] ^= src[i+6]
			dst[i+7] ^= src[i+7]
		}
		for ; i < n; i++ {
			dst[i] ^= src[i]
		}
		return
	}
	tbl := &gfMul[coeff]
	i := 0
	for ; i+8 <= n; i += 8 {
		dst[i] ^= tbl[src[i]]
		dst[i+1] ^= tbl[src[i+1]]
		dst[i+2] ^= tbl[src[i+2]]
		dst[i+3] ^= tbl[src[i+3]]
		dst[i+4] ^= tbl[src[i+4]]
		dst[i+5] ^= tbl[src[i+5]]
		dst[i+6] ^= tbl[src[i+6]]
		dst[i+7] ^= tbl[src[i+7]]
	}
	for ; i < n; i++ {
		dst[i] ^= tbl[src[i]]
	}
}

// Codec performs systematic Cauchy Reed-Solomon encoding and erasure recovery
// for fixed (dataShards, parityShards) dimensions. A Codec instance is not safe
// for concurrent use; sessions keep per-direction caches.
type Codec struct {
	k int
	r int
	// parityMatrix is r x k in row-major order: C[i][j] = inv((i+k) ^ j).
	parityMatrix []byte
	// invCache caches inverted k x k matrices by erasure bitmask (k+r <= 64).
	invCache map[uint64][]byte
}

const maxCachedInversions = 64

type codecKey struct {
	k int
	r int
}

func NewCodec(dataShards, parityShards int) (*Codec, error) {
	if dataShards <= 0 || parityShards <= 0 || dataShards+parityShards > 255 {
		return nil, fmt.Errorf("invalid RS dimensions k=%d r=%d", dataShards, parityShards)
	}
	mat := make([]byte, parityShards*dataShards)
	for i := 0; i < parityShards; i++ {
		row := mat[i*dataShards : (i+1)*dataShards]
		x := byte(i + dataShards)
		for j := 0; j < dataShards; j++ {
			row[j] = gfInv[x^byte(j)]
		}
	}
	return &Codec{
		k:            dataShards,
		r:            parityShards,
		parityMatrix: mat,
		invCache:     make(map[uint64][]byte),
	}, nil
}

// Encode writes parityShards[0..r-1] from dataShards[0..k-1]. All slices must
// have identical length.
func (c *Codec) Encode(dataShards, parityShards [][]byte) error {
	if len(dataShards) != c.k || len(parityShards) != c.r {
		return errors.New("fec: shard slice length mismatch")
	}
	shardLen := len(dataShards[0])
	for i := 1; i < c.k; i++ {
		if len(dataShards[i]) != shardLen {
			return errors.New("fec: mismatched data shard length")
		}
	}
	for i := 0; i < c.r; i++ {
		if len(parityShards[i]) != shardLen {
			return errors.New("fec: mismatched parity shard length")
		}
		clear(parityShards[i])
		row := c.parityMatrix[i*c.k : (i+1)*c.k]
		for j := 0; j < c.k; j++ {
			mulAddSlice(parityShards[i], dataShards[j], row[j])
		}
	}
	return nil
}

// ReconstructData recovers every missing data shard (indices 0..k-1 where
// shards[i] == nil) in place using any k present shards from shards[0..k+r-1].
// All present shards must have the same length shardLen.
func (c *Codec) ReconstructData(shards [][]byte, shardLen int) error {
	total := c.k + c.r
	if len(shards) != total || shardLen <= 0 {
		return errors.New("fec: invalid reconstruct arguments")
	}
	missingData := 0
	var selected [64]int
	selectedCount := 0
	var mask uint64
	for i := 0; i < total; i++ {
		if len(shards[i]) == shardLen {
			if selectedCount < c.k {
				selected[selectedCount] = i
				selectedCount++
				if i < 64 {
					mask |= uint64(1) << uint(i)
				}
			}
		} else if i < c.k {
			missingData++
		}
	}
	if missingData == 0 {
		return nil
	}
	if selectedCount < c.k {
		return errors.New("fec: not enough shards to reconstruct")
	}

	var inv []byte
	useCache := total <= 64
	if useCache {
		inv = c.invCache[mask]
	}
	if inv == nil {
		sub := make([]byte, c.k*c.k)
		for rowIdx := 0; rowIdx < c.k; rowIdx++ {
			srcIdx := selected[rowIdx]
			dstRow := sub[rowIdx*c.k : (rowIdx+1)*c.k]
			if srcIdx < c.k {
				dstRow[srcIdx] = 1
			} else {
				pRow := srcIdx - c.k
				copy(dstRow, c.parityMatrix[pRow*c.k:(pRow+1)*c.k])
			}
		}
		var err error
		inv, err = invertMatrix(sub, c.k)
		if err != nil {
			return err
		}
		if useCache {
			if len(c.invCache) >= maxCachedInversions {
				clear(c.invCache)
			}
			c.invCache[mask] = inv
		}
	}

	// Reconstruct only the missing data rows.
	for row := 0; row < c.k; row++ {
		if len(shards[row]) == shardLen {
			continue
		}
		out := make([]byte, shardLen)
		invRow := inv[row*c.k : (row+1)*c.k]
		for col := 0; col < c.k; col++ {
			mulAddSlice(out, shards[selected[col]], invRow[col])
		}
		shards[row] = out
	}
	return nil
}

// invertMatrix inverts an n x n matrix over GF(256) using Gauss-Jordan elimination.
func invertMatrix(mat []byte, n int) ([]byte, error) {
	aug := make([]byte, n*2*n)
	for r := 0; r < n; r++ {
		copy(aug[r*2*n:r*2*n+n], mat[r*n:(r+1)*n])
		aug[r*2*n+n+r] = 1
	}
	stride := 2 * n
	for col := 0; col < n; col++ {
		pivotRow := -1
		for r := col; r < n; r++ {
			if aug[r*stride+col] != 0 {
				pivotRow = r
				break
			}
		}
		if pivotRow < 0 {
			return nil, errors.New("fec: singular matrix")
		}
		if pivotRow != col {
			for j := col; j < stride; j++ {
				aug[col*stride+j], aug[pivotRow*stride+j] = aug[pivotRow*stride+j], aug[col*stride+j]
			}
		}
		pivot := aug[col*stride+col]
		if pivot != 1 {
			invP := gfInv[pivot]
			tbl := &gfMul[invP]
			for j := col; j < stride; j++ {
				aug[col*stride+j] = tbl[aug[col*stride+j]]
			}
		}
		for r := 0; r < n; r++ {
			if r == col {
				continue
			}
			factor := aug[r*stride+col]
			if factor == 0 {
				continue
			}
			tbl := &gfMul[factor]
			dst := aug[r*stride:]
			src := aug[col*stride:]
			for j := col; j < stride; j++ {
				dst[j] ^= tbl[src[j]]
			}
		}
	}
	inv := make([]byte, n*n)
	for r := 0; r < n; r++ {
		copy(inv[r*n:(r+1)*n], aug[r*stride+n:r*stride+2*n])
	}
	return inv, nil
}
