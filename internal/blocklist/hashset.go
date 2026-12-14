package blocklist

import (
	"math"
	"math/bits"
	"slices"
)

const (
	fnvOffset64          = 14695981039346656037
	fnvPrime64           = 1099511628211
	hashSetKeysPerBucket = 4
	hashBits             = 64
)

// hashSet is a GC-free immutable set of sorted 64-bit hashes with a top-bits prefix index.
// 1,000,000 domains consume ~10 MB RAM with zero Go pointers.
type hashSet struct {
	keys  []uint64
	idx   []uint32
	shift uint
}

func newHashSet(keys []uint64) hashSet {
	if len(keys) == 0 {
		return hashSet{}
	}

	slices.Sort(keys)
	keys = slices.Compact(keys)

	// Reclaim slack capacity left by appends and duplicates.
	if cap(keys) > len(keys) {
		keys = slices.Clone(keys)
	}

	if uint64(len(keys)) >= math.MaxUint32 {
		panic("blocklist: too many entries for hashSet")
	}

	indexBits := max(1, bits.Len(uint(len(keys)/hashSetKeysPerBucket)))
	shift := uint(hashBits - indexBits)
	idx := make([]uint32, 1<<indexBits+1)

	pos := 0
	for prefix := range idx {
		for pos < len(keys) && keys[pos]>>shift < uint64(prefix) {
			pos++
		}
		idx[prefix] = uint32(pos)
	}

	return hashSet{keys: keys, idx: idx, shift: shift}
}

func (s hashSet) len() int {
	return len(s.keys)
}

func (s hashSet) contains(h uint64) bool {
	if len(s.keys) == 0 {
		return false
	}
	prefix := h >> s.shift
	return slices.Contains(s.keys[s.idx[prefix]:s.idx[prefix+1]], h)
}

func lowerASCII(b byte) byte {
	if b >= 'A' && b <= 'Z' {
		return b + ('a' - 'A')
	}
	return b
}

func fnvStep(h uint64, b byte) uint64 {
	h ^= uint64(b)
	h *= fnvPrime64
	return h
}

// mix applies SplitMix64 finalization so top bits are uniformly distributed for prefix indexing.
func mix(h uint64) uint64 {
	h ^= h >> 30
	h *= 0xbf58476d1ce4e5b9
	h ^= h >> 27
	h *= 0x94d049bb133111eb
	h ^= h >> 31
	return h
}

// hashExact hashes an ASCII domain/IP case-insensitively, ignoring leading/trailing dots.
func hashExact(s string) uint64 {
	start, end := 0, len(s)
	for start < end && s[start] == '.' {
		start++
	}
	for end > start && s[end-1] == '.' {
		end--
	}

	var h uint64 = fnvOffset64
	for i := start; i < end; i++ {
		h = fnvStep(h, lowerASCII(s[i]))
	}
	return mix(h)
}

// hashReversed hashes a normalized wildcard suffix backwards so walk() can match subdomains zero-alloc.
func hashReversed(s string) uint64 {
	var h uint64 = fnvOffset64
	for i := len(s) - 1; i >= 0; i-- {
		h = fnvStep(h, lowerASCII(s[i]))
	}
	return mix(h)
}
