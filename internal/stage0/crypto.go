package stage0

import (
	"encoding/binary"
	"math/bits"
)

const (
	hashRotA     = 3
	hashRotB     = 13
	hashRounds   = 27
	cipherRounds = 20
)

var cipherRotations = [6]uint32{4, 4, 16, 23, 22, 11}

func maruHash(input string, iv uint64) uint64 {
	b := []byte(input)
	for i, c := range b {
		if c == 0 {
			b = b[:i]
			break
		}
	}
	if len(b) > 64 {
		b = b[:64]
	}
	length := len(b)
	h := iv
	for len(b) >= 16 {
		h ^= hashCipher(b[:16], h)
		b = b[16:]
	}
	var block [16]byte
	copy(block[:], b)
	block[len(b)] = 0x80
	if len(b) >= 12 {
		h ^= hashCipher(block[:], h)
		block = [16]byte{}
	}
	binary.LittleEndian.PutUint32(block[12:], uint32(length*8))
	return h ^ hashCipher(block[:], h)
}

func hashCipher(key []byte, input uint64) uint64 {
	k := [4]uint32{
		binary.LittleEndian.Uint32(key[0:4]),
		binary.LittleEndian.Uint32(key[4:8]),
		binary.LittleEndian.Uint32(key[8:12]),
		binary.LittleEndian.Uint32(key[12:16]),
	}
	w0, w1 := uint32(input), uint32(input>>32)
	for i := uint32(0); i < hashRounds; i++ {
		w0 = (bits.RotateLeft32(w0, -hashRotA) + w1) ^ k[0]
		w1 = bits.RotateLeft32(w1, hashRotB) ^ w0
		t := k[3]
		k[3] = (bits.RotateLeft32(k[1], -hashRotA) + k[0]) ^ i
		k[0] = bits.RotateLeft32(k[0], hashRotB) ^ k[3]
		k[1], k[2] = k[2], t
	}
	return uint64(w1)<<32 | uint64(w0)
}

func arxCTR(data []byte, key *[16]byte, counter *[16]byte) {
	var stream [16]byte
	for len(data) > 0 {
		stream = *counter
		blockCipher(&stream, key)
		n := min(len(data), len(stream))
		for i := 0; i < n; i++ {
			data[i] ^= stream[i]
		}
		data = data[n:]
		for i := len(counter) - 1; i >= 0; i-- {
			counter[i]++
			if counter[i] != 0 {
				break
			}
		}
	}
}

func blockCipher(block *[16]byte, key *[16]byte) {
	var w, k [4]uint32
	for i := range w {
		w[i] = binary.LittleEndian.Uint32(block[i*4:])
		k[i] = binary.LittleEndian.Uint32(key[i*4:])
		w[i] ^= k[i]
	}
	r := cipherRotations
	for i := 0; i < cipherRounds; i++ {
		w[0] += w[1]
		w[1] = bits.RotateLeft32(w[1], int(r[0])) ^ w[0]
		w[2] += w[3]
		w[3] = bits.RotateLeft32(w[3], int(r[1])) ^ w[2]
		w[2] += w[1]
		w[0] = bits.RotateLeft32(w[0], -int(r[2])) + w[3]
		w[3] = bits.RotateLeft32(w[3], int(r[3])) ^ w[0]
		w[1] = bits.RotateLeft32(w[1], -int(r[4])) ^ w[2]
		w[2] = bits.RotateLeft32(w[2], int(r[5]))
	}
	for i := range w {
		binary.LittleEndian.PutUint32(block[i*4:], w[i]^k[i])
	}
}
