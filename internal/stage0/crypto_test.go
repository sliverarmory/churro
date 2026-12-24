package stage0

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"testing"
)

func TestLegacyMaruVector(t *testing.T) {
	const iv = uint64(0x0123456789abcdef)
	if got, want := maruHash("kernel32.dll", iv), uint64(0xb1d0e524f687a839); got != want {
		t.Fatalf("maruHash = %016x, want %016x", got, want)
	}
	if got, want := maruHash("kernel32.dll\x00ignored", iv), maruHash("kernel32.dll", iv); got != want {
		t.Fatalf("C-string terminator changed hash: %016x != %016x", got, want)
	}
	long := string(bytes.Repeat([]byte{'x'}, 80))
	if got, want := maruHash(long, iv), maruHash(long[:64], iv); got != want {
		t.Fatalf("64-byte limit changed hash: %016x != %016x", got, want)
	}
	for _, length := range []int{0, 1, 11, 12, 15, 16, 17, 63, 64} {
		input := string(bytes.Repeat([]byte{'a'}, length))
		first := maruHash(input, iv)
		second := maruHash(input, iv)
		if first != second {
			t.Fatalf("length %d is not deterministic", length)
		}
	}
}

func TestPatchHashes(t *testing.T) {
	config := testBytes(randomizedDescriptorSize+8, 0x27)
	original := append([]byte(nil), config...)
	const iv = uint64(0xfedcba9876543210)
	if err := PatchHashes(config, iv); err != nil {
		t.Fatal(err)
	}
	if got := binary.LittleEndian.Uint64(config[descriptorHashIVOffset:]); got != iv {
		t.Fatalf("hash IV = %016x, want %016x", got, iv)
	}
	for i, name := range descriptorAPINames {
		if got, want := binary.LittleEndian.Uint64(config[descriptorHashesOffset+i*8:]), maruHash(name, iv); got != want {
			t.Fatalf("hash %d (%s) = %016x, want %016x", i, name, got, want)
		}
	}
	if !bytes.Equal(config[:descriptorHashIVOffset], original[:descriptorHashIVOffset]) ||
		!bytes.Equal(config[descriptorKeyOffset:descriptorHashesOffset], original[descriptorKeyOffset:descriptorHashesOffset]) ||
		!bytes.Equal(config[randomizedDescriptorSize:], original[randomizedDescriptorSize:]) {
		t.Fatal("PatchHashes changed a field outside the IV and hashes")
	}

	zeroConfig := append([]byte(nil), original...)
	if err := PatchHashes(zeroConfig[:randomizedDescriptorSize], 0); err != nil {
		t.Fatal(err)
	}
	if binary.LittleEndian.Uint64(zeroConfig[descriptorHashIVOffset:]) != 0 {
		t.Fatal("zero IV was not stored")
	}
	for i, name := range descriptorAPINames {
		if got, want := binary.LittleEndian.Uint64(zeroConfig[descriptorHashesOffset+i*8:]), maruHash(name, 0); got != want {
			t.Fatalf("zero-IV hash %d (%s) = %016x, want %016x", i, name, got, want)
		}
	}

	for _, size := range []int{0, 1, randomizedDescriptorSize - 1} {
		short := testBytes(size, 0x39)
		before := append([]byte(nil), short...)
		if err := PatchHashes(short, iv); err == nil {
			t.Fatalf("accepted %d-byte config", size)
		}
		if !bytes.Equal(short, before) {
			t.Fatalf("short %d-byte config mutated on error", size)
		}
	}
}

func TestLegacyARXCTRVector(t *testing.T) {
	var key, counter [16]byte
	for i := range key {
		key[i] = byte(i)
		counter[i] = byte(0xf0 + i)
	}
	data := make([]byte, 37)
	for i := range data {
		data[i] = byte(i)
	}
	arxCTR(data, &key, &counter)
	if got, want := hex.EncodeToString(data), "f09fabf1fa514fc6c8997bccd4975eb1457cb0e25cda6d3d8745efcd499df3e5936f72ebb5"; got != want {
		t.Fatalf("ciphertext = %s, want %s", got, want)
	}
	if got, want := hex.EncodeToString(counter[:]), "f0f1f2f3f4f5f6f7f8f9fafbfcfdff02"; got != want {
		t.Fatalf("counter = %s, want %s", got, want)
	}
	copy(counter[:], mustDecodeHex(t, "f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff"))
	arxCTR(data, &key, &counter)
	for i, b := range data {
		if b != byte(i) {
			t.Fatalf("decrypted byte %d = %02x, want %02x", i, b, byte(i))
		}
	}
}

func TestARXCTRRoundtripAndCounterCarry(t *testing.T) {
	var key [16]byte
	for i := range key {
		key[i] = byte(3*i + 1)
	}
	for _, length := range []int{0, 1, 15, 16, 17, 31, 32, 33, 77, 4097} {
		t.Run(hex.EncodeToString([]byte{byte(length), byte(length >> 8)}), func(t *testing.T) {
			startCounter := [16]byte{0xfe, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff}
			initialCounter := startCounter
			counter := startCounter
			plain := make([]byte, length)
			for i := range plain {
				plain[i] = byte(i*29 + 7)
			}
			data := append([]byte(nil), plain...)
			arxCTR(data, &key, &counter)
			blocks := (length + 15) / 16
			for i := 0; i < blocks; i++ {
				for j := len(initialCounter) - 1; j >= 0; j-- {
					initialCounter[j]++
					if initialCounter[j] != 0 {
						break
					}
				}
			}
			if counter != initialCounter {
				t.Fatalf("counter = %x, want %x", counter, initialCounter)
			}
			if length > 0 && bytes.Equal(data, plain) {
				t.Fatal("ciphertext equals plaintext")
			}
			counter = startCounter
			arxCTR(data, &key, &counter)
			if !bytes.Equal(data, plain) {
				t.Fatal("roundtrip differs")
			}
		})
	}
}

func TestARXCTRDoesNotMutateKey(t *testing.T) {
	key := [16]byte{0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15}
	original := key
	counter := [16]byte{}
	data := bytes.Repeat([]byte{0x5a}, 65)
	arxCTR(data, &key, &counter)
	if key != original {
		t.Fatal("key mutated")
	}
}

func mustDecodeHex(t *testing.T, value string) []byte {
	t.Helper()
	decoded, err := hex.DecodeString(value)
	if err != nil {
		t.Fatal(err)
	}
	return decoded
}
