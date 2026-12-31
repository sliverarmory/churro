package stage0

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"testing"
)

func TestPatchHashesDirectProfile(t *testing.T) {
	config := testBytes(randomizedDescriptorSize+8, 0x27)
	binary.LittleEndian.PutUint32(config[descriptorFlagsOffset:], binary.LittleEndian.Uint32(config[descriptorFlagsOffset:])|directSyscallsFlag)
	original := bytes.Clone(config)
	const iv = uint64(0xfedcba9876543210)
	if err := PatchHashes(config, iv); err != nil {
		t.Fatal(err)
	}
	for i, name := range directDescriptorAPINames {
		got := binary.LittleEndian.Uint64(config[descriptorHashesOffset+i*8:])
		if want := maruHash(name, iv); got != want {
			t.Errorf("direct hash %d (%s) = %016x, want %016x", i, name, got, want)
		}
	}
	if !bytes.Equal(config[:descriptorHashIVOffset], original[:descriptorHashIVOffset]) ||
		!bytes.Equal(config[descriptorKeyOffset:descriptorHashesOffset], original[descriptorKeyOffset:descriptorHashesOffset]) ||
		!bytes.Equal(config[randomizedDescriptorSize:], original[randomizedDescriptorSize:]) {
		t.Fatal("PatchHashes changed a field outside the IV and hashes")
	}
}

func TestRandomizeRoundtripAllArchitectures(t *testing.T) {
	for _, arch := range []string{"386", "amd64", "arm64"} {
		t.Run(arch, func(t *testing.T) {
			loader := testLoader(512)
			payload := testBytes(97, 0x31)
			loaderBefore := append([]byte(nil), loader...)
			payloadBefore := append([]byte(nil), payload...)
			seed := testBytes(DecoderSize+57, 0x72)
			reader := bytes.NewReader(seed)
			image, err := Randomize(arch, loader, payload, reader)
			if err != nil {
				t.Fatal(err)
			}
			if reader.Len() != 0 {
				t.Fatalf("%d entropy bytes left", reader.Len())
			}
			if got, want := len(image), DecoderSize+len(loader)+len(payload); got != want {
				t.Fatalf("image length = %d, want %d", got, want)
			}
			if !bytes.Equal(loader, loaderBefore) || !bytes.Equal(payload, payloadBefore) {
				t.Fatal("Randomize mutated an input")
			}
			if bytes.Equal(image[DecoderSize:DecoderSize+len(loader)], loader) {
				t.Fatal("loader was not encrypted")
			}
			if bytes.Equal(image[DecoderSize+len(loader):], payload) {
				t.Fatal("payload was not encrypted")
			}

			decodedLoader, decodedPayload := decodeImageForTest(t, image, len(loader))
			descriptor := decodedLoader[len(decodedLoader)-randomizedDescriptorSize:]
			originalDescriptor := loaderBefore[len(loaderBefore)-randomizedDescriptorSize:]
			if !bytes.Equal(descriptor[:descriptorHashIVOffset], originalDescriptor[:descriptorHashIVOffset]) {
				t.Fatal("existing descriptor base changed")
			}
			if !bytes.Equal(decodedLoader[:len(decodedLoader)-randomizedDescriptorSize], loaderBefore[:len(loaderBefore)-randomizedDescriptorSize]) {
				t.Fatal("loader code changed")
			}
			iv := binary.LittleEndian.Uint64(seed[:8])
			if got := binary.LittleEndian.Uint64(descriptor[descriptorHashIVOffset:]); got != iv {
				t.Fatalf("hash IV = %016x, want %016x", got, iv)
			}
			if !bytes.Equal(descriptor[descriptorKeyOffset:descriptorCounterOffset], seed[8:24]) {
				t.Fatal("payload key mismatch")
			}
			if !bytes.Equal(descriptor[descriptorCounterOffset:descriptorReservedOffset], seed[24:40]) {
				t.Fatal("payload counter mismatch")
			}
			if got := binary.LittleEndian.Uint64(descriptor[descriptorReservedOffset:]); got != uint64(len(loader)) {
				t.Fatalf("decoded loader length = %d, want %d", got, len(loader))
			}
			for i, name := range descriptorAPINames {
				got := binary.LittleEndian.Uint64(descriptor[descriptorHashesOffset+i*8:])
				if want := maruHash(name, iv); got != want {
					t.Fatalf("hash %d (%s) = %016x, want %016x", i, name, got, want)
				}
			}
			if !bytes.Equal(decodedPayload, payloadBefore) {
				t.Fatal("payload roundtrip differs")
			}
			if err := executeDecoderForTest(arch, image); err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(image[DecoderSize:DecoderSize+len(loader)], decodedLoader) {
				t.Fatal("native decoder and host decoder differ")
			}
			image[0] ^= 0xff
			image[DecoderSize] ^= 0xff
			image[len(image)-1] ^= 0xff
			if !bytes.Equal(loader, loaderBefore) || !bytes.Equal(payload, payloadBefore) {
				t.Fatal("output aliases an input")
			}
		})
	}
}

func TestRandomizeRetainsDirectHashProfile(t *testing.T) {
	loader := testLoader(512)
	descriptor := loader[len(loader)-randomizedDescriptorSize:]
	binary.LittleEndian.PutUint32(descriptor[descriptorFlagsOffset:], binary.LittleEndian.Uint32(descriptor[descriptorFlagsOffset:])|directSyscallsFlag)
	seed := testBytes(DecoderSize+57, 0x72)
	image, err := Randomize("amd64", loader, testBytes(97, 0x31), bytes.NewReader(seed))
	if err != nil {
		t.Fatal(err)
	}
	decodedLoader, _ := decodeImageForTest(t, image, len(loader))
	descriptor = decodedLoader[len(decodedLoader)-randomizedDescriptorSize:]
	if got := binary.LittleEndian.Uint32(descriptor[descriptorFlagsOffset:]); got&directSyscallsFlag == 0 {
		t.Fatalf("direct-syscall flag was not retained: flags = %#x", got)
	}
	iv := binary.LittleEndian.Uint64(seed[:8])
	for i, name := range directDescriptorAPINames {
		got := binary.LittleEndian.Uint64(descriptor[descriptorHashesOffset+i*8:])
		if want := maruHash(name, iv); got != want {
			t.Errorf("randomized direct hash %d (%s) = %016x, want %016x", i, name, got, want)
		}
	}
}

func TestRandomizeDeterministicAndVariable(t *testing.T) {
	loader := testLoader(512)
	payload := testBytes(35, 0x91)
	for _, arch := range []string{"386", "amd64", "arm64"} {
		seed := testBytes(DecoderSize+57, 0x18)
		first, err := Randomize(arch, loader, payload, bytes.NewReader(seed))
		if err != nil {
			t.Fatal(err)
		}
		second, err := Randomize(arch, loader, payload, bytes.NewReader(seed))
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(first, second) {
			t.Fatalf("%s deterministic reader produced different images", arch)
		}
		changedSeed := append([]byte(nil), seed...)
		changedSeed[0]++
		changedSeed[100]++
		changedSeed[300]++
		third, err := Randomize(arch, loader, payload, bytes.NewReader(changedSeed))
		if err != nil {
			t.Fatal(err)
		}
		if bytes.Equal(first, third) || bytes.Equal(first[:DecoderSize], third[:DecoderSize]) {
			t.Fatalf("%s entropy did not change image and decoder", arch)
		}
	}
}

func TestRandomizeLoaderKeyLengths(t *testing.T) {
	seen := make(map[byte]bool)
	for selector := 0; selector < 3; selector++ {
		seed := testBytes(DecoderSize+57, byte(selector+1))
		seed[40] = byte(selector)
		image, err := Randomize("amd64", testLoader(512), nil, bytes.NewReader(seed))
		if err != nil {
			t.Fatal(err)
		}
		keyLength := image[decoderKeyLengthOffset]
		seen[keyLength] = true
		if !bytes.Equal(image[decoderKeyOffset:decoderKeyOffset+int(keyLength)], seed[41:41+int(keyLength)]) {
			t.Fatal("decoder key differs from entropy")
		}
		decodeImageForTest(t, image, 512)
	}
	if !seen[4] || !seen[8] || !seen[16] {
		t.Fatalf("key lengths seen: %v", seen)
	}
}

func TestRandomizeNilEntropyAndEmptyPayload(t *testing.T) {
	for _, arch := range []string{"386", "amd64", "arm64"} {
		image, err := Randomize(arch, testLoader(randomizedDescriptorSize), nil, nil)
		if err != nil {
			t.Fatalf("%s: %v", arch, err)
		}
		if len(image) != DecoderSize+randomizedDescriptorSize {
			t.Fatalf("%s: unexpected output length %d", arch, len(image))
		}
	}
}

func TestRandomizeMalformedArguments(t *testing.T) {
	loader := testLoader(randomizedDescriptorSize)
	if image, err := Randomize("arm", loader, nil, bytes.NewReader(testBytes(DecoderSize+57, 1))); err == nil || image != nil {
		t.Fatal("unsupported architecture accepted")
	}
	for _, size := range []int{0, 1, randomizedDescriptorSize - 1} {
		if image, err := Randomize("amd64", testLoader(size), nil, bytes.NewReader(testBytes(DecoderSize+57, 1))); err == nil || image != nil {
			t.Fatalf("loader size %d accepted", size)
		}
	}
	for _, available := range []int{0, 1, 39, 40, 41, 42, 56, 57, 100, 312} {
		seed := testBytes(DecoderSize+57, 0x51)
		reader := io.LimitReader(bytes.NewReader(seed), int64(available))
		before := append([]byte(nil), loader...)
		if image, err := Randomize("386", loader, []byte{1, 2, 3}, reader); err == nil || image != nil {
			t.Fatalf("%d entropy bytes accepted", available)
		}
		if !bytes.Equal(loader, before) {
			t.Fatalf("input mutated with %d entropy bytes", available)
		}
	}
	sentinel := errors.New("entropy failed")
	reader := io.MultiReader(bytes.NewReader(testBytes(41, 1)), errorReaderForTest{err: sentinel})
	if _, err := Randomize("arm64", loader, nil, reader); !errors.Is(err, sentinel) {
		t.Fatalf("entropy error = %v", err)
	}
}

func TestDecoderPolymorphism(t *testing.T) {
	for _, arch := range []string{"386", "amd64", "arm64"} {
		for _, keySize := range []int{4, 8, 16} {
			for choice := 0; choice < 16; choice++ {
				name := fmt.Sprintf("%s/key_%d/choices_%02x", arch, keySize, choice)
				t.Run(name, func(t *testing.T) {
					prefix := testBytes(DecoderSize, byte(choice+keySize))
					prefix[248] = byte(choice & 1)
					prefix[249] = byte((choice >> 1) & 1)
					prefix[250] = byte((choice >> 2) & 1)
					prefix[251] = byte((choice >> 3) & 1)
					key := testBytes(keySize, byte(choice+11))
					loaderSize := 173
					if err := buildDecoder(arch, prefix, loaderSize, key); err != nil {
						t.Fatal(err)
					}
					plainLoader := testBytes(loaderSize, 0x63)
					plainPayload := testBytes(29, 0x27)
					image := make([]byte, DecoderSize+loaderSize+len(plainPayload))
					copy(image, prefix)
					copy(image[DecoderSize:], plainLoader)
					for i := 0; i < loaderSize; i++ {
						image[DecoderSize+i] ^= key[i%len(key)]
					}
					copy(image[DecoderSize+loaderSize:], plainPayload)
					if err := executeDecoderForTest(arch, image); err != nil {
						t.Fatal(err)
					}
					if !bytes.Equal(image[DecoderSize:DecoderSize+loaderSize], plainLoader) {
						t.Fatal("decoded loader differs")
					}
					if !bytes.Equal(image[DecoderSize+loaderSize:], plainPayload) {
						t.Fatal("decoder modified payload")
					}
				})
			}
		}
	}
}

func TestARM64LargeLoaderAndCacheMaintenance(t *testing.T) {
	prefix := testBytes(DecoderSize, 0x42)
	key := testBytes(16, 0x91)
	const loaderSize = 65537
	if err := buildDecoder("arm64", prefix, loaderSize, key); err != nil {
		t.Fatal(err)
	}
	image := make([]byte, DecoderSize+loaderSize)
	copy(image, prefix)
	for i := 0; i < loaderSize; i++ {
		image[DecoderSize+i] = byte(i*7) ^ key[i%len(key)]
	}
	if err := executeDecoderForTest("arm64", image); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < loaderSize; i++ {
		if image[DecoderSize+i] != byte(i*7) {
			t.Fatalf("loader mismatch at %d", i)
		}
	}
}

type errorReaderForTest struct {
	err error
}

func (r errorReaderForTest) Read([]byte) (int, error) {
	return 0, r.err
}

func testBytes(length int, seed byte) []byte {
	b := make([]byte, length)
	for i := range b {
		seed = seed*73 + 19
		b[i] = seed
	}
	return b
}

func testLoader(length int) []byte {
	loader := testBytes(length, 0x2d)
	if length >= randomizedDescriptorSize {
		descriptor := loader[length-randomizedDescriptorSize:]
		copy(descriptor[:8], "CHURRO01")
		binary.LittleEndian.PutUint32(descriptor[8:], 1)
		binary.LittleEndian.PutUint32(descriptor[12:], 4)
		for i := descriptorHashIVOffset; i < randomizedDescriptorSize; i++ {
			descriptor[i] = byte(i*5 + 3)
		}
	}
	return loader
}

func decodeImageForTest(t *testing.T, image []byte, loaderSize int) ([]byte, []byte) {
	t.Helper()
	if len(image) < DecoderSize+loaderSize {
		t.Fatal("short image")
	}
	decoded := append([]byte(nil), image...)
	keyLength := int(decoded[decoderKeyLengthOffset])
	if keyLength != 4 && keyLength != 8 && keyLength != 16 {
		t.Fatalf("invalid loader key length %d", keyLength)
	}
	key := decoded[decoderKeyOffset : decoderKeyOffset+keyLength]
	loader := decoded[DecoderSize : DecoderSize+loaderSize]
	for i := range loader {
		loader[i] ^= key[i%keyLength]
	}
	descriptor := loader[len(loader)-randomizedDescriptorSize:]
	var payloadKey, counter [16]byte
	copy(payloadKey[:], descriptor[descriptorKeyOffset:descriptorCounterOffset])
	copy(counter[:], descriptor[descriptorCounterOffset:descriptorReservedOffset])
	payload := decoded[DecoderSize+loaderSize:]
	arxCTR(payload, &payloadKey, &counter)
	return loader, payload
}

func executeDecoderForTest(arch string, image []byte) error {
	memory := append([]byte(nil), image...)
	var err error
	switch arch {
	case "386":
		err = emulate386(memory)
	case "amd64":
		err = emulateAMD64(memory)
	case "arm64":
		err = emulateARM64(memory)
	default:
		return fmt.Errorf("unsupported architecture %s", arch)
	}
	if err != nil {
		return err
	}
	copy(image, memory)
	return nil
}

func emulate386(memory []byte) error {
	const base = uint32(0x70000000)
	var regs [8]uint32
	regs[3], regs[5], regs[6] = 0x11223344, 0x55667788, 0x99aabbcc
	var stack []uint32
	pc := uint32(0)
	zero := false
	address := func(value uint32) (int, error) {
		offset := value - base
		if uint64(offset) >= uint64(len(memory)) {
			return 0, fmt.Errorf("386 address %08x outside image", value)
		}
		return int(offset), nil
	}
	for steps := 0; pc != DecoderSize; steps++ {
		if steps > 1000000 || uint64(pc) >= uint64(len(memory)) {
			return fmt.Errorf("386 decoder did not reach loader, pc=%08x", pc)
		}
		op := memory[pc]
		switch {
		case op == 0x90:
			pc++
		case op == 0x55 || op == 0x53 || op == 0x56:
			register := map[byte]int{0x55: 5, 0x53: 3, 0x56: 6}[op]
			stack = append(stack, regs[register])
			pc++
		case op == 0x5d || op == 0x5b || op == 0x5e:
			if len(stack) == 0 {
				return fmt.Errorf("386 stack underflow")
			}
			register := map[byte]int{0x5d: 5, 0x5b: 3, 0x5e: 6}[op]
			regs[register] = stack[len(stack)-1]
			stack = stack[:len(stack)-1]
			pc++
		case op == 0xe8:
			displacement := int32(binary.LittleEndian.Uint32(memory[pc+1:]))
			stack = append(stack, base+pc+5)
			pc = uint32(int32(pc+5) + displacement)
		case op == 0x8d:
			modrm := memory[pc+1]
			if modrm&7 != 5 {
				return fmt.Errorf("386 unsupported LEA at %d", pc)
			}
			displacement := binary.LittleEndian.Uint32(memory[pc+2:])
			regs[(modrm>>3)&7] = regs[5] + displacement
			pc += 6
		case op == 0xb9:
			regs[1] = binary.LittleEndian.Uint32(memory[pc+1:])
			pc += 5
		case op == 0x31 && memory[pc+1] == 0xf6:
			regs[6] = 0
			pc += 2
		case op == 0x85 && memory[pc+1] == 0xc9:
			zero = regs[1] == 0
			pc += 2
		case op == 0x74 || op == 0x75 || op == 0xeb:
			take := op == 0xeb || (op == 0x74) == zero
			pc += 2
			if take {
				pc = uint32(int32(pc) + int32(int8(memory[pc-1])))
			}
		case op == 0x8a && memory[pc+1] == 0x1c:
			sib := memory[pc+2]
			index, err := address(regs[sib&7] + regs[(sib>>3)&7])
			if err != nil {
				return err
			}
			regs[3] = regs[3]&0xffffff00 | uint32(memory[index])
			pc += 3
		case op == 0x30:
			modrm := memory[pc+1]
			index, err := address(regs[modrm&7])
			if err != nil {
				return err
			}
			memory[index] ^= byte(regs[(modrm>>3)&7])
			pc += 2
		case op >= 0x40 && op <= 0x47:
			regs[op-0x40]++
			pc++
		case op >= 0x48 && op <= 0x4f:
			regs[op-0x48]--
			pc++
		case op == 0x83 && memory[pc+1] == 0xfe:
			zero = regs[6] == uint32(memory[pc+2])
			pc += 3
		case op == 0xe9:
			displacement := int32(binary.LittleEndian.Uint32(memory[pc+1:]))
			pc = uint32(int32(pc+5) + displacement)
		case op == 0xff && memory[pc+1]&0xf0 == 0xe0:
			pc = regs[memory[pc+1]&7] - base
		default:
			return fmt.Errorf("386 unknown opcode %02x at %d", op, pc)
		}
	}
	if len(stack) != 0 {
		return fmt.Errorf("386 stack not balanced")
	}
	if regs[3] != 0x11223344 || regs[5] != 0x55667788 || regs[6] != 0x99aabbcc {
		return fmt.Errorf("386 nonvolatile register changed")
	}
	return nil
}

func emulateAMD64(memory []byte) error {
	const base = uint64(0x100000000)
	var regs [16]uint64
	for _, register := range []int{3, 4, 5, 6, 7, 12, 13, 14, 15} {
		regs[register] = 0x1111000000000000 | uint64(register)
	}
	pc := uint64(0)
	zero := false
	address := func(value uint64) (int, error) {
		offset := value - base
		if offset >= uint64(len(memory)) {
			return 0, fmt.Errorf("amd64 address %x outside image", value)
		}
		return int(offset), nil
	}
	for steps := 0; pc != DecoderSize; steps++ {
		if steps > 1000000 || pc >= uint64(len(memory)) {
			return fmt.Errorf("amd64 decoder did not reach loader, pc=%d", pc)
		}
		op := memory[pc]
		switch {
		case op == 0x90:
			pc++
		case op == 0x48 && memory[pc+1] == 0x8d:
			modrm := memory[pc+2]
			displacement := int32(binary.LittleEndian.Uint32(memory[pc+3:]))
			regs[(modrm>>3)&7] = base + pc + 7 + uint64(int64(displacement))
			pc += 7
		case op == 0xb9:
			regs[1] = uint64(binary.LittleEndian.Uint32(memory[pc+1:]))
			pc += 5
		case op == 0x45 && memory[pc+1] == 0x31 && memory[pc+2] == 0xc0:
			regs[8] = 0
			pc += 3
		case op == 0x48 && memory[pc+1] == 0x85 && memory[pc+2] == 0xc9:
			zero = regs[1] == 0
			pc += 3
		case op == 0x74 || op == 0x75 || op == 0xeb:
			take := op == 0xeb || (op == 0x74) == zero
			pc += 2
			if take {
				pc = uint64(int64(pc) + int64(int8(memory[pc-1])))
			}
		case op == 0x46 && memory[pc+1] == 0x8a && memory[pc+2] == 0x0c && memory[pc+3] == 0x02:
			index, err := address(regs[2] + regs[8])
			if err != nil {
				return err
			}
			regs[9] = regs[9]&0xffffffffffffff00 | uint64(memory[index])
			pc += 4
		case op == 0x44 && memory[pc+1] == 0x30 && memory[pc+2] == 0x08:
			index, err := address(regs[0])
			if err != nil {
				return err
			}
			memory[index] ^= byte(regs[9])
			pc += 3
		case op == 0x48 && memory[pc+1] == 0xff:
			register := memory[pc+2] & 7
			if memory[pc+2]&0x38 == 0 {
				regs[register]++
			} else {
				regs[register]--
			}
			pc += 3
		case op == 0x49 && memory[pc+1] == 0xff && memory[pc+2] == 0xc0:
			regs[8]++
			pc += 3
		case op == 0x49 && memory[pc+1] == 0x83 && memory[pc+2] == 0xf8:
			zero = regs[8] == uint64(memory[pc+3])
			pc += 4
		case op == 0xe9:
			displacement := int32(binary.LittleEndian.Uint32(memory[pc+1:]))
			pc = uint64(int64(pc+5) + int64(displacement))
		case op == 0xff && memory[pc+1] == 0xe0:
			pc = regs[0] - base
		default:
			return fmt.Errorf("amd64 unknown opcode %02x at %d", op, pc)
		}
	}
	for _, register := range []int{3, 4, 5, 6, 7, 12, 13, 14, 15} {
		if regs[register] != 0x1111000000000000|uint64(register) {
			return fmt.Errorf("amd64 nonvolatile register %d changed", register)
		}
	}
	return nil
}

func emulateARM64(memory []byte) error {
	const base = uint64(0x200000000)
	var regs [32]uint64
	for i := 18; i <= 30; i++ {
		regs[i] = 0x2222000000000000 | uint64(i)
	}
	pc := uint64(0)
	zero, carry := false, false
	cleaned := make(map[uint64]bool)
	invalidated := make(map[uint64]bool)
	dmb, dsb, isb := 0, 0, 0
	var lastPC uint64
	var lastInstruction uint32
	address := func(value uint64) (uint64, error) {
		offset := value - base
		if offset >= uint64(len(memory)) {
			return 0, fmt.Errorf("arm64 address %x outside image", value)
		}
		return offset, nil
	}
	for steps := 0; pc != DecoderSize; steps++ {
		if steps > 1000000 || pc+4 > uint64(len(memory)) || pc&3 != 0 {
			return fmt.Errorf("arm64 decoder did not reach aligned loader, pc=%d after pc=%d instruction=%08x steps=%d x1=%d", pc, lastPC, lastInstruction, steps, regs[1])
		}
		instruction := binary.LittleEndian.Uint32(memory[pc:])
		lastPC, lastInstruction = pc, instruction
		next := pc + 4
		switch {
		case instruction == 0xd503201f:
		case instruction&0x9f000000 == 0x10000000:
			immediate := (instruction>>5)&0x7ffff<<2 | (instruction>>29)&3
			signed := int32(immediate)
			if immediate&0x100000 != 0 {
				signed = int32(immediate | 0xffe00000)
			}
			regs[instruction&31] = base + pc + uint64(int64(signed))
		case instruction&0xff800000 == 0xd2800000:
			shift := ((instruction >> 21) & 3) * 16
			regs[instruction&31] = uint64((instruction>>5)&0xffff) << shift
		case instruction&0xff800000 == 0xf2800000:
			shift := ((instruction >> 21) & 3) * 16
			rd := instruction & 31
			mask := uint64(0xffff) << shift
			regs[rd] = regs[rd]&^mask | uint64((instruction>>5)&0xffff)<<shift
		case instruction&0xff000000 == 0xb4000000:
			if regs[instruction&31] == 0 {
				next = arm64BranchTarget(pc, instruction, 19)
			}
		case instruction&0xffe0fc00 == 0x38606800:
			rm := (instruction >> 16) & 31
			rn := (instruction >> 5) & 31
			offset, err := address(regs[rn] + regs[rm])
			if err != nil {
				return err
			}
			regs[instruction&31] = uint64(memory[offset])
		case instruction&0xffc00000 == 0x39400000:
			offset, err := address(regs[(instruction>>5)&31] + uint64((instruction>>10)&0xfff))
			if err != nil {
				return err
			}
			regs[instruction&31] = uint64(memory[offset])
		case instruction == 0x4a0400a5:
			regs[5] = uint64(uint32(regs[5]) ^ uint32(regs[4]))
		case instruction&0xffc00000 == 0x39000000:
			offset, err := address(regs[(instruction>>5)&31] + uint64((instruction>>10)&0xfff))
			if err != nil {
				return err
			}
			memory[offset] = byte(regs[instruction&31])
		case instruction&0x7f000000 == 0x11000000:
			regs[instruction&31] = regs[(instruction>>5)&31] + uint64((instruction>>10)&0xfff)
		case instruction&0x7f000000 == 0x71000000:
			rn := (instruction >> 5) & 31
			value := uint64((instruction >> 10) & 0xfff)
			result := regs[rn] - value
			zero, carry = result == 0, regs[rn] >= value
			if rd := instruction & 31; rd != 31 {
				regs[rd] = result
			}
		case instruction == 0xeb0000df:
			result := regs[6] - regs[0]
			zero, carry = result == 0, regs[6] >= regs[0]
		case instruction&0xff000010 == 0x54000000:
			condition := instruction & 15
			take := condition == 1 && !zero || condition == 3 && !carry
			if take {
				next = arm64BranchTarget(pc, instruction, 19)
			}
		case instruction&0x7c000000 == 0x14000000:
			next = arm64BranchTarget(pc, instruction, 26)
		case instruction&0xffffffe0 == 0xd50b7b20:
			offset, err := address(regs[instruction&31])
			if err != nil {
				return err
			}
			cleaned[offset] = true
		case instruction == 0xd50b711f:
			for offset := uint64(DecoderSize); offset < regs[0]-base; offset += 4 {
				invalidated[offset] = true
			}
		case instruction == 0xd5033bbf:
			dmb++
		case instruction == 0xd5033b9f:
			dsb++
			for offset := uint64(DecoderSize); offset < regs[0]-base; offset += 4 {
				invalidated[offset] = true
			}
		case instruction == 0xd5033fdf:
			isb++
		case instruction&0xfffffc1f == 0xd61f0000:
			next = regs[(instruction>>5)&31] - base
		default:
			return fmt.Errorf("arm64 unknown instruction %08x at %d", instruction, pc)
		}
		pc = next
	}
	for i := 18; i <= 30; i++ {
		if regs[i] != 0x2222000000000000|uint64(i) {
			return fmt.Errorf("arm64 register x%d changed", i)
		}
	}
	if dmb != 0 || dsb != 1 || isb != 1 {
		return fmt.Errorf("arm64 barriers: dmb=%d dsb=%d isb=%d", dmb, dsb, isb)
	}
	loaderEnd := regs[0] - base
	for offset := uint64(DecoderSize); offset < loaderEnd; offset += 4 {
		if !invalidated[offset] {
			return fmt.Errorf("arm64 cache maintenance missing at %d", offset)
		}
	}
	return nil
}

func arm64BranchTarget(pc uint64, instruction uint32, width uint) uint64 {
	mask := uint32(1)<<width - 1
	shift := uint(5) // CBZ and B.cond store imm19 above the low five bits.
	if width == 26 {
		shift = 0 // B stores imm26 in the low 26 bits.
	}
	immediate := (instruction >> shift) & mask
	if immediate&(uint32(1)<<(width-1)) != 0 {
		immediate |= ^mask
	}
	return uint64(int64(pc) + int64(int32(immediate))*4)
}
