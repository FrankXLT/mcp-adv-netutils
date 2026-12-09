package security

import (
	"fmt"
	"math"
	"slices"
	"unicode/utf8"
)

type cborDecoder struct {
	data []byte
	pos  int
}

const (
	cborMaxDepth    = 16
	cborMaxElements = 256
	cborMaxBytes    = 65536
)

func decodeCBOR(data []byte) (any, error) {
	val, consumed, err := decodeCBORPrefix(data)
	if err != nil {
		return nil, err
	}
	if consumed != len(data) {
		return nil, fmt.Errorf("%w: trailing CBOR bytes (%d)", ErrWebAuthnInvalid, len(data)-consumed)
	}
	return val, nil
}

func decodeCBORPrefix(data []byte) (any, int, error) {
	if len(data) == 0 {
		return nil, 0, fmt.Errorf("%w: empty CBOR input", ErrWebAuthnInvalid)
	}
	dec := &cborDecoder{data: data}
	val, err := dec.decodeValue(0)
	return val, dec.pos, err
}

func (d *cborDecoder) decodeValue(depth int) (any, error) {
	if depth > cborMaxDepth {
		return nil, fmt.Errorf("%w: CBOR recursion depth exceeded", ErrWebAuthnInvalid)
	}
	if d.pos >= len(d.data) {
		return nil, fmt.Errorf("%w: unexpected end of CBOR input", ErrWebAuthnInvalid)
	}
	ib := d.data[d.pos]
	d.pos++
	major, ai := ib>>5, ib&0x1f
	switch major {
	case 0:
		return d.readUint(ai)
	case 1:
		v, err := d.readUint(ai)
		if err != nil || v > math.MaxInt64 {
			return nil, fmt.Errorf("%w: invalid CBOR negative integer", ErrWebAuthnInvalid)
		}
		return -1 - int64(v), nil
	case 2:
		return d.decodeBytes(ai)
	case 3:
		b, err := d.decodeBytes(ai)
		if err != nil || !utf8.Valid(b) {
			return nil, fmt.Errorf("%w: invalid CBOR text string", ErrWebAuthnInvalid)
		}
		return string(b), nil
	case 4:
		return d.decodeArray(ai, depth)
	case 5:
		return d.decodeMap(ai, depth)
	case 7:
		if ai == 20 {
			return false, nil
		}
		if ai == 21 {
			return true, nil
		}
		if ai == 22 {
			return nil, nil
		}
		return nil, fmt.Errorf("%w: unsupported CBOR simple value %d", ErrWebAuthnInvalid, ai)
	default:
		return nil, fmt.Errorf("%w: unsupported CBOR major type %d", ErrWebAuthnInvalid, major)
	}
}

func (d *cborDecoder) readUint(ai byte) (uint64, error) {
	if ai < 24 {
		return uint64(ai), nil
	}
	if ai > 27 {
		return 0, fmt.Errorf("%w: unsupported CBOR additional info %d", ErrWebAuthnInvalid, ai)
	}
	minVals := [4]uint64{24, 1 << 8, 1 << 16, 1 << 32}
	b, err := d.readN(1 << (ai - 24))
	if err != nil {
		return 0, err
	}
	var v uint64
	for _, bt := range b {
		v = (v << 8) | uint64(bt)
	}
	if v < minVals[ai-24] {
		return 0, fmt.Errorf("%w: non-canonical CBOR integer", ErrWebAuthnInvalid)
	}
	return v, nil
}

func (d *cborDecoder) readN(n int) ([]byte, error) {
	if n < 0 || d.pos+n > len(d.data) {
		return nil, fmt.Errorf("%w: truncated CBOR input", ErrWebAuthnInvalid)
	}
	out := d.data[d.pos : d.pos+n]
	d.pos += n
	return out, nil
}

func (d *cborDecoder) decodeBytes(ai byte) ([]byte, error) {
	length, err := d.readUint(ai)
	if err != nil || length > cborMaxBytes {
		return nil, fmt.Errorf("%w: invalid CBOR byte length", ErrWebAuthnInvalid)
	}
	raw, err := d.readN(int(length))
	if err != nil {
		return nil, err
	}
	return slices.Clone(raw), nil
}

func (d *cborDecoder) decodeArray(ai byte, depth int) ([]any, error) {
	count, err := d.readUint(ai)
	if err != nil || count > cborMaxElements {
		return nil, fmt.Errorf("%w: invalid CBOR array length", ErrWebAuthnInvalid)
	}
	arr := make([]any, 0, int(count))
	for range int(count) {
		item, err := d.decodeValue(depth + 1)
		if err != nil {
			return nil, err
		}
		arr = append(arr, item)
	}
	return arr, nil
}

func (d *cborDecoder) decodeMap(ai byte, depth int) (map[any]any, error) {
	count, err := d.readUint(ai)
	if err != nil || count > cborMaxElements {
		return nil, fmt.Errorf("%w: invalid CBOR map length", ErrWebAuthnInvalid)
	}
	mp := make(map[any]any, int(count))
	for range int(count) {
		key, err := d.decodeValue(depth + 1)
		if err != nil {
			return nil, err
		}
		switch key.(type) {
		case int64, uint64, string:
		default:
			return nil, fmt.Errorf("%w: invalid CBOR map key type %T", ErrWebAuthnInvalid, key)
		}
		if _, dup := mp[key]; dup {
			return nil, fmt.Errorf("%w: duplicate CBOR map key", ErrWebAuthnInvalid)
		}
		val, err := d.decodeValue(depth + 1)
		if err != nil {
			return nil, err
		}
		mp[key] = val
	}
	return mp, nil
}

func cborMapString(m any, key string) (any, bool) {
	mp, ok := m.(map[any]any)
	if !ok {
		return nil, false
	}
	v, exists := mp[key]
	return v, exists
}

func cborMapInt(m any, key int64) (any, bool) {
	mp, ok := m.(map[any]any)
	if !ok {
		return nil, false
	}
	if v, exists := mp[key]; exists {
		return v, true
	}
	if key >= 0 {
		v, exists := mp[uint64(key)]
		return v, exists
	}
	return nil, false
}

func cborInt(m any, key int64) (int64, bool) {
	v, ok := cborMapInt(m, key)
	if !ok {
		return 0, false
	}
	if n, ok := v.(int64); ok {
		return n, true
	}
	if n, ok := v.(uint64); ok && n <= math.MaxInt64 {
		return int64(n), true
	}
	return 0, false
}

func cborBytes(m any, key int64) ([]byte, bool) {
	v, ok := cborMapInt(m, key)
	if !ok {
		return nil, false
	}
	b, ok := v.([]byte)
	return b, ok
}
