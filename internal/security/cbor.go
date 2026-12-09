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

type cborValue struct {
	v      any
	isNull bool
}

func (c cborValue) bytes() ([]byte, bool) {
	b, ok := c.v.([]byte)
	return b, ok
}

func decodeCBOR(data []byte) (cborValue, error) {
	val, consumed, err := decodeCBORPrefix(data)
	if err != nil {
		return cborValue{}, err
	}
	if consumed != len(data) {
		return cborValue{}, fmt.Errorf("%w: trailing CBOR bytes (%d)", ErrWebAuthnInvalid, len(data)-consumed)
	}
	return val, nil
}

func decodeCBORPrefix(data []byte) (cborValue, int, error) {
	if len(data) == 0 {
		return cborValue{}, 0, fmt.Errorf("%w: empty CBOR input", ErrWebAuthnInvalid)
	}
	dec := &cborDecoder{data: data}
	val, err := dec.decodeValue(0)
	return val, dec.pos, err
}

func (d *cborDecoder) decodeValue(depth int) (cborValue, error) {
	if depth > cborMaxDepth {
		return cborValue{}, fmt.Errorf("%w: CBOR recursion depth exceeded", ErrWebAuthnInvalid)
	}
	if d.pos >= len(d.data) {
		return cborValue{}, fmt.Errorf("%w: unexpected end of CBOR input", ErrWebAuthnInvalid)
	}
	ib := d.data[d.pos]
	d.pos++
	major, ai := ib>>5, ib&0x1f
	switch major {
	case 0:
		v, err := d.readUint(ai)
		if err != nil {
			return cborValue{}, err
		}
		return cborValue{v: v}, nil
	case 1:
		v, err := d.readUint(ai)
		if err != nil || v > math.MaxInt64 {
			return cborValue{}, fmt.Errorf("%w: invalid CBOR negative integer", ErrWebAuthnInvalid)
		}
		return cborValue{v: -1 - int64(v)}, nil
	case 2:
		b, err := d.decodeBytes(ai)
		if err != nil {
			return cborValue{}, err
		}
		return cborValue{v: b}, nil
	case 3:
		b, err := d.decodeBytes(ai)
		if err != nil || !utf8.Valid(b) {
			return cborValue{}, fmt.Errorf("%w: invalid CBOR text string", ErrWebAuthnInvalid)
		}
		return cborValue{v: string(b)}, nil
	case 4:
		arr, err := d.decodeArray(ai, depth)
		if err != nil {
			return cborValue{}, err
		}
		return cborValue{v: arr}, nil
	case 5:
		mp, err := d.decodeMap(ai, depth)
		if err != nil {
			return cborValue{}, err
		}
		return cborValue{v: mp}, nil
	case 7:
		if ai == 20 {
			return cborValue{v: false}, nil
		}
		if ai == 21 {
			return cborValue{v: true}, nil
		}
		if ai == 22 {
			return cborValue{isNull: true}, nil
		}
		return cborValue{}, fmt.Errorf("%w: unsupported CBOR simple value %d", ErrWebAuthnInvalid, ai)
	default:
		return cborValue{}, fmt.Errorf("%w: unsupported CBOR major type %d", ErrWebAuthnInvalid, major)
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

func (d *cborDecoder) decodeArray(ai byte, depth int) ([]cborValue, error) {
	count, err := d.readUint(ai)
	if err != nil || count > cborMaxElements {
		return nil, fmt.Errorf("%w: invalid CBOR array length", ErrWebAuthnInvalid)
	}
	arr := make([]cborValue, 0, int(count))
	for range int(count) {
		item, err := d.decodeValue(depth + 1)
		if err != nil {
			return nil, err
		}
		arr = append(arr, item)
	}
	return arr, nil
}

func (d *cborDecoder) decodeMap(ai byte, depth int) (map[any]cborValue, error) {
	count, err := d.readUint(ai)
	if err != nil || count > cborMaxElements {
		return nil, fmt.Errorf("%w: invalid CBOR map length", ErrWebAuthnInvalid)
	}
	mp := make(map[any]cborValue, int(count))
	for range int(count) {
		key, err := d.decodeValue(depth + 1)
		if err != nil {
			return nil, err
		}
		switch key.v.(type) {
		case int64, uint64, string:
		default:
			return nil, fmt.Errorf("%w: invalid CBOR map key type %T", ErrWebAuthnInvalid, key.v)
		}
		if _, dup := mp[key.v]; dup {
			return nil, fmt.Errorf("%w: duplicate CBOR map key", ErrWebAuthnInvalid)
		}
		val, err := d.decodeValue(depth + 1)
		if err != nil {
			return nil, err
		}
		mp[key.v] = val
	}
	return mp, nil
}

func cborMapString(m cborValue, key string) (cborValue, bool) {
	mp, ok := m.v.(map[any]cborValue)
	if !ok {
		return cborValue{}, false
	}
	v, exists := mp[key]
	return v, exists
}

func cborMapInt(m cborValue, key int64) (cborValue, bool) {
	mp, ok := m.v.(map[any]cborValue)
	if !ok {
		return cborValue{}, false
	}
	if v, exists := mp[key]; exists {
		return v, true
	}
	if key >= 0 {
		v, exists := mp[uint64(key)]
		return v, exists
	}
	return cborValue{}, false
}

func cborInt(m cborValue, key int64) (int64, bool) {
	v, ok := cborMapInt(m, key)
	if !ok {
		return 0, false
	}
	if n, ok := v.v.(int64); ok {
		return n, true
	}
	if n, ok := v.v.(uint64); ok && n <= math.MaxInt64 {
		return int64(n), true
	}
	return 0, false
}

func cborBytes(m cborValue, key int64) ([]byte, bool) {
	v, ok := cborMapInt(m, key)
	if !ok {
		return nil, false
	}
	return v.bytes()
}
