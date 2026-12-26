package sysx

import (
	"bytes"
	"encoding/json"
	"errors"
)

// KV is one member of an Object.
type KV struct {
	Key string
	Val any
}

// Object is a JSON object that keeps its key order, for payloads whose keys
// are conditional (the Node.js agent omits keys rather than sending nulls).
type Object []KV

// Set appends a member.
func (o *Object) Set(k string, v any) { *o = append(*o, KV{k, v}) }

// MarshalJSON writes members in insertion order.
func (o Object) MarshalJSON() ([]byte, error) {
	var b bytes.Buffer
	b.WriteByte('{')
	for i, kv := range o {
		if i > 0 {
			b.WriteByte(',')
		}
		k, _ := json.Marshal(kv.Key)
		b.Write(k)
		b.WriteByte(':')
		v, err := json.Marshal(kv.Val)
		if err != nil {
			return nil, err
		}
		b.Write(v)
	}
	b.WriteByte('}')
	return b.Bytes(), nil
}

// RawKV is one member of a decoded object, in source order.
type RawKV struct {
	Key string
	Val json.RawMessage
}

// DecodeOrdered decodes a JSON object's members in their source order
// (Go maps lose it; sensors -j and Docker output rely on it).
func DecodeOrdered(data []byte) ([]RawKV, error) {
	dec := json.NewDecoder(bytes.NewReader(data))
	t, err := dec.Token()
	if err != nil {
		return nil, err
	}
	if d, ok := t.(json.Delim); !ok || d != '{' {
		return nil, errors.New("not an object")
	}
	var out []RawKV
	for dec.More() {
		kt, err := dec.Token()
		if err != nil {
			return nil, err
		}
		k, _ := kt.(string)
		var raw json.RawMessage
		if err := dec.Decode(&raw); err != nil {
			return nil, err
		}
		out = append(out, RawKV{k, raw})
	}
	return out, nil
}
