package netapi

import (
	"bytes"
	"encoding/json"
)

// Both v1 messages are flat, bounded objects with ASCII strings and unsigned
// integers. Reject repeated keys, aliases, null and omitted/extra fields.
// A stream transport must also bound the frame before reading it into memory.
func decodeObject(data []byte, target any) error {
	if len(data) > 4096 || json.Unmarshal(data, target) != nil {
		return ErrInvalid
	}
	// Derive the exact keys from the wire tags, including omitempty on error.
	encoded, err := json.Marshal(target)
	var keys map[string]json.RawMessage
	if err != nil || json.Unmarshal(encoded, &keys) != nil {
		return ErrInvalid
	}
	d := json.NewDecoder(bytes.NewReader(data))
	if first, err := d.Token(); err != nil || first != json.Delim('{') {
		return ErrInvalid
	}
	for d.More() {
		key, err := d.Token()
		name, ok := key.(string)
		if err != nil || !ok || keys[name] == nil {
			return ErrInvalid
		}
		delete(keys, name)
		value, err := d.Token()
		if err != nil || value == nil {
			return ErrInvalid
		}
	}
	if len(keys) != 0 {
		return ErrInvalid
	}
	return nil // json.Unmarshal above already checked end-of-object and EOF.
}

// DecodeCommand checks syntax and schema only. Plan.Check is mandatory.
func DecodeCommand(data []byte) (Command, error) {
	var q Command
	if decodeObject(data, &q) != nil || q.Validate() != nil {
		return Command{}, ErrInvalid
	}
	return q, nil
}

// DecodeReceipt verifies the association with the original operation.
// Callers still need to examine Status and independently read back the effect.
func DecodeReceipt(data []byte, q Command) (Receipt, error) {
	var r Receipt
	if err := decodeObject(data, &r); err != nil {
		return Receipt{}, err
	}
	if err := r.Validate(q); err != nil {
		return Receipt{}, err
	}
	return r, nil
}
