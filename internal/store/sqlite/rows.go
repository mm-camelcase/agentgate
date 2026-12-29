package sqlite

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
)

func nullableString(value string) any {
	if value == "" {
		return nil
	}
	return value
}

type rowScanner interface {
	Scan(dest ...any) error
}

func decodeJSONObject(raw []byte, out *map[string]any) error {
	decoder := json.NewDecoder(strings.NewReader(string(raw)))
	decoder.UseNumber()
	var value any
	if err := decoder.Decode(&value); err != nil {
		return fmt.Errorf("decode json object: %w", err)
	}
	obj, ok := value.(map[string]any)
	if !ok {
		return errors.New("decode json object: value is not an object")
	}
	*out = obj
	return nil
}
