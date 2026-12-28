package archgraph

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"reflect"
	"strings"
)

func strictDecode(raw []byte, dst any) error {
	if err := jsonKeys(json.NewDecoder(bytes.NewReader(raw)), reflect.TypeOf(dst).Elem()); err != nil {
		return err
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return err
	}
	var next json.RawMessage
	if err := dec.Decode(&next); !errors.Is(err, io.EOF) {
		return fmt.Errorf("unexpected trailing JSON input")
	}
	return nil
}

func jsonKeys(dec *json.Decoder, typ reflect.Type) error {
	token, err := dec.Token()
	if err != nil {
		return err
	}
	for typ.Kind() == reflect.Pointer {
		typ = typ.Elem()
	}
	switch token {
	case json.Delim('{'):
		if err := jsonObjectKeys(dec, typ); err != nil {
			return err
		}
	case json.Delim('['):
		if err := jsonArrayKeys(dec, typ); err != nil {
			return err
		}
	default:
		return nil
	}
	_, err = dec.Token()
	return err
}

func jsonObjectKeys(dec *json.Decoder, typ reflect.Type) error {
	fields, isMap, err := structJSONFields(typ)
	if err != nil {
		return err
	}
	seen := make(map[string]bool)
	for dec.More() {
		key, err := dec.Token()
		if err != nil {
			return err
		}
		name, ok := key.(string)
		if !ok || seen[name] {
			return fmt.Errorf("duplicate or invalid JSON key %q", key)
		}
		seen[name] = true
		field := fields[name]
		if isMap {
			field = typ.Elem()
		}
		if field == nil {
			return fmt.Errorf("unknown topology JSON key %q", name)
		}
		if err := jsonKeys(dec, field); err != nil {
			return err
		}
	}
	return nil
}

func structJSONFields(typ reflect.Type) (map[string]reflect.Type, bool, error) {
	if typ.Kind() == reflect.Map {
		return nil, true, nil
	}
	if typ.Kind() != reflect.Struct {
		return nil, false, fmt.Errorf("unexpected JSON object for %s", typ)
	}
	fields := make(map[string]reflect.Type, typ.NumField())
	for field := range typ.Fields() {
		key, _, _ := strings.Cut(field.Tag.Get("json"), ",")
		fields[key] = field.Type
	}
	return fields, false, nil
}

func jsonArrayKeys(dec *json.Decoder, typ reflect.Type) error {
	if typ.Kind() != reflect.Slice && typ.Kind() != reflect.Array {
		return fmt.Errorf("unexpected JSON array for %s", typ)
	}
	for dec.More() {
		if err := jsonKeys(dec, typ.Elem()); err != nil {
			return err
		}
	}
	return nil
}

func readJSON(path string) ([]byte, error) {
	entry, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !entry.Mode().IsRegular() {
		return nil, fmt.Errorf("topology JSON input must be a regular file: %s", path)
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() {
		return nil, fmt.Errorf("topology JSON input must be a regular file: %s", path)
	}
	const maxJSON = 32 << 20
	raw, err := io.ReadAll(io.LimitReader(f, maxJSON+1))
	if err == nil && len(raw) > maxJSON {
		err = fmt.Errorf("topology JSON exceeds 32 MiB")
	}
	return raw, err
}
