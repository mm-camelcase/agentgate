package exec

import (
	"bytes"
	"encoding/json"
	"fmt"
	"regexp"
	"strings"
	"unicode/utf8"

	"github.com/mm-camelcase/agentgate/internal/core"
)

const (
	redactedPlaceholder = "[REDACTED]"
	defaultMaxBytes     = 262144
	truncationOverhead  = 64
)

var (
	secretKeyPattern = regexp.MustCompile(`(?i)(password|secret|token|credential|key_material|private)`)
	awsKeyIDPattern  = regexp.MustCompile(`(AKIA|ASIA)[0-9A-Z]{16}`)
)

// Filter applies the output policy to raw executor output: redact (tool
// paths + global secret patterns), then cap. The result is what the agent
// sees; nothing pre-filter may leave the exec package.
func Filter(raw []byte, policy *core.OutputPolicy) (filtered []byte, truncated bool, err error) {
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	var value any
	if err := decoder.Decode(&value); err != nil {
		return nil, false, fmt.Errorf("filter output: decode: %w", err)
	}

	if policy != nil {
		for _, path := range policy.RedactJSONPaths {
			segments := strings.Split(path, ".")
			value = redactPath(value, segments)
		}
	}
	value = redactSecrets(value)

	out, err := json.Marshal(value)
	if err != nil {
		return nil, false, fmt.Errorf("filter output: marshal: %w", err)
	}

	maxBytes := defaultMaxBytes
	if policy != nil && policy.MaxBytes > 0 {
		maxBytes = policy.MaxBytes
	}
	if len(out) <= maxBytes {
		return out, false, nil
	}
	capped, err := truncate(out, maxBytes)
	if err != nil {
		return nil, false, err
	}
	return capped, true, nil
}

// redactPath replaces the node at a dot-separated key path with the
// placeholder. A trailing-* segment prefix-matches keys; arrays are
// descended without consuming a segment.
func redactPath(value any, segments []string) any {
	if len(segments) == 0 {
		return redactedPlaceholder
	}
	switch node := value.(type) {
	case map[string]any:
		segment := segments[0]
		for key, child := range node {
			if matchSegment(segment, key) {
				if len(segments) == 1 {
					node[key] = redactedPlaceholder
				} else {
					node[key] = redactPath(child, segments[1:])
				}
			}
		}
		return node
	case []any:
		for i, item := range node {
			node[i] = redactPath(item, segments)
		}
		return node
	default:
		return value
	}
}

func matchSegment(segment, key string) bool {
	if prefix, ok := strings.CutSuffix(segment, "*"); ok {
		return strings.HasPrefix(key, prefix)
	}
	return segment == key
}

// redactSecrets walks the whole document: values under secret-shaped keys
// are replaced wholesale; every string is scrubbed of AWS key IDs.
func redactSecrets(value any) any {
	switch node := value.(type) {
	case map[string]any:
		for key, child := range node {
			if secretKeyPattern.MatchString(key) {
				node[key] = redactedPlaceholder
				continue
			}
			node[key] = redactSecrets(child)
		}
		return node
	case []any:
		for i, item := range node {
			node[i] = redactSecrets(item)
		}
		return node
	case string:
		return awsKeyIDPattern.ReplaceAllString(node, redactedPlaceholder)
	default:
		return value
	}
}

// truncate produces a JSON-safe over-cap replacement: a wrapper object with
// truncated:true and a string preview of the leading output bytes.
func truncate(out []byte, maxBytes int) ([]byte, error) {
	allowed := maxBytes - truncationOverhead
	for allowed > 0 {
		preview := out
		if len(preview) > allowed {
			preview = preview[:allowed]
			for len(preview) > 0 && !utf8.Valid(preview) {
				preview = preview[:len(preview)-1]
			}
		}
		wrapped, err := json.Marshal(map[string]any{
			"truncated": true,
			"preview":   string(preview),
		})
		if err != nil {
			return nil, fmt.Errorf("filter output: marshal truncation: %w", err)
		}
		if len(wrapped) <= maxBytes {
			return wrapped, nil
		}
		allowed -= 256
	}
	return []byte(`{"truncated":true,"preview":""}`), nil
}
