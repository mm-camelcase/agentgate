package catalog

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/santhosh-tekuri/jsonschema/v6"
	"gopkg.in/yaml.v3"

	"github.com/mm-camelcase/agentgate/internal/audit"
	"github.com/mm-camelcase/agentgate/internal/core"
	"github.com/mm-camelcase/agentgate/schemas"
)

const toolDefinitionSchema = "tool-definition.schema.json"

type Catalog struct {
	tools      map[toolKey]loadedTool
	ordered    []core.ToolDef
	digest     string
	fileSchema *jsonschema.Schema
}

type loadedTool struct {
	def      core.ToolDef
	argument *jsonschema.Schema
}

type toolKey struct {
	name    string
	version int
}

func New() (*Catalog, error) {
	schema, err := compileEmbeddedToolSchema()
	if err != nil {
		return nil, err
	}
	return &Catalog{
		tools:      map[toolKey]loadedTool{},
		fileSchema: schema,
	}, nil
}

func (c *Catalog) Load(dir string) error {
	if strings.TrimSpace(dir) == "" {
		return errors.New("load catalog: tools_dir is required")
	}

	entries, err := os.ReadDir(dir)
	if err != nil {
		return fmt.Errorf("read tools dir: %w", err)
	}

	next := map[toolKey]loadedTool{}
	var ordered []core.ToolDef
	for _, entry := range entries {
		if entry.IsDir() || filepath.Ext(entry.Name()) != ".yaml" {
			continue
		}
		path := filepath.Join(dir, entry.Name())
		def, argSchema, err := c.loadOne(path)
		if err != nil {
			return err
		}
		key := toolKey{name: def.Tool, version: def.Version}
		if _, exists := next[key]; exists {
			return fmt.Errorf("load catalog: duplicate tool %s version %d", def.Tool, def.Version)
		}
		next[key] = loadedTool{def: def, argument: argSchema}
		ordered = append(ordered, def)
	}

	sort.Slice(ordered, func(i, j int) bool {
		if ordered[i].Tool == ordered[j].Tool {
			return ordered[i].Version < ordered[j].Version
		}
		return ordered[i].Tool < ordered[j].Tool
	})

	digest, err := digestTools(ordered)
	if err != nil {
		return err
	}

	c.tools = next
	c.ordered = ordered
	c.digest = digest
	return nil
}

func (c *Catalog) Tools() []core.ToolDef {
	return append([]core.ToolDef(nil), c.ordered...)
}

func (c *Catalog) Get(name string, version int) (core.ToolDef, bool) {
	tool, ok := c.tools[toolKey{name: name, version: version}]
	return tool.def, ok
}

func (c *Catalog) ValidateArgs(tool core.ToolDef, raw json.RawMessage) error {
	loaded, ok := c.tools[toolKey{name: tool.Tool, version: tool.Version}]
	if !ok {
		return fmt.Errorf("validate args: unknown tool %s version %d", tool.Tool, tool.Version)
	}
	if len(bytes.TrimSpace(raw)) == 0 {
		raw = []byte("{}")
	}

	var value any
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	if err := decoder.Decode(&value); err != nil {
		return fmt.Errorf("invalid JSON arguments")
	}
	if err := loaded.argument.Validate(value); err != nil {
		return fmt.Errorf("invalid arguments: %s", validationFields(err))
	}
	return nil
}

func (c *Catalog) Digest() string {
	return c.digest
}

func (c *Catalog) loadOne(path string) (core.ToolDef, *jsonschema.Schema, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return core.ToolDef{}, nil, fmt.Errorf("read tool %s: %w", path, err)
	}

	var decoded any
	if err := yaml.Unmarshal(data, &decoded); err != nil {
		return core.ToolDef{}, nil, fmt.Errorf("parse tool %s: %w", path, err)
	}
	doc, err := normalizeYAML(decoded)
	if err != nil {
		return core.ToolDef{}, nil, fmt.Errorf("normalize tool %s: %w", path, err)
	}
	if err := c.fileSchema.Validate(doc); err != nil {
		return core.ToolDef{}, nil, fmt.Errorf("validate tool %s: %s", path, validationFields(err))
	}

	raw, err := json.Marshal(doc)
	if err != nil {
		return core.ToolDef{}, nil, fmt.Errorf("marshal tool %s: %w", path, err)
	}
	var def core.ToolDef
	if err := json.Unmarshal(raw, &def); err != nil {
		return core.ToolDef{}, nil, fmt.Errorf("decode tool %s: %w", path, err)
	}

	if def.InputSchema == nil {
		return core.ToolDef{}, nil, fmt.Errorf("tool %s: input_schema is required", path)
	}
	forceNoAdditionalProperties(def.InputSchema)
	argSchema, err := compileSchema(fmt.Sprintf("%s.input.json", def.Tool), def.InputSchema)
	if err != nil {
		return core.ToolDef{}, nil, fmt.Errorf("compile input schema for %s: %w", def.Tool, err)
	}
	return def, argSchema, nil
}

func compileEmbeddedToolSchema() (*jsonschema.Schema, error) {
	raw, err := fs.ReadFile(schemas.FS, toolDefinitionSchema)
	if err != nil {
		return nil, fmt.Errorf("read embedded tool schema: %w", err)
	}
	var doc any
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil, fmt.Errorf("decode embedded tool schema: %w", err)
	}
	schema, err := compileSchema(toolDefinitionSchema, doc)
	if err != nil {
		return nil, fmt.Errorf("compile embedded tool schema: %w", err)
	}
	return schema, nil
}

func compileSchema(name string, doc any) (*jsonschema.Schema, error) {
	compiler := jsonschema.NewCompiler()
	compiler.DefaultDraft(jsonschema.Draft2020)
	if err := compiler.AddResource(name, doc); err != nil {
		return nil, err
	}
	return compiler.Compile(name)
}

func normalizeYAML(v any) (any, error) {
	switch x := v.(type) {
	case map[string]any:
		out := make(map[string]any, len(x))
		for key, value := range x {
			normalized, err := normalizeYAML(value)
			if err != nil {
				return nil, err
			}
			out[key] = normalized
		}
		return out, nil
	case map[any]any:
		out := make(map[string]any, len(x))
		for key, value := range x {
			keyString, ok := key.(string)
			if !ok {
				return nil, fmt.Errorf("non-string YAML key %v", key)
			}
			normalized, err := normalizeYAML(value)
			if err != nil {
				return nil, err
			}
			out[keyString] = normalized
		}
		return out, nil
	case []any:
		out := make([]any, len(x))
		for i, item := range x {
			normalized, err := normalizeYAML(item)
			if err != nil {
				return nil, err
			}
			out[i] = normalized
		}
		return out, nil
	default:
		return v, nil
	}
}

func forceNoAdditionalProperties(schema map[string]any) {
	if schema["type"] == "object" {
		if _, ok := schema["additionalProperties"]; !ok {
			schema["additionalProperties"] = false
		}
	}
	if props, ok := schema["properties"].(map[string]any); ok {
		for _, prop := range props {
			if child, ok := prop.(map[string]any); ok {
				forceNoAdditionalProperties(child)
			}
		}
	}
	if items, ok := schema["items"].(map[string]any); ok {
		forceNoAdditionalProperties(items)
	}
}

func digestTools(tools []core.ToolDef) (string, error) {
	canonical, err := audit.CanonicalJSON(tools)
	if err != nil {
		return "", fmt.Errorf("canonical catalog digest: %w", err)
	}
	sum := sha256.Sum256(canonical)
	return hex.EncodeToString(sum[:]), nil
}

func validationFields(err error) string {
	var validationErr *jsonschema.ValidationError
	if !errors.As(err, &validationErr) {
		return singleLine(err.Error())
	}

	fields := map[string]struct{}{}
	collectValidationFields(validationErr, fields)
	if len(fields) == 0 {
		return "arguments"
	}

	names := make([]string, 0, len(fields))
	for field := range fields {
		names = append(names, field)
	}
	sort.Strings(names)
	return strings.Join(names, ", ")
}

func collectValidationFields(err *jsonschema.ValidationError, fields map[string]struct{}) {
	if len(err.Causes) == 0 {
		field := "arguments"
		if len(err.InstanceLocation) > 0 {
			field = err.InstanceLocation[len(err.InstanceLocation)-1]
		}
		if field == "" {
			field = "arguments"
		}
		fields[field] = struct{}{}
		return
	}
	for _, cause := range err.Causes {
		collectValidationFields(cause, fields)
	}
}

func singleLine(s string) string {
	return strings.Join(strings.Fields(s), " ")
}
