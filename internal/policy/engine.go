// Package policy implements core.PolicyEngine on embedded OPA, per
// specs/M3-policy-engine.md and schemas/policy-input.md.
package policy

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/open-policy-agent/opa/v1/ast"
	"github.com/open-policy-agent/opa/v1/rego"
	"github.com/open-policy-agent/opa/v1/storage/inmem"

	"github.com/mm-camelcase/agentgate/internal/core"
)

const (
	guardrailsQuery = "data.awsgw.guardrails.deny_reasons"
	baselineQuery   = "data.awsgw.baseline.decision"
)

// Data is the config-derived document injected as data.awsgw_config.
type Data struct {
	GatewayAccount string `json:"gateway_account"`
}

type Engine struct {
	bundleHash string
	guardrails rego.PreparedEvalQuery
	baseline   rego.PreparedEvalQuery
}

func New(dir string, data Data) (*Engine, error) {
	files, err := loadBundleFiles(dir)
	if err != nil {
		return nil, err
	}

	modules := make(map[string]*ast.Module, len(files))
	for _, file := range files {
		module, err := ast.ParseModule(file.name, string(file.content))
		if err != nil {
			return nil, fmt.Errorf("parse policy %s: %w", file.name, err)
		}
		modules[file.name] = module
	}

	compiler := ast.NewCompiler()
	compiler.Compile(modules)
	if compiler.Failed() {
		return nil, fmt.Errorf("compile policy bundle: %w", compiler.Errors)
	}

	store := inmem.NewFromObject(map[string]any{
		"awsgw_config": map[string]any{
			"gateway_account": data.GatewayAccount,
		},
	})

	engine := &Engine{bundleHash: bundleHash(files)}
	ctx := context.Background()
	engine.guardrails, err = rego.New(
		rego.Query(guardrailsQuery),
		rego.Compiler(compiler),
		rego.Store(store),
	).PrepareForEval(ctx)
	if err != nil {
		return nil, fmt.Errorf("prepare guardrails query: %w", err)
	}
	engine.baseline, err = rego.New(
		rego.Query(baselineQuery),
		rego.Compiler(compiler),
		rego.Store(store),
	).PrepareForEval(ctx)
	if err != nil {
		return nil, fmt.Errorf("prepare baseline query: %w", err)
	}
	return engine, nil
}

func (e *Engine) BundleHash() string {
	return e.bundleHash
}

// Evaluate never returns a decision-bypassing error: any evaluation failure
// or malformed policy output resolves to a guardrail DENY (security rule 5).
func (e *Engine) Evaluate(ctx context.Context, in core.PolicyInput) (core.Decision, error) {
	input, err := toJSONValue(in)
	if err != nil {
		return e.guardrailDeny("policy_error"), nil
	}

	reasons, err := e.evalGuardrails(ctx, input)
	if err != nil {
		return e.guardrailDeny("policy_error"), nil
	}
	if len(reasons) > 0 {
		return core.Decision{
			Effect:           core.DecisionDeny,
			ReasonClass:      "guardrail",
			PolicyBundleHash: e.bundleHash,
		}, nil
	}

	raw, err := e.evalBaseline(ctx, input)
	if err != nil {
		return e.guardrailDeny("policy_error"), nil
	}
	decision, err := parseDecision(raw)
	if err != nil {
		return e.guardrailDeny("malformed_decision"), nil
	}
	decision.PolicyBundleHash = e.bundleHash
	return decision, nil
}

func (e *Engine) guardrailDeny(errorClass string) core.Decision {
	return core.Decision{
		Effect:           core.DecisionDeny,
		ReasonClass:      "guardrail",
		PolicyBundleHash: e.bundleHash,
		ErrorClass:       errorClass,
	}
}

func (e *Engine) evalGuardrails(ctx context.Context, input any) ([]any, error) {
	results, err := e.guardrails.Eval(ctx, rego.EvalInput(input))
	if err != nil {
		return nil, fmt.Errorf("eval guardrails: %w", err)
	}
	if len(results) == 0 || len(results[0].Expressions) == 0 {
		return nil, errors.New("eval guardrails: undefined result")
	}
	reasons, ok := results[0].Expressions[0].Value.([]any)
	if !ok {
		return nil, errors.New("eval guardrails: deny_reasons is not a set")
	}
	return reasons, nil
}

func (e *Engine) evalBaseline(ctx context.Context, input any) (map[string]any, error) {
	results, err := e.baseline.Eval(ctx, rego.EvalInput(input))
	if err != nil {
		return nil, fmt.Errorf("eval baseline: %w", err)
	}
	if len(results) == 0 || len(results[0].Expressions) == 0 {
		return nil, errors.New("eval baseline: undefined decision")
	}
	decision, ok := results[0].Expressions[0].Value.(map[string]any)
	if !ok {
		return nil, errors.New("eval baseline: decision is not an object")
	}
	return decision, nil
}

func parseDecision(raw map[string]any) (core.Decision, error) {
	for key := range raw {
		switch key {
		case "effect", "reason_class", "obligations":
		default:
			return core.Decision{}, fmt.Errorf("parse decision: unknown key %q", key)
		}
	}

	effect, _ := raw["effect"].(string)
	switch core.DecisionEffect(effect) {
	case core.DecisionAllow, core.DecisionDeny, core.DecisionRequireApproval:
	default:
		return core.Decision{}, fmt.Errorf("parse decision: invalid effect %q", effect)
	}
	reasonClass, _ := raw["reason_class"].(string)
	if reasonClass == "" {
		return core.Decision{}, errors.New("parse decision: reason_class is required")
	}

	decision := core.Decision{
		Effect:      core.DecisionEffect(effect),
		ReasonClass: reasonClass,
	}
	if rawObligations, present := raw["obligations"]; present {
		obligations, err := parseObligations(rawObligations)
		if err != nil {
			return core.Decision{}, err
		}
		decision.Obligations = obligations
	}
	return decision, nil
}

func parseObligations(raw any) (core.DecisionObligations, error) {
	obj, ok := raw.(map[string]any)
	if !ok {
		return core.DecisionObligations{}, errors.New("parse decision: obligations is not an object")
	}

	var out core.DecisionObligations
	for key, value := range obj {
		switch key {
		case "credential_ttl_seconds":
			number, ok := value.(json.Number)
			if !ok {
				return core.DecisionObligations{}, errors.New("parse decision: credential_ttl_seconds is not a number")
			}
			ttl, err := number.Int64()
			if err != nil || ttl < 1 {
				return core.DecisionObligations{}, errors.New("parse decision: credential_ttl_seconds must be a positive integer")
			}
			out.CredentialTTLSeconds = int(ttl)
		case "restrict_regions":
			items, ok := value.([]any)
			if !ok {
				return core.DecisionObligations{}, errors.New("parse decision: restrict_regions is not an array")
			}
			for _, item := range items {
				region, ok := item.(string)
				if !ok {
					return core.DecisionObligations{}, errors.New("parse decision: restrict_regions item is not a string")
				}
				out.RestrictRegions = append(out.RestrictRegions, region)
			}
		case "approval_channel":
			channel, ok := value.(string)
			if !ok || (channel != "in_band" && channel != "out_of_band") {
				return core.DecisionObligations{}, errors.New("parse decision: invalid approval_channel")
			}
			out.ApprovalChannel = channel
		default:
			return core.DecisionObligations{}, fmt.Errorf("parse decision: unknown obligation %q", key)
		}
	}
	return out, nil
}

type bundleFile struct {
	name    string
	content []byte
}

func loadBundleFiles(dir string) ([]bundleFile, error) {
	if strings.TrimSpace(dir) == "" {
		return nil, errors.New("load policy bundle: policies_dir is required")
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, fmt.Errorf("read policies dir: %w", err)
	}

	var files []bundleFile
	for _, entry := range entries {
		if entry.IsDir() || filepath.Ext(entry.Name()) != ".rego" {
			continue
		}
		content, err := os.ReadFile(filepath.Join(dir, entry.Name()))
		if err != nil {
			return nil, fmt.Errorf("read policy %s: %w", entry.Name(), err)
		}
		files = append(files, bundleFile{name: entry.Name(), content: content})
	}
	if len(files) == 0 {
		return nil, fmt.Errorf("load policy bundle: no .rego files in %s", dir)
	}
	sort.Slice(files, func(i, j int) bool { return files[i].name < files[j].name })
	return files, nil
}

func bundleHash(files []bundleFile) string {
	hash := sha256.New()
	for _, file := range files {
		hash.Write([]byte(file.name))
		hash.Write([]byte{'\n'})
		hash.Write(file.content)
		hash.Write([]byte{0})
	}
	return hex.EncodeToString(hash.Sum(nil))
}

// toJSONValue round-trips the typed input through JSON so Rego sees exactly
// the document shape defined in schemas/policy-input.md.
func toJSONValue(in core.PolicyInput) (any, error) {
	raw, err := json.Marshal(in)
	if err != nil {
		return nil, fmt.Errorf("marshal policy input: %w", err)
	}
	var value any
	decoder := json.NewDecoder(strings.NewReader(string(raw)))
	decoder.UseNumber()
	if err := decoder.Decode(&value); err != nil {
		return nil, fmt.Errorf("decode policy input: %w", err)
	}
	return value, nil
}
