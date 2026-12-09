package policy

import (
	"fmt"
	"os"
	"path"
	"regexp"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"
)

type Effect string

const (
	Allow           Effect = "allow"
	Deny            Effect = "deny"
	RequireApproval Effect = "require_approval"
)

type Condition struct {
	Arg   string `yaml:"arg" json:"arg"`
	Op    string `yaml:"op" json:"op"`
	Value any    `yaml:"value" json:"value"`
	re    *regexp.Regexp
}

type Rule struct {
	Name   string      `yaml:"name" json:"name"`
	Tool   string      `yaml:"tool" json:"tool"`
	Server string      `yaml:"server" json:"server"`
	When   []Condition `yaml:"when" json:"when"`
	Effect Effect      `yaml:"effect" json:"effect"`
	Reason string      `yaml:"reason" json:"reason"`
}

type Policy struct {
	Default Effect `yaml:"default" json:"default"`
	Rules   []Rule `yaml:"rules" json:"rules"`
}

type Call struct {
	Server string
	Tool   string
	Args   map[string]any
}

type Decision struct {
	Effect Effect `json:"effect"`
	Rule   string `json:"rule"`
	Reason string `json:"reason"`
}

func Load(file string) (*Policy, error) {
	b, err := os.ReadFile(file)
	if err != nil {
		return nil, err
	}
	return Parse(b)
}

func Parse(b []byte) (*Policy, error) {
	var p Policy
	if err := yaml.Unmarshal(b, &p); err != nil {
		return nil, err
	}
	if err := p.Validate(); err != nil {
		return nil, err
	}
	return &p, nil
}

func validEffect(e Effect) bool {
	return e == Allow || e == Deny || e == RequireApproval
}

func (p *Policy) Validate() error {
	if p.Default == "" {
		p.Default = Deny
	}
	if !validEffect(p.Default) {
		return fmt.Errorf("invalid default effect %q", p.Default)
	}
	for i := range p.Rules {
		r := &p.Rules[i]
		if !validEffect(r.Effect) {
			return fmt.Errorf("rule %d: invalid effect %q", i, r.Effect)
		}
		if r.Name == "" {
			r.Name = "rule-" + strconv.Itoa(i+1)
		}
		if r.Tool == "" {
			r.Tool = "*"
		}
		if r.Server == "" {
			r.Server = "*"
		}
		if _, err := path.Match(r.Tool, ""); err != nil {
			return fmt.Errorf("rule %s: bad tool pattern: %w", r.Name, err)
		}
		if _, err := path.Match(r.Server, ""); err != nil {
			return fmt.Errorf("rule %s: bad server pattern: %w", r.Name, err)
		}
		for j := range r.When {
			c := &r.When[j]
			switch c.Op {
			case "eq", "ne", "in", "not_in", "prefix", "suffix", "contains", "gt", "gte", "lt", "lte", "exists", "absent":
			case "matches":
				s, ok := c.Value.(string)
				if !ok {
					return fmt.Errorf("rule %s: matches needs a string value", r.Name)
				}
				re, err := regexp.Compile(s)
				if err != nil {
					return fmt.Errorf("rule %s: %w", r.Name, err)
				}
				c.re = re
			default:
				return fmt.Errorf("rule %s: unknown op %q", r.Name, c.Op)
			}
			if c.Arg == "" {
				return fmt.Errorf("rule %s: condition without arg", r.Name)
			}
		}
	}
	return nil
}

func (p *Policy) Evaluate(c Call) Decision {
	for _, r := range p.Rules {
		if ok, _ := path.Match(r.Server, c.Server); !ok {
			continue
		}
		if ok, _ := path.Match(r.Tool, c.Tool); !ok {
			continue
		}
		matched := true
		for _, cond := range r.When {
			if !cond.holds(c.Args) {
				matched = false
				break
			}
		}
		if matched {
			return Decision{Effect: r.Effect, Rule: r.Name, Reason: r.Reason}
		}
	}
	return Decision{Effect: p.Default, Rule: "default", Reason: "no rule matched"}
}

func lookup(args map[string]any, p string) (any, bool) {
	var cur any = args
	for _, part := range strings.Split(p, ".") {
		switch m := cur.(type) {
		case map[string]any:
			v, ok := m[part]
			if !ok {
				return nil, false
			}
			cur = v
		case []any:
			i, err := strconv.Atoi(part)
			if err != nil || i < 0 || i >= len(m) {
				return nil, false
			}
			cur = m[i]
		default:
			return nil, false
		}
	}
	return cur, true
}

func toFloat(v any) (float64, bool) {
	switch n := v.(type) {
	case int:
		return float64(n), true
	case int64:
		return float64(n), true
	case uint64:
		return float64(n), true
	case float64:
		return n, true
	case float32:
		return float64(n), true
	case string:
		f, err := strconv.ParseFloat(n, 64)
		return f, err == nil
	}
	return 0, false
}

func equal(a, b any) bool {
	if fa, ok := toFloat(a); ok {
		if fb, ok := toFloat(b); ok {
			if _, isStr := a.(string); !isStr {
				if _, isStr2 := b.(string); !isStr2 {
					return fa == fb
				}
			}
		}
	}
	return fmt.Sprint(a) == fmt.Sprint(b)
}

func (c Condition) holds(args map[string]any) bool {
	v, found := lookup(args, c.Arg)
	switch c.Op {
	case "exists":
		return found
	case "absent":
		return !found
	}
	if !found {
		return c.Op == "ne" || c.Op == "not_in"
	}
	switch c.Op {
	case "eq":
		return equal(v, c.Value)
	case "ne":
		return !equal(v, c.Value)
	case "in", "not_in":
		list, _ := c.Value.([]any)
		in := false
		for _, item := range list {
			if equal(v, item) {
				in = true
				break
			}
		}
		if c.Op == "in" {
			return in
		}
		return !in
	case "prefix":
		return strings.HasPrefix(fmt.Sprint(v), fmt.Sprint(c.Value))
	case "suffix":
		return strings.HasSuffix(fmt.Sprint(v), fmt.Sprint(c.Value))
	case "contains":
		return strings.Contains(fmt.Sprint(v), fmt.Sprint(c.Value))
	case "matches":
		return c.re.MatchString(fmt.Sprint(v))
	case "gt", "gte", "lt", "lte":
		a, ok1 := toFloat(v)
		b, ok2 := toFloat(c.Value)
		if !ok1 || !ok2 {
			return false
		}
		switch c.Op {
		case "gt":
			return a > b
		case "gte":
			return a >= b
		case "lt":
			return a < b
		}
		return a <= b
	}
	return false
}
