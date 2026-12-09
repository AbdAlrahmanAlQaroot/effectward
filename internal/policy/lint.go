package policy

import (
	"fmt"
	"path"
	"reflect"
	"strings"
)

func hasMeta(s string) bool {
	return strings.ContainsAny(s, "*?[\\")
}

func globPrefix(s string) string {
	if i := strings.IndexAny(s, "*?[\\"); i >= 0 {
		return s[:i]
	}
	return s
}

func globCovers(a, b string) bool {
	if a == "*" || a == b {
		return true
	}
	if !hasMeta(b) {
		ok, _ := path.Match(a, b)
		return ok
	}
	if strings.HasSuffix(a, "*") && !hasMeta(strings.TrimSuffix(a, "*")) {
		return strings.HasPrefix(globPrefix(b), strings.TrimSuffix(a, "*")) && len(globPrefix(b)) >= len(strings.TrimSuffix(a, "*"))
	}
	return false
}

func globOverlaps(a, b string) bool {
	if globCovers(a, b) || globCovers(b, a) {
		return true
	}
	if !hasMeta(a) || !hasMeta(b) {
		return false
	}
	pa, pb := globPrefix(a), globPrefix(b)
	return strings.HasPrefix(pa, pb) || strings.HasPrefix(pb, pa)
}

func conditionsSubset(earlier, later []Condition) bool {
	for _, e := range earlier {
		found := false
		for _, l := range later {
			if e.Arg == l.Arg && e.Op == l.Op && reflect.DeepEqual(e.Value, l.Value) {
				found = true
				break
			}
		}
		if !found {
			return false
		}
	}
	return true
}

func (p *Policy) Lint() []string {
	var out []string
	for j := 1; j < len(p.Rules); j++ {
		later := p.Rules[j]
		shadowed := false
		for i := 0; i < j; i++ {
			earlier := p.Rules[i]
			if globCovers(earlier.Server, later.Server) && globCovers(earlier.Tool, later.Tool) && conditionsSubset(earlier.When, later.When) {
				out = append(out, fmt.Sprintf("rule %q is unreachable: earlier rule %q matches every call it would match", later.Name, earlier.Name))
				shadowed = true
				break
			}
		}
		if shadowed || later.Effect != Deny {
			continue
		}
		for i := 0; i < j; i++ {
			earlier := p.Rules[i]
			if earlier.Effect == Deny {
				continue
			}
			if globOverlaps(earlier.Server, later.Server) && globOverlaps(earlier.Tool, later.Tool) {
				out = append(out, fmt.Sprintf("deny rule %q can be overridden: earlier %s rule %q matches some of the same calls and wins (first match wins)", later.Name, earlier.Effect, earlier.Name))
				break
			}
		}
	}
	return out
}
