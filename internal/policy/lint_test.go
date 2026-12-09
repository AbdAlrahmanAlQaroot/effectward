package policy

import (
	"strings"
	"testing"
)

func lint(t *testing.T, y string) []string {
	t.Helper()
	p, err := Parse([]byte(y))
	if err != nil {
		t.Fatal(err)
	}
	return p.Lint()
}

func TestLintDenyOverriddenByEarlierAllow(t *testing.T) {
	w := lint(t, `
rules:
  - {name: reads, tool: "get_*", effect: allow}
  - {name: prod, server: "prod-*", effect: deny}
`)
	if len(w) != 1 || !strings.Contains(w[0], `"prod"`) || !strings.Contains(w[0], `"reads"`) {
		t.Fatal(w)
	}
}

func TestLintUnreachableRule(t *testing.T) {
	w := lint(t, `
rules:
  - {name: all, effect: allow}
  - {name: later, server: billing, tool: pay, effect: require_approval}
`)
	if len(w) != 1 || !strings.Contains(w[0], "unreachable") {
		t.Fatal(w)
	}
}

func TestLintUnreachableSameConditions(t *testing.T) {
	w := lint(t, `
rules:
  - name: a
    tool: pay
    when: [{arg: amount, op: lte, value: 100}]
    effect: allow
  - name: b
    tool: pay
    when: [{arg: amount, op: lte, value: 100}, {arg: cur, op: eq, value: usd}]
    effect: deny
`)
	if len(w) != 1 || !strings.Contains(w[0], "unreachable") {
		t.Fatal(w)
	}
}

func TestLintConditionedEarlierRuleDoesNotShadow(t *testing.T) {
	w := lint(t, `
rules:
  - name: small
    tool: pay
    when: [{arg: amount, op: lte, value: 100}]
    effect: allow
  - name: big
    tool: pay
    when: [{arg: amount, op: gt, value: 100}]
    effect: require_approval
`)
	if len(w) != 0 {
		t.Fatal(w)
	}
}

func TestLintDenyFirstIsClean(t *testing.T) {
	w := lint(t, `
rules:
  - {name: prod, server: "prod-*", effect: deny}
  - {name: reads, tool: "get_*", effect: allow}
`)
	if len(w) != 0 {
		t.Fatal(w)
	}
}

func TestLintDisjointRulesAreClean(t *testing.T) {
	w := lint(t, `
rules:
  - {name: a, server: billing, tool: pay, effect: allow}
  - {name: b, server: "prod-*", effect: deny}
`)
	if len(w) != 0 {
		t.Fatal(w)
	}
}

func TestExamplePolicyHasNoWarnings(t *testing.T) {
	p, err := Load("../../examples/policy.yaml")
	if err != nil {
		t.Fatal(err)
	}
	if w := p.Lint(); len(w) != 0 {
		t.Fatal(w)
	}
}
