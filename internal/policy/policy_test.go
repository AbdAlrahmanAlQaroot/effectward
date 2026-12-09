package policy

import "testing"

const doc = `
default: deny
rules:
  - name: read-ok
    tool: "get_*"
    effect: allow
  - name: big-payment
    tool: pay
    when:
      - {arg: amount, op: gt, value: 1000}
    effect: require_approval
  - name: small-payment
    tool: pay
    when:
      - {arg: amount, op: lte, value: 1000}
      - {arg: dest.country, op: in, value: [JO, SA]}
    effect: allow
  - name: no-prod
    server: "prod*"
    effect: deny
    reason: prod blocked
  - name: path
    tool: write
    when:
      - {arg: path, op: prefix, value: /tmp/}
      - {arg: path, op: matches, value: '\.txt$'}
    effect: allow
`

func TestEvaluate(t *testing.T) {
	p, err := Parse([]byte(doc))
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name string
		c    Call
		want Effect
		rule string
	}{
		{"glob", Call{Tool: "get_user"}, Allow, "read-ok"},
		{"big", Call{Tool: "pay", Args: map[string]any{"amount": 5000}}, RequireApproval, "big-payment"},
		{"small nested", Call{Tool: "pay", Args: map[string]any{"amount": 10.0, "dest": map[string]any{"country": "JO"}}}, Allow, "small-payment"},
		{"small wrong country", Call{Tool: "pay", Args: map[string]any{"amount": 10, "dest": map[string]any{"country": "US"}}}, Deny, "default"},
		{"missing arg", Call{Tool: "pay", Args: map[string]any{}}, Deny, "default"},
		{"server glob", Call{Server: "prod-db", Tool: "anything"}, Deny, "no-prod"},
		{"prefix+regex", Call{Tool: "write", Args: map[string]any{"path": "/tmp/a.txt"}}, Allow, "path"},
		{"prefix only", Call{Tool: "write", Args: map[string]any{"path": "/tmp/a.bin"}}, Deny, "default"},
		{"unmatched", Call{Tool: "rm"}, Deny, "default"},
	}
	for _, c := range cases {
		d := p.Evaluate(c.c)
		if d.Effect != c.want || d.Rule != c.rule {
			t.Errorf("%s: got %+v want %s/%s", c.name, d, c.want, c.rule)
		}
	}
}

func TestFirstMatchWins(t *testing.T) {
	p, _ := Parse([]byte("rules:\n  - {tool: x, effect: deny}\n  - {tool: x, effect: allow}\n"))
	if d := p.Evaluate(Call{Tool: "x"}); d.Effect != Deny {
		t.Fatal(d)
	}
}

func TestDefaultConfigurable(t *testing.T) {
	p, _ := Parse([]byte("default: require_approval\n"))
	if d := p.Evaluate(Call{Tool: "x"}); d.Effect != RequireApproval {
		t.Fatal(d)
	}
	p, _ = Parse([]byte("rules: []\n"))
	if d := p.Evaluate(Call{Tool: "x"}); d.Effect != Deny {
		t.Fatal("implicit default must be deny")
	}
}

func TestValidation(t *testing.T) {
	for _, bad := range []string{
		"default: maybe\n",
		"rules:\n  - {tool: x, effect: nope}\n",
		"rules:\n  - {tool: x, effect: allow, when: [{arg: a, op: wat, value: 1}]}\n",
		"rules:\n  - {tool: x, effect: allow, when: [{arg: a, op: matches, value: '('}]}\n",
		"rules:\n  - {tool: '[', effect: allow}\n",
	} {
		if _, err := Parse([]byte(bad)); err == nil {
			t.Errorf("expected error for %q", bad)
		}
	}
}

func TestExistsAbsentAndArrays(t *testing.T) {
	p, _ := Parse([]byte("rules:\n  - {tool: x, effect: deny, when: [{arg: 'items.1', op: eq, value: b}]}\n  - {tool: y, effect: allow, when: [{arg: tag, op: absent}]}\n  - {tool: z, effect: allow, when: [{arg: tag, op: exists}]}\ndefault: deny\n"))
	if p.Evaluate(Call{Tool: "x", Args: map[string]any{"items": []any{"a", "b"}}}).Rule != "rule-1" {
		t.Fatal("array index")
	}
	if p.Evaluate(Call{Tool: "y"}).Effect != Allow || p.Evaluate(Call{Tool: "z"}).Effect != Deny {
		t.Fatal("absent/exists")
	}
}
