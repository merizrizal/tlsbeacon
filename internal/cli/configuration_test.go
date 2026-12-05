package cli

import (
	"bytes"
	"errors"
	"go/ast"
	"go/parser"
	"go/token"
	"net"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/merizrizal/tlsbeacon/internal/config"
	"github.com/merizrizal/tlsbeacon/internal/endpoint"
	"github.com/merizrizal/tlsbeacon/internal/policy"
	"github.com/merizrizal/tlsbeacon/internal/registry"
	"github.com/merizrizal/tlsbeacon/internal/trust"
)

// registryCommands is every command that works against the registry: all required commands except inspect.
func registryCommands() []string {
	var out []string
	for _, name := range requiredCommands {
		if name != "inspect" {
			out = append(out, name)
		}
	}
	return out
}

// prepared validates arguments for one command the way runConfiguration does, without a registry.
func prepared(t *testing.T, command string, args ...string) (operation, *userError) {
	t.Helper()
	def, ok := configurationCommands[command]
	if !ok {
		t.Fatalf("no command %q", command)
	}
	p, uerr := parseArgs(def.specs, def.operands, args)
	if uerr != nil {
		return nil, uerr
	}
	return def.prepare(p)
}

func requireUserError(t *testing.T, uerr *userError, code string) {
	t.Helper()
	if uerr == nil {
		t.Fatalf("no error, want code %q", code)
	}
	if uerr.code != code || uerr.message == "" || uerr.action == "" {
		t.Fatalf("error = %+v, want code %q with a message and an action", *uerr, code)
	}
}

// scrubPGEnv removes every PG-prefixed variable for the test, because the registry refuses to run while one is set.
func scrubPGEnv(t *testing.T) {
	t.Helper()
	for _, kv := range os.Environ() {
		name, value, _ := strings.Cut(kv, "=")
		if strings.HasPrefix(name, "PG") {
			must(t, os.Unsetenv(name))
			t.Cleanup(func() { _ = os.Setenv(name, value) })
		}
	}
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func TestCommandsHaveOneDefinitionEach(t *testing.T) {
	var defined []string
	for name := range configurationCommands {
		defined = append(defined, name)
	}
	slices.Sort(defined)
	want := registryCommands()
	slices.Sort(want)
	if !slices.Equal(defined, want) {
		t.Fatalf("defined commands = %v, want exactly the registry commands %v", defined, want)
	}
	for name, def := range configurationCommands {
		if def.prepare == nil {
			t.Errorf("%s has no prepare step", name)
		}
	}
	if len(writeCommands) != 7 {
		t.Errorf("write commands = %d, want the 7 commands that can change the registry", len(writeCommands))
	}
	for name := range writeCommands {
		if _, ok := configurationCommands[name]; !ok {
			t.Errorf("write command %q is not a command", name)
		}
	}
}

func TestParseArgsGrammar(t *testing.T) {
	specs := []optionSpec{{"label", true, false}, {"port", true, false}, {"rule", true, true}, {"all", false, false}}
	cases := []struct {
		name     string
		args     []string
		operands int
		wantErr  string
		check    func(t *testing.T, p parsedArgs)
	}{
		{name: "space form", args: []string{"--label", "x", "--port", "443"}, check: func(t *testing.T, p parsedArgs) {
			if v, ok := p.single("label"); !ok || v != "x" {
				t.Fatalf("label = %q,%v", v, ok)
			}
		}},
		{name: "equals form", args: []string{"--label=x"}, check: func(t *testing.T, p parsedArgs) {
			if v, ok := p.single("label"); !ok || v != "x" {
				t.Fatalf("label = %q,%v", v, ok)
			}
		}},
		{name: "empty value is present", args: []string{"--label="}, check: func(t *testing.T, p parsedArgs) {
			if v, ok := p.single("label"); !ok || v != "" {
				t.Fatalf("label = %q,%v, want present and empty", v, ok)
			}
			if _, ok := p.single("port"); ok {
				t.Fatal("an option that was not given is present")
			}
		}},
		{name: "value beginning with dashes needs equals", args: []string{"--label=--x"}, check: func(t *testing.T, p parsedArgs) {
			if v, _ := p.single("label"); v != "--x" {
				t.Fatalf("label = %q", v)
			}
		}},
		{name: "value that looks like an option is refused", args: []string{"--label", "--port", "1"}, wantErr: "needs a value"},
		{name: "missing value at end", args: []string{"--label"}, wantErr: "needs a value"},
		{name: "repeated scalar", args: []string{"--label", "a", "--label", "b"}, wantErr: "more than once"},
		{name: "repeatable option collects", args: []string{"--rule", "a", "--rule=b"}, check: func(t *testing.T, p parsedArgs) {
			if !slices.Equal(p.values["rule"], []string{"a", "b"}) {
				t.Fatalf("rule = %v", p.values["rule"])
			}
		}},
		{name: "flag", args: []string{"--all"}, check: func(t *testing.T, p parsedArgs) {
			if !p.flags["all"] {
				t.Fatal("flag not set")
			}
		}},
		{name: "flag with value", args: []string{"--all=true"}, wantErr: "takes no value"},
		{name: "repeated flag", args: []string{"--all", "--all"}, wantErr: "more than once"},
		{name: "unknown option", args: []string{"--nope", "x"}, wantErr: "not supported"},
		{name: "single dash option", args: []string{"-l", "x"}, wantErr: "not supported"},
		{name: "bare double dash", args: []string{"--"}, wantErr: "not supported"},
		{name: "unexpected operand", args: []string{"reg-1"}, wantErr: "no operands"},
		{name: "operand required", args: nil, operands: 1, wantErr: "operand is required"},
		{name: "one operand", args: []string{"reg-1", "--label", "x"}, operands: 1, check: func(t *testing.T, p parsedArgs) {
			if !slices.Equal(p.operands, []string{"reg-1"}) {
				t.Fatalf("operands = %v", p.operands)
			}
		}},
		{name: "operand after options", args: []string{"--label", "x", "reg-1"}, operands: 1, check: func(t *testing.T, p parsedArgs) {
			if !slices.Equal(p.operands, []string{"reg-1"}) {
				t.Fatalf("operands = %v", p.operands)
			}
		}},
		{name: "two operands", args: []string{"a", "b"}, operands: 1, wantErr: "only one"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p, uerr := parseArgs(specs, tc.operands, tc.args)
			if tc.wantErr != "" {
				requireUserError(t, uerr, "invalid_input")
				if !strings.Contains(uerr.message, tc.wantErr) {
					t.Fatalf("message %q lacks %q", uerr.message, tc.wantErr)
				}
				return
			}
			if uerr != nil {
				t.Fatalf("unexpected error %+v", *uerr)
			}
			tc.check(t, p)
		})
	}
}

func TestArgumentGrammarNeverEchoesOperatorText(t *testing.T) {
	const canary = "canary-9f3a-secret"
	for _, args := range [][]string{
		{"--" + canary},
		{"-" + canary},
		{"--" + canary + "=x"},
		{"--label", "--" + canary},
		{"--label=" + canary, "--label=" + canary, "--" + canary},
		{canary, canary},
	} {
		_, uerr := parseArgs(endpointFieldSpecs, 0, args)
		if uerr == nil {
			t.Errorf("%q: no error", args)
			continue
		}
		if strings.Contains(uerr.message, canary) || strings.Contains(uerr.action, canary) {
			t.Errorf("%q: an operator-supplied token was echoed: %+v", args, *uerr)
		}
	}
}

func TestEndpointAddRequiresEveryRequiredOption(t *testing.T) {
	full := []string{"--label", "L", "--host", "example.test", "--port", "443", "--identity", "example.test",
		"--trust-profile", "p", "--trust-version", "1"}
	if op, uerr := prepared(t, "endpoint add", full...); uerr != nil || op == nil {
		t.Fatalf("a complete set of options was refused: %v", uerr)
	}
	for _, drop := range []string{"label", "host", "port", "identity", "trust-profile", "trust-version"} {
		var args []string
		for i := 0; i < len(full); i += 2 {
			if full[i] != "--"+drop {
				args = append(args, full[i], full[i+1])
			}
		}
		_, uerr := prepared(t, "endpoint add", args...)
		requireUserError(t, uerr, "invalid_input")
		if !strings.Contains(uerr.message, "--"+drop) {
			t.Errorf("dropping --%s: message %q does not name it", drop, uerr.message)
		}
	}
}

func TestEndpointAddInputCarriesDefaultsAsOmissions(t *testing.T) {
	p, uerr := parseArgs(endpointFieldSpecs, 0, []string{"--label", "L", "--host", "h", "--port", "1", "--identity", "i",
		"--trust-profile", "p", "--trust-version", "1"})
	if uerr != nil {
		t.Fatal(uerr)
	}
	in, uerr := createInput(p)
	if uerr != nil {
		t.Fatal(uerr)
	}
	if in.Interval != nil || in.Warning != nil || in.Critical != nil || in.Enabled != nil {
		t.Fatalf("omitted optional options must be nil so the creation defaults apply: %+v", in)
	}

	p, _ = parseArgs(endpointFieldSpecs, 0, []string{"--label", "L", "--host", "h", "--port", "1", "--identity", "i",
		"--trust-profile", "p", "--trust-version", "1", "--interval=", "--warning", "2d", "--critical", "1d", "--enabled", "false"})
	in, uerr = createInput(p)
	if uerr != nil {
		t.Fatal(uerr)
	}
	if in.Interval == nil || *in.Interval != "" {
		t.Fatalf("an empty --interval must be passed through, not read as an omission: %v", in.Interval)
	}
	if in.Warning == nil || *in.Warning != "2d" || in.Critical == nil || *in.Critical != "1d" || in.Enabled == nil || *in.Enabled {
		t.Fatalf("explicit options were not carried: %+v", in)
	}
}

func TestEnabledAcceptsOnlyTrueOrFalse(t *testing.T) {
	for _, v := range []string{"", "yes", "TRUE", "1", "True"} {
		p, _ := parseArgs(endpointFieldSpecs, 1, []string{"reg-1", "--enabled=" + v})
		_, uerr := patchInput(p)
		requireUserError(t, uerr, "invalid_input")
	}
	for v, want := range map[string]bool{"true": true, "false": false} {
		p, _ := parseArgs(endpointFieldSpecs, 1, []string{"reg-1", "--enabled=" + v})
		in, uerr := patchInput(p)
		if uerr != nil || in.Enabled == nil || *in.Enabled != want {
			t.Fatalf("--enabled=%s: %+v %v", v, in, uerr)
		}
	}
}

func TestEndpointEditPresenceSemantics(t *testing.T) {
	fields := []struct {
		option string
		get    func(endpoint.PatchInput) *string
	}{
		{"label", func(in endpoint.PatchInput) *string { return in.Label }},
		{"host", func(in endpoint.PatchInput) *string { return in.ConnectionHost }},
		{"port", func(in endpoint.PatchInput) *string { return in.Port }},
		{"identity", func(in endpoint.PatchInput) *string { return in.ExpectedIdentity }},
		{"trust-profile", func(in endpoint.PatchInput) *string { return in.TrustProfile }},
		{"trust-version", func(in endpoint.PatchInput) *string { return in.TrustVersion }},
		{"interval", func(in endpoint.PatchInput) *string { return in.Interval }},
		{"warning", func(in endpoint.PatchInput) *string { return in.Warning }},
		{"critical", func(in endpoint.PatchInput) *string { return in.Critical }},
	}
	none, uerr := parseArgs(endpointFieldSpecs, 1, []string{"reg-1"})
	if uerr != nil {
		t.Fatal(uerr)
	}
	in, _ := patchInput(none)
	if in.Enabled != nil {
		t.Fatal("enabled must be omitted when not given")
	}
	for _, f := range fields {
		if f.get(in) != nil {
			t.Errorf("--%s is set although it was not given", f.option)
		}
	}
	for _, f := range fields {
		for _, value := range []string{"v", ""} {
			p, uerr := parseArgs(endpointFieldSpecs, 1, []string{"reg-1", "--" + f.option + "=" + value})
			if uerr != nil {
				t.Fatal(uerr)
			}
			got, _ := patchInput(p)
			for _, other := range fields {
				ptr := other.get(got)
				switch {
				case other.option == f.option && (ptr == nil || *ptr != value):
					t.Errorf("--%s=%q was not carried (got %v)", f.option, value, ptr)
				case other.option != f.option && ptr != nil:
					t.Errorf("giving --%s changed --%s", f.option, other.option)
				}
			}
			if got.Enabled != nil {
				t.Errorf("giving --%s set enabled", f.option)
			}
		}
	}
}

func TestOperandCommandsNeedOneRegistrationID(t *testing.T) {
	for _, command := range []string{"endpoint show", "endpoint edit", "endpoint enable", "endpoint disable"} {
		if _, uerr := prepared(t, command); uerr == nil || uerr.code != "invalid_input" {
			t.Errorf("%s without an ID: %v", command, uerr)
		}
		if _, uerr := prepared(t, command, "reg-1", "reg-2"); uerr == nil || uerr.code != "invalid_input" {
			t.Errorf("%s with two IDs: %v", command, uerr)
		}
		if op, uerr := prepared(t, command, "reg-1"); uerr != nil || op == nil {
			t.Errorf("%s with one ID: %v", command, uerr)
		}
	}
	for _, command := range []string{"endpoint list", "policy show"} {
		if _, uerr := prepared(t, command, "extra"); uerr == nil || uerr.code != "invalid_input" {
			t.Errorf("%s with an operand: %v", command, uerr)
		}
	}
}

func TestPolicySetNeedsRulesOrDenyAll(t *testing.T) {
	_, uerr := prepared(t, "policy set")
	requireUserError(t, uerr, "invalid_input")
	if !strings.Contains(uerr.message, "--deny-all") {
		t.Errorf("a bare policy set must point to --deny-all: %q", uerr.message)
	}
	if op, uerr := prepared(t, "policy set", "--deny-all"); uerr != nil || op == nil {
		t.Fatalf("--deny-all alone was refused: %v", uerr)
	}
	_, uerr = prepared(t, "policy set", "--deny-all", "--allow", "cidr=10.0.0.0/8,ports=443,acks=private")
	requireUserError(t, uerr, "invalid_input")
	_, uerr = prepared(t, "policy set", "--deny-all", "--metadata-extension", "10.9.9.0/24")
	requireUserError(t, uerr, "invalid_input")
}

func TestDenyAllPolicyIsTheValidEmptyPolicy(t *testing.T) {
	pol, uerr := buildPolicy(nil, nil, nil)
	if uerr != nil {
		t.Fatal(uerr)
	}
	want, err := policy.NewPolicy(nil, nil)
	must(t, err)
	if !policy.Equivalent(pol, want) || pol.CanonicalText() == "" {
		t.Fatalf("empty rule set is not the valid empty policy: %q", pol.CanonicalText())
	}
}

func TestPolicyRuleGrammar(t *testing.T) {
	good := []struct {
		name, option, spec, wantLine string
	}{
		{"allow with ports and ack", "allow", "cidr=10.0.0.0/8,ports=443+8443-8450,acks=private",
			"rule kind=allow prefix=10.0.0.0/8 ports=443-443,8443-8450 acks=private target=- zone=-"},
		{"allow with several acks", "allow", "cidr=169.254.0.0/16,ports=80,acks=metadata+link-local",
			"rule kind=allow prefix=169.254.0.0/16 ports=80-80 acks=link-local,metadata target=- zone=-"},
		{"allow public needs no ack", "allow", "cidr=8.8.8.0/24,ports=443",
			"rule kind=allow prefix=8.8.8.0/24 ports=443-443 acks=- target=- zone=-"},
		{"deny", "deny", "cidr=10.1.0.0/16,ports=1-65535",
			"rule kind=deny prefix=10.1.0.0/16 ports=1-65535 acks=- target=- zone=-"},
		{"narrowed to a target", "allow", "cidr=10.0.0.0/8,ports=443,acks=private,target=10.1.2.3",
			"rule kind=allow prefix=10.0.0.0/8 ports=443-443 acks=private target=10.1.2.3 zone=-"},
		{"narrowed to a zone", "allow", "cidr=fe80::/10,ports=443,acks=link-local,zone=eth0",
			"rule kind=allow prefix=fe80::/10 ports=443-443 acks=link-local target=- zone=eth0"},
	}
	for _, tc := range good {
		t.Run(tc.name, func(t *testing.T) {
			args := []string{"--" + tc.option, tc.spec}
			p, uerr := parseArgs(configurationCommands["policy set"].specs, 0, args)
			if uerr != nil {
				t.Fatal(uerr)
			}
			pol, uerr := buildPolicy(p.values["allow"], p.values["deny"], p.values["metadata-extension"])
			if uerr != nil {
				t.Fatalf("a valid rule was refused: %+v", *uerr)
			}
			if !strings.Contains(pol.CanonicalText(), tc.wantLine+"\n") {
				t.Fatalf("canonical text lacks %q:\n%s", tc.wantLine, pol.CanonicalText())
			}
		})
	}

	syntax := []struct{ name, spec string }{
		{"no equals", "cidr=10.0.0.0/8,ports=443,acks"},
		{"empty field", "cidr=10.0.0.0/8,,ports=443"},
		{"unknown key", "cidr=10.0.0.0/8,ports=443,color=red"},
		{"repeated key", "cidr=10.0.0.0/8,cidr=10.0.0.0/8,ports=443"},
		{"not a prefix", "cidr=ten,ports=443"},
		{"missing ports", "cidr=10.0.0.0/8"},
		{"missing cidr", "ports=443"},
		{"ports leading zero", "cidr=10.0.0.0/8,ports=0443"},
		{"ports not numeric", "cidr=10.0.0.0/8,ports=http"},
		{"ports reversed text", "cidr=10.0.0.0/8,ports=1-2-3"},
		{"ports too large", "cidr=10.0.0.0/8,ports=70000"},
		{"public is not an acknowledgment", "cidr=8.8.8.0/24,ports=443,acks=public"},
		{"unknown ack", "cidr=10.0.0.0/8,ports=443,acks=lab"},
		{"target with a zone", "cidr=fe80::/10,ports=443,target=fe80::1%eth0"},
		{"target not an address", "cidr=10.0.0.0/8,ports=443,target=ten"},
	}
	for _, tc := range syntax {
		t.Run("syntax/"+tc.name, func(t *testing.T) {
			_, uerr := buildPolicy([]string{tc.spec}, nil, nil)
			requireUserError(t, uerr, "invalid_input")
			if !strings.Contains(uerr.message, "--allow rule 1 is malformed") {
				t.Fatalf("message %q does not name the rule", uerr.message)
			}
		})
	}

	refused := []struct{ name, option, spec string }{
		{"host bits set", "allow", "cidr=10.0.0.1/8,ports=443,acks=private"},
		{"port zero", "allow", "cidr=10.0.0.0/8,ports=0,acks=private"},
		{"reversed range", "allow", "cidr=10.0.0.0/8,ports=9-5,acks=private"},
		{"deny with acknowledgments", "deny", "cidr=10.0.0.0/8,ports=443,acks=private"},
		{"target outside the prefix", "allow", "cidr=10.0.0.0/8,ports=443,acks=private,target=192.168.1.1"},
		{"zone on a non link-local prefix", "allow", "cidr=10.0.0.0/8,ports=443,acks=private,zone=eth0"},
		{"zone with bad characters", "allow", "cidr=fe80::/10,ports=443,acks=link-local,zone=a/b"},
	}
	for _, tc := range refused {
		t.Run("refused/"+tc.name, func(t *testing.T) {
			var allow, deny []string
			if tc.option == "allow" {
				allow = []string{tc.spec}
			} else {
				deny = []string{tc.spec}
			}
			_, uerr := buildPolicy(allow, deny, nil)
			requireUserError(t, uerr, "policy_configuration_error")
			if !strings.Contains(uerr.action, "not changed") {
				t.Fatalf("action %q must say that the active policy was not changed", uerr.action)
			}
		})
	}

	t.Run("policy errors do not echo the rule text", func(t *testing.T) {
		const canary = "canary-zone-4471"
		_, uerr := buildPolicy([]string{"cidr=10.0.0.0/8,ports=443,acks=private,zone=" + canary}, nil, nil)
		requireUserError(t, uerr, "policy_configuration_error")
		if strings.Contains(uerr.message, canary) || strings.Contains(uerr.action, canary) {
			t.Fatalf("rule text was echoed: %+v", *uerr)
		}
	})

	t.Run("metadata extensions", func(t *testing.T) {
		pol, uerr := buildPolicy(nil, nil, []string{"10.9.9.0/24", "fd00:1::/64"})
		if uerr != nil {
			t.Fatal(uerr)
		}
		if !strings.Contains(pol.CanonicalText(), "metadata-extension prefix=10.9.9.0/24\n") {
			t.Fatalf("extension missing from the canonical text:\n%s", pol.CanonicalText())
		}
		_, uerr = buildPolicy(nil, nil, []string{"not-a-prefix"})
		requireUserError(t, uerr, "invalid_input")
		_, uerr = buildPolicy(nil, nil, []string{"10.9.9.1/24"})
		requireUserError(t, uerr, "policy_configuration_error")
	})

	t.Run("identical rules give the identical policy", func(t *testing.T) {
		a, _ := buildPolicy([]string{"cidr=10.0.0.0/8,ports=443+80,acks=private", "cidr=8.8.8.0/24,ports=443"}, nil, nil)
		b, _ := buildPolicy([]string{"cidr=8.8.8.0/24,ports=443", "cidr=10.0.0.0/8,ports=80+443,acks=private", "cidr=8.8.8.0/24,ports=443"}, nil, nil)
		if !policy.Equivalent(a, b) {
			t.Fatalf("reordered and duplicated rules are not the same policy:\n%s\n%s", a.CanonicalText(), b.CanonicalText())
		}
	})
}

func TestClassNamesMatchThePolicyPackage(t *testing.T) {
	for name, class := range classByName {
		if class.String() != name {
			t.Errorf("class name %q maps to a class that the policy package names %q", name, class.String())
		}
	}
	want := []string{"link-local", "loopback", "metadata", "private", "special-use"}
	if got := protectedClasses(); !slices.Equal(got, want) {
		t.Fatalf("protected classes = %v, want %v", got, want)
	}
	if len(classByName) != len(want) {
		t.Fatalf("%d acknowledgeable names, want %d", len(classByName), len(want))
	}
}

func TestTrustArguments(t *testing.T) {
	const src = "/abs/bundle.pem"
	good := []struct {
		command string
		args    []string
	}{
		{"trust import", []string{"--profile", "p", "--mode", "custom", "--source", src}},
		{"trust import", []string{"--profile", "p", "--mode", "system", "--source", src}},
		{"trust refresh", []string{"--profile", "p", "--source", src}},
		{"trust list", []string{"--profile", "p"}},
	}
	for _, tc := range good {
		if op, uerr := prepared(t, tc.command, tc.args...); uerr != nil || op == nil {
			t.Errorf("%s %v refused: %v", tc.command, tc.args, uerr)
		}
	}
	bad := []struct {
		name, command string
		args          []string
	}{
		{"import without profile", "trust import", []string{"--mode", "custom", "--source", src}},
		{"import without mode", "trust import", []string{"--profile", "p", "--source", src}},
		{"import without source", "trust import", []string{"--profile", "p", "--mode", "custom"}},
		{"import with another mode", "trust import", []string{"--profile", "p", "--mode", "both", "--source", src}},
		{"import with a blank profile", "trust import", []string{"--profile", "  ", "--mode", "custom", "--source", src}},
		{"import with an empty profile", "trust import", []string{"--profile=", "--mode", "custom", "--source", src}},
		{"import with a long profile", "trust import", []string{"--profile", strings.Repeat("p", 129), "--mode", "custom", "--source", src}},
		{"import with a NUL in the profile", "trust import", []string{"--profile", "p\x00q", "--mode", "custom", "--source", src}},
		{"refresh takes no mode", "trust refresh", []string{"--profile", "p", "--mode", "custom", "--source", src}},
		{"refresh without source", "trust refresh", []string{"--profile", "p"}},
		{"list without profile", "trust list", nil},
		{"list with a source", "trust list", []string{"--profile", "p", "--source", src}},
	}
	for _, tc := range bad {
		t.Run(tc.name, func(t *testing.T) {
			_, uerr := prepared(t, tc.command, tc.args...)
			requireUserError(t, uerr, "invalid_input")
		})
	}
	if !validProfileID(strings.Repeat("é", 128)) || validProfileID(strings.Repeat("é", 129)) {
		t.Error("the profile limit counts characters, not bytes")
	}
	if validProfileID("a\xffb") {
		t.Error("a profile with invalid UTF-8 was accepted")
	}
}

// allTrustReasons lists every stable trust import rejection reason, so a new reason cannot go unmapped.
var allTrustReasons = []trust.Reason{
	trust.ReasonInvalidProfileID, trust.ReasonInvalidPath, trust.ReasonMissing, trust.ReasonSymbolicLink,
	trust.ReasonNotRegularFile, trust.ReasonOwnership, trust.ReasonWritableByOthers, trust.ReasonUnsafeMode,
	trust.ReasonUnreadable, trust.ReasonTooLarge, trust.ReasonIO, trust.ReasonEmpty, trust.ReasonMalformedPEM,
	trust.ReasonTextOutsidePEM, trust.ReasonUnexpectedBlock, trust.ReasonPrivateKey, trust.ReasonMalformedCertificate,
	trust.ReasonNotCA, trust.ReasonNoCertificate,
}

func TestErrorMappingIsTotalAndStable(t *testing.T) {
	const secret = "hunter2-driver-text"
	registryCodes := []registry.Code{
		registry.CodeStorage, registry.CodeConfiguration, registry.CodeCommitOutcomeUnknown,
		registry.CodeInvalidInput, registry.CodeNotFound, registry.Code("a code this build does not know"),
	}
	check := func(label string, uerr *userError) {
		t.Helper()
		if uerr == nil {
			t.Errorf("%s: no mapping", label)
			return
		}
		if !slices.Contains(stableErrorCodes, uerr.code) {
			t.Errorf("%s: code %q is not a stable v1 code", label, uerr.code)
		}
		if uerr.message == "" || uerr.action == "" {
			t.Errorf("%s: empty message or action", label)
		}
		if strings.Contains(uerr.message+uerr.action, secret) || strings.Contains(uerr.message+uerr.action, "pgx") {
			t.Errorf("%s: raw driver text reached the response: %+v", label, *uerr)
		}
		if uerr.code == "revision_conflict" {
			t.Errorf("%s: revision_conflict cannot arise in this build and must never be produced", label)
		}
	}
	for command := range configurationCommands {
		for _, code := range registryCodes {
			check(command+"/"+string(code), mapOperationError(command, &registry.Error{Code: code}))
		}
		for _, reason := range allTrustReasons {
			check(command+"/trust/"+string(reason), mapOperationError(command, &trust.Error{Reason: reason}))
		}
		check(command+"/unrecognized", mapOperationError(command, errors.New("driver said password="+secret)))
		if got := mapOperationError(command, errors.New("x")); got.code != "internal_error" {
			t.Errorf("%s: an unrecognized error mapped to %q, want internal_error", command, got.code)
		}
	}
	for _, code := range []string{"invalid_input", "configuration_error", "permission_error", "a code that is not stable"} {
		check("startup/"+code, mapStartupError(&config.Error{Code: code, Message: "m", Action: "a"}))
	}
	check("startup/registry-configuration", mapStartupError(&registry.Error{Code: registry.CodeConfiguration}))
	check("startup/registry-storage", mapStartupError(&registry.Error{Code: registry.CodeStorage}))
	check("startup/unrecognized", mapStartupError(errors.New("password="+secret)))
	if got := mapStartupError(&config.Error{Code: "a code that is not stable", Message: "m", Action: "a"}); got.code != "internal_error" {
		t.Errorf("an unstable loader code mapped to %q, want internal_error", got.code)
	}
	if got := mapStartupError(&registry.Error{Code: registry.CodeConfiguration}); got.code != "configuration_error" {
		t.Errorf("a registry configuration failure at open mapped to %q", got.code)
	}
	if got := mapStartupError(&registry.Error{Code: registry.CodeStorage}); got.code != "storage_error" {
		t.Errorf("a registry storage failure at open mapped to %q", got.code)
	}
}

func TestSpecificErrorMappings(t *testing.T) {
	cases := []struct {
		command string
		err     error
		code    string
	}{
		{"trust import", &registry.Error{Code: registry.CodeConfiguration}, "trust_configuration_error"},
		{"trust refresh", &registry.Error{Code: registry.CodeConfiguration}, "trust_configuration_error"},
		{"policy set", &registry.Error{Code: registry.CodeConfiguration}, "policy_configuration_error"},
		{"endpoint add", &registry.Error{Code: registry.CodeConfiguration}, "configuration_error"},
		{"endpoint edit", &registry.Error{Code: registry.CodeConfiguration}, "configuration_error"},
		{"endpoint show", &registry.Error{Code: registry.CodeNotFound}, "not_found"},
		{"endpoint edit", &registry.Error{Code: registry.CodeInvalidInput}, "invalid_input"},
		{"endpoint list", &registry.Error{Code: registry.CodeStorage}, "storage_error"},
		{"endpoint add", &registry.Error{Code: registry.CodeCommitOutcomeUnknown}, "commit_outcome_unknown"},
		{"trust import", &trust.Error{Reason: trust.ReasonOwnership}, "permission_error"},
		{"trust import", &trust.Error{Reason: trust.ReasonWritableByOthers}, "permission_error"},
		{"trust import", &trust.Error{Reason: trust.ReasonUnsafeMode}, "permission_error"},
		{"trust import", &trust.Error{Reason: trust.ReasonSymbolicLink}, "permission_error"},
		{"trust import", &trust.Error{Reason: trust.ReasonUnreadable}, "permission_error"},
		{"trust import", &trust.Error{Reason: trust.ReasonInvalidPath}, "invalid_input"},
		{"trust import", &trust.Error{Reason: trust.ReasonInvalidProfileID}, "invalid_input"},
		{"trust import", &trust.Error{Reason: trust.ReasonPrivateKey}, "trust_configuration_error"},
		{"trust import", &trust.Error{Reason: trust.ReasonEmpty}, "trust_configuration_error"},
		{"trust import", &trust.Error{Reason: trust.ReasonNotCA}, "trust_configuration_error"},
		{"trust import", &trust.Error{Reason: trust.ReasonMalformedPEM}, "trust_configuration_error"},
		{"trust import", &trust.Error{Reason: trust.ReasonMissing}, "trust_configuration_error"},
	}
	for _, tc := range cases {
		if got := mapOperationError(tc.command, tc.err); got.code != tc.code {
			t.Errorf("%s with %v mapped to %q, want %q", tc.command, tc.err, got.code, tc.code)
		}
	}
	// A rejected trust import never says that other roots were used.
	got := mapOperationError("trust import", &trust.Error{Reason: trust.ReasonEmpty})
	if !strings.Contains(got.action, "No other roots were substituted") {
		t.Errorf("a trust failure must say that no roots were substituted: %q", got.action)
	}
}

func TestCommitOutcomeUnknownGivesReadBackGuidanceAndNoRollbackClaim(t *testing.T) {
	for command := range writeCommands {
		got := mapOperationError(command, &registry.Error{Code: registry.CodeCommitOutcomeUnknown})
		if got.code != "commit_outcome_unknown" {
			t.Fatalf("%s: code %q", command, got.code)
		}
		if !strings.Contains(got.action, "Read the configuration back") || !strings.Contains(got.action, "blindly") {
			t.Errorf("%s: the action must tell the operator to read back and not repeat blindly: %q", command, got.action)
		}
		lower := strings.ToLower(got.message)
		for _, claim := range []string{"rolled back", "was not committed", "not stored", "no change was"} {
			if strings.Contains(lower, claim) {
				t.Errorf("%s: the message claims an outcome that was not observed (%q): %q", command, claim, got.message)
			}
		}
		if !strings.Contains(lower, "may or may not") {
			t.Errorf("%s: the message must say that the outcome is unknown: %q", command, got.message)
		}
		res := failure(command, got.code, got.message, got.action)
		if err := res.validate(); err != nil {
			t.Errorf("%s: %v", command, err)
		}
	}
}

func TestRevisionConflictIsNeverProduced(t *testing.T) {
	src, err := os.ReadFile("configuration.go")
	must(t, err)
	if bytes.Contains(src, []byte(`"revision_conflict"`)) {
		t.Fatal("configuration.go names revision_conflict; the registry serializes edits and has no compare-and-swap")
	}
}

func fabricatedRecord(t *testing.T, label, host, identity string) registry.EndpointRecord {
	t.Helper()
	ep, err := endpoint.Create(endpoint.CreateInput{
		Label: label, ConnectionHost: host, Port: "8443", ExpectedIdentity: identity,
		TrustProfile: "profile-1", TrustVersion: "3",
	})
	must(t, err)
	return registry.EndpointRecord{
		RegistrationID: "reg-0011",
		MonitoringID:   "mon-0022",
		Revision:       3,
		Endpoint:       ep,
		RecordedAt:     time.Date(2026, 12, 1, 8, 30, 15, 123456789, time.FixedZone("x", 7*3600)),
	}
}

func TestRecordRendersEveryEffectiveField(t *testing.T) {
	rec := fabricatedRecord(t, "front door", "Example.TEST.", "EXAMPLE.test")
	var so, se bytes.Buffer
	res := mutationResult("endpoint add", registry.EndpointMutation{Record: rec, Result: "created"})
	if got := emit(true, res, &so, &se); got != 0 || se.Len() != 0 {
		t.Fatalf("exit=%d stderr=%q", got, se.String())
	}
	d := decodeEnvelope(t, so.String())
	if d.Command != "endpoint add" || d.Outcome != "success" || d.DataIsNull || !d.ErrorIsNull {
		t.Fatalf("envelope = %+v", d)
	}
	if d.Data["result"] != "created" || d.Data["monitoring_identity_changed"] != false {
		t.Errorf("result fields = %v / %v", d.Data["result"], d.Data["monitoring_identity_changed"])
	}
	if cf, ok := d.Data["changed_fields"].([]any); !ok || len(cf) != 0 {
		t.Errorf("changed_fields = %#v, want an empty list", d.Data["changed_fields"])
	}
	ep := d.Data["endpoint"].(map[string]any)
	for key, want := range map[string]any{
		"registration_id":        "reg-0011",
		"monitoring_id":          "mon-0022",
		"configuration_revision": float64(3),
		"recorded_at":            "2026-12-01T01:30:15.123456789Z",
		"freshness":              nil,
		"freshness_reason":       "inspection_history_not_retained",
	} {
		if got, present := ep[key]; !present || got != want {
			t.Errorf("endpoint.%s = %#v (present %v), want %#v", key, got, present, want)
		}
	}
	cfg := ep["effective_configuration"].(map[string]any)
	if got, want := keysOf(cfg), []string{"connection_host", "critical_ns", "enabled", "expected_identity", "interval_ns", "label",
		"port", "trust_profile_id", "trust_version", "warning_ns"}; !slices.Equal(got, want) {
		t.Fatalf("effective_configuration keys = %v, want %v", got, want)
	}
	for key, want := range map[string]any{
		"label": "front door", "port": float64(8443), "trust_profile_id": "profile-1", "trust_version": "3", "enabled": true,
		"interval_ns": "3600000000000", "warning_ns": "2592000000000000", "critical_ns": "604800000000000",
	} {
		if cfg[key] != want {
			t.Errorf("effective_configuration.%s = %#v, want %#v", key, cfg[key], want)
		}
	}
	host := cfg["connection_host"].(map[string]any)
	if host["display"] != "Example.TEST." || host["canonical"] != "example.test" || host["kind"] != "dns" || host["zone"] != nil {
		t.Errorf("connection_host = %v", host)
	}
	identity := cfg["expected_identity"].(map[string]any)
	if identity["display"] != "EXAMPLE.test" || identity["canonical"] != "example.test" || identity["kind"] != "dns" {
		t.Errorf("expected_identity = %v", identity)
	}
	for _, key := range []string{"interval_ns", "warning_ns", "critical_ns"} {
		if _, isString := cfg[key].(string); !isString {
			t.Errorf("%s must be an exact decimal integer string", key)
		}
	}

	// A scoped IPv6 host keeps its scope apart from its address.
	scoped := fabricatedRecord(t, "scoped", "fe80::1%eth0", "example.test")
	data := recordData(scoped)["effective_configuration"].(map[string]any)["connection_host"].(map[string]any)
	if data["kind"] != "ipv6" || data["zone"] != "eth0" || data["canonical"] != "fe80::1" {
		t.Errorf("scoped host = %v", data)
	}
}

func keysOf(m map[string]any) []string {
	var keys []string
	for k := range m {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	return keys
}

func TestRecordHumanCarriesTheSameFactsAndEscapesControlText(t *testing.T) {
	rec := fabricatedRecord(t, "a\x1b[31mred\nINJECTED: line\u202e", "fe80::1%eth0", "example.test")
	text := recordHuman(rec, "  ")
	if strings.ContainsRune(text, '\x1b') || strings.ContainsRune(text, '\u202e') {
		t.Fatalf("a control or direction character reached human output: %q", text)
	}
	lineStart := regexp.MustCompile(`^  [a-z_]+: `)
	for _, line := range strings.Split(strings.TrimSuffix(text, "\n"), "\n") {
		if !lineStart.MatchString(line) {
			t.Errorf("a line does not start with a field name; text was injected: %q", line)
		}
	}
	for _, want := range []string{
		"registration_id: \"reg-0011\"", "monitoring_id: \"mon-0022\"", "configuration_revision: 3",
		"recorded_at: 2026-12-01T01:30:15.123456789Z", "port: 8443", "trust_profile_id: \"profile-1\"", "trust_version: \"3\"",
		"interval_ns: 3600000000000", "warning_ns: 2592000000000000", "critical_ns: 604800000000000", "enabled: true",
		"kind=ipv6", "zone=\"eth0\"", "freshness: not available (inspection_history_not_retained)",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("human output lacks %q:\n%s", want, text)
		}
	}
}

func TestHumanTextEscapesAndBounds(t *testing.T) {
	long := strings.Repeat("é", 2000)
	got := humanText(long)
	if len(got) > maxHumanTextBytes+8 || !strings.HasSuffix(got, `..."`) {
		t.Errorf("humanText did not bound its output: %d bytes", len(got))
	}
	if strings.ContainsAny(humanText("a\x00b\x1b\r\n\t"), "\x00\x1b\r\n\t") {
		t.Error("humanText left a control character")
	}
	bounded := boundedText("x\x1b[0m\n" + strings.Repeat("y", 3000))
	if strings.ContainsAny(bounded, "\x1b\n") || len(bounded) > maxHumanTextBytes+8 {
		t.Errorf("boundedText: %d bytes, control character present: %v", len(bounded), strings.ContainsAny(bounded, "\x1b\n"))
	}
	if !strings.Contains(boundedText("a\x1bb"), `\x1b`) {
		t.Error("boundedText must show an escaped control character, not drop it silently")
	}
	if boundedText("plain text, with spaces.") != "plain text, with spaces." {
		t.Error("boundedText altered ordinary text")
	}
}

func TestEndpointFieldNamesAreStable(t *testing.T) {
	all := []endpoint.Field{endpoint.FieldLabel, endpoint.FieldConnectionHost, endpoint.FieldPort, endpoint.FieldExpectedIdentity,
		endpoint.FieldTrustProfile, endpoint.FieldTrustVersion, endpoint.FieldInterval, endpoint.FieldEnabled,
		endpoint.FieldWarning, endpoint.FieldCritical}
	seen := map[string]bool{}
	for _, f := range all {
		name := fieldName(f)
		if name == "" || strings.ContainsAny(name, " -") || seen[name] {
			t.Errorf("field %q maps to %q, which is empty, has a space or a dash, or repeats", f, name)
		}
		seen[name] = true
		if _, ok := fieldNames[f]; !ok {
			t.Errorf("field %q has no explicit machine name", f)
		}
	}
	if fieldName("some new field") != "some_new_field" {
		t.Error("an unmapped field must still yield a machine name")
	}
}

func TestEverySuccessResultIsConsistentWithTheEnvelopeContract(t *testing.T) {
	rec := fabricatedRecord(t, "l", "example.test", "example.test")
	for _, res := range []result{
		mutationResult("endpoint enable", registry.EndpointMutation{Record: rec, Result: "unchanged"}),
		mutationResult("endpoint edit", registry.EndpointMutation{Record: rec, Result: "updated",
			ChangedFields: []endpoint.Field{endpoint.FieldPort, endpoint.FieldLabel}, MonitoringIdentityChanged: true}),
		success("endpoint show", map[string]any{"endpoint": recordData(rec)}, "x"),
	} {
		if err := res.validate(); err != nil {
			t.Errorf("%s: %v", res.env.Command, err)
		}
	}
	res := mutationResult("endpoint edit", registry.EndpointMutation{Record: rec, Result: "updated",
		ChangedFields: []endpoint.Field{endpoint.FieldPort, endpoint.FieldTrustVersion}, MonitoringIdentityChanged: true})
	if got := res.env.Data["changed_fields"]; !slices.Equal(toStrings(got.([]any)), []string{"port", "trust_version"}) {
		t.Errorf("changed_fields = %v", got)
	}
	if !strings.Contains(res.human, "changed_fields: port, trust_version") || !strings.Contains(res.human, "monitoring_identity_changed: true") {
		t.Errorf("human output lacks the mutation facts:\n%s", res.human)
	}
}

func toStrings(in []any) []string {
	var out []string
	for _, v := range in {
		out = append(out, v.(string))
	}
	return out
}

func TestNoInstallationFailsClosedForEveryRegistryCommand(t *testing.T) {
	t.Setenv("TLSBEACON_TEST_CONFIG", "")
	for _, command := range registryCommands() {
		words := strings.Fields(command)
		for _, extra := range [][]string{nil, {"reg-1", "--label", "x"}, {"--profile", "p"}} {
			for _, jsonMode := range []bool{false, true} {
				args := append(slices.Clone(words), extra...)
				if jsonMode {
					args = append(args, "--json")
				}
				got := run(args...)
				label := strings.Join(args, " ")
				if got.exit != 2 {
					t.Errorf("%s: exit = %d, want 2", label, got.exit)
				}
				if jsonMode {
					d := decodeEnvelope(t, got.stdout)
					if d.Outcome != "execution_failed" || !d.DataIsNull || d.Command != command || d.Error["code"] != "configuration_error" ||
						!strings.Contains(d.Error["message"], "no installation is selected") ||
						!strings.Contains(d.Error["action"], "Nothing was read, connected to or changed") {
						t.Errorf("%s: envelope = %+v", label, d)
					}
					if got.stderr != "" {
						t.Errorf("%s: stderr = %q", label, got.stderr)
					}
				} else if got.stdout != "" || !strings.Contains(got.stderr, "[configuration_error]") {
					t.Errorf("%s: stdout=%q stderr=%q", label, got.stdout, got.stderr)
				}
			}
		}
	}
}

// withSelection installs a selection function for one test and restores the previous value afterward.
func withSelection(t *testing.T, fn func() (*config.Config, error)) {
	t.Helper()
	previous := selectedInstallation
	selectedInstallation = fn
	t.Cleanup(func() { selectedInstallation = previous })
}

func configFor(port int, password *config.Secret) *config.Config {
	return &config.Config{SchemaVersion: 1, Database: config.Database{
		Host: "127.0.0.1", Port: port, Name: "tlsbeacon_fixture", User: "tlsbeacon_app", Password: password,
	}}
}

// closedPort returns a loopback port that nothing listens on.
func closedPort(t *testing.T) int {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	must(t, err)
	port := l.Addr().(*net.TCPAddr).Port
	must(t, l.Close())
	return port
}

func TestStartupFailuresAreActionableExecutionErrors(t *testing.T) {
	scrubPGEnv(t)
	secret := config.Secret("s3cret-never-printed")
	cases := []struct {
		name string
		sel  func() (*config.Config, error)
		code string
		text string
	}{
		{"loader permission failure", func() (*config.Config, error) {
			return nil, &config.Error{Code: "permission_error", Message: "configuration file \"/x\" is accessible to group", Action: "chmod it"}
		}, "permission_error", "accessible to group"},
		{"loader configuration failure", func() (*config.Config, error) {
			return nil, &config.Error{Code: "configuration_error", Message: "configuration file \"/x\" is empty", Action: "fill it"}
		}, "configuration_error", "is empty"},
		{"loader with an unstable code", func() (*config.Config, error) {
			return nil, &config.Error{Code: "mystery", Message: "m", Action: "a"}
		}, "internal_error", ""},
		{"missing password", func() (*config.Config, error) { return configFor(5432, nil), nil }, "configuration_error", "database.password"},
		{"nothing selected", func() (*config.Config, error) { return nil, nil }, "configuration_error", "no installation is selected"},
		{"unreachable database", func() (*config.Config, error) { return configFor(closedPort(t), &secret), nil }, "storage_error", "could not connect"},
	}
	for _, tc := range cases {
		for _, jsonMode := range []bool{false, true} {
			t.Run(tc.name, func(t *testing.T) {
				withSelection(t, tc.sel)
				args := []string{"endpoint", "list"}
				if jsonMode {
					args = append(args, "--json")
				}
				started := time.Now()
				got := run(args...)
				if got.exit != 2 {
					t.Fatalf("exit = %d, want 2 (stdout %q stderr %q)", got.exit, got.stdout, got.stderr)
				}
				for _, out := range []string{got.stdout, got.stderr} {
					if strings.Contains(out, string(secret)) {
						t.Fatalf("the database password reached the output: %q", out)
					}
				}
				text := got.stderr
				if jsonMode {
					d := decodeEnvelope(t, got.stdout)
					if d.Outcome != "execution_failed" || !d.DataIsNull || d.Error["code"] != tc.code {
						t.Fatalf("envelope = %+v, want code %s", d, tc.code)
					}
					text = d.Error["message"]
				} else if got.stdout != "" || !strings.Contains(got.stderr, "["+tc.code+"]") {
					t.Fatalf("stdout=%q stderr=%q, want a [%s] diagnostic only on stderr", got.stdout, got.stderr, tc.code)
				}
				if !strings.Contains(text, tc.text) {
					t.Errorf("output %q lacks %q", text, tc.text)
				}
				if time.Since(started) > 20*time.Second {
					t.Errorf("startup failure took %s", time.Since(started))
				}
			})
		}
	}
}

func TestPGEnvironmentVariableIsRefusedBeforeConnecting(t *testing.T) {
	scrubPGEnv(t)
	t.Setenv("PGHOST", "elsewhere.invalid")
	secret := config.Secret("s3cret-never-printed")
	withSelection(t, func() (*config.Config, error) { return configFor(closedPort(t), &secret), nil })
	got := run("endpoint", "list", "--json")
	d := decodeEnvelope(t, got.stdout)
	if got.exit != 2 || d.Error["code"] != "configuration_error" {
		t.Fatalf("exit=%d envelope=%+v, want configuration_error", got.exit, d)
	}
	if strings.Contains(got.stdout+got.stderr, "elsewhere.invalid") || strings.Contains(got.stdout+got.stderr, string(secret)) {
		t.Fatalf("a connection default or the password reached the output: %q %q", got.stdout, got.stderr)
	}
}

func TestInspectRemainsUnavailableEvenWithAnInstallationSelected(t *testing.T) {
	withSelection(t, func() (*config.Config, error) {
		t.Error("inspect must not read the installation")
		return nil, nil
	})
	for _, args := range [][]string{{"inspect", "reg-1"}, {"inspect"}, {"inspect", "reg-1", "--json"}} {
		got := run(args...)
		if got.exit != 2 {
			t.Errorf("%v: exit = %d, want 2", args, got.exit)
		}
		out := got.stderr
		if slices.Contains(args, "--json") {
			d := decodeEnvelope(t, got.stdout)
			if d.Outcome != "execution_failed" || d.Command != "inspect" || d.Error["code"] != "internal_error" || !d.DataIsNull {
				t.Errorf("%v: envelope = %+v", args, d)
			}
			out = d.Error["message"] + d.Error["action"]
		}
		if !strings.Contains(out, "not implemented") || !strings.Contains(out, "Nothing was read, connected to or changed") {
			t.Errorf("%v: output %q does not state that inspect does nothing", args, out)
		}
	}
	if _, ok := configurationCommands["inspect"]; ok {
		t.Error("inspect has a registry command definition")
	}
}

func TestHelpListsEveryRegistryCommandAndTheOptionGrammar(t *testing.T) {
	text := helpText()
	for _, command := range registryCommands() {
		if !strings.Contains(text, command) && !strings.Contains(text, strings.Fields(command)[1]) {
			t.Errorf("help does not mention %q", command)
		}
	}
	for _, want := range []string{"--deny-all", "--allow <rule>", "--source <absolute path>", "--trust-version <n>",
		"--name=value", "inspect is not available in this build", "configuration_error"} {
		if !strings.Contains(text, want) {
			t.Errorf("help lacks %q", want)
		}
	}
	if strings.Contains(text, "Only help is available") {
		t.Error("help still claims that only help is available")
	}
}

// TestConfigurationSourceImportsNoTargetActivity: registering, editing, listing and showing an endpoint must never
// resolve a name, dial, handshake or send a request, so the adapter file imports none of the packages that could.
func TestConfigurationSourceImportsNoTargetActivity(t *testing.T) {
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, "configuration.go", nil, parser.ImportsOnly)
	must(t, err)
	forbidden := map[string]bool{"net": true, "net/http": true, "os/exec": true, "crypto/tls": true, "net/url": true, "syscall": true}
	var imports []string
	for _, imp := range f.Imports {
		path, err := strconv.Unquote(imp.Path.Value)
		must(t, err)
		imports = append(imports, path)
		if forbidden[path] {
			t.Errorf("configuration.go imports %q", path)
		}
	}
	for _, want := range []string{"net/netip", "github.com/merizrizal/tlsbeacon/internal/registry"} {
		if !slices.Contains(imports, want) {
			t.Errorf("configuration.go does not import %q (imports %v)", want, imports)
		}
	}
}

// TestProductionSourceHasNoSelectorOutsideTheTaggedFile: the only assignment to the selection hook is in the file that
// is compiled only with the integration tag. Assignments are found in the syntax tree rather than by line pattern, so
// an assignment inside a function body, such as an init function, is seen as well.
func TestProductionSourceHasNoSelectorOutsideTheTaggedFile(t *testing.T) {
	entries, err := os.ReadDir(".")
	must(t, err)
	taggedAssignments := 0
	for _, e := range entries {
		name := e.Name()
		if !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		src, err := os.ReadFile(name)
		must(t, err)
		file, err := parser.ParseFile(token.NewFileSet(), name, src, 0)
		must(t, err)
		assigns := countSelectorAssignments(file)
		tagged := bytes.HasPrefix(src, []byte("//go:build integration\n"))
		if assigns > 0 && !tagged {
			t.Errorf("%s assigns selectedInstallation but is not compiled only with the integration tag", name)
		}
		if tagged {
			taggedAssignments += assigns
		}
		if bytes.Contains(src, []byte("os.Getenv")) && !tagged {
			t.Errorf("%s reads the environment but is not compiled only with the integration tag", name)
		}
	}
	// Self-check: the detector must see the real assignment in the tagged file, or it could be blind to the pattern
	// that the rule above guards.
	if taggedAssignments == 0 {
		t.Errorf("found no assignment to selectedInstallation in any integration-tagged file; the detector cannot be trusted")
	}
}

// countSelectorAssignments counts the assignment statements in file whose left-hand side is the selection hook, in any
// form of assignment.
func countSelectorAssignments(file *ast.File) int {
	n := 0
	ast.Inspect(file, func(node ast.Node) bool {
		if as, ok := node.(*ast.AssignStmt); ok {
			for _, lhs := range as.Lhs {
				if id, ok := lhs.(*ast.Ident); ok && id.Name == "selectedInstallation" {
					n++
				}
			}
		}
		return true
	})
	return n
}
