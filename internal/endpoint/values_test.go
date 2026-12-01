package endpoint

import (
	"go/parser"
	"go/token"
	"strconv"
	"strings"
	"testing"
)

func str(s string) *string { return &s }

func boolp(b bool) *bool { return &b }

// baseCreate is a valid create input. Tests change single fields of it.
func baseCreate() CreateInput {
	return CreateInput{
		Label:            "Lab edge",
		ConnectionHost:   "192.0.2.10",
		Port:             "443",
		ExpectedIdentity: "service.example.com",
		TrustProfile:     "lab-ca",
		TrustVersion:     "v1",
	}
}

func mustCreate(t *testing.T, in CreateInput) Endpoint {
	t.Helper()
	ep, err := Create(in)
	if err != nil {
		t.Fatalf("Create(%+v) error: %v", in, err)
	}
	return ep
}

func mustPatch(t *testing.T, stored Endpoint, in PatchInput) (Endpoint, Decision) {
	t.Helper()
	ep, d, err := Patch(stored, in)
	if err != nil {
		t.Fatalf("Patch error: %v", err)
	}
	return ep, d
}

func sameFields(a, b []Field) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func TestDurationAcceptsExactValues(t *testing.T) {
	// Expected values are exact nanosecond counts from the contract units:
	// ns=1, us=1000, ms=1e6, s=1e9, m=60e9, h=3600e9, d=86400e9.
	tests := []struct {
		input string
		want  Nanoseconds
	}{
		{"1ns", 1},
		{"1us", 1000},
		{"1ms", 1000000},
		{"1s", 1000000000},
		{"1m", 60000000000},
		{"1h", 3600000000000},
		{"1d", 86400000000000},
		{"0.5s", 500000000},
		{"1.000000001s", 1000000001},
		{"1.000000000s", 1000000000},
		{"1.5000000000000s", 1500000000},
		{"0.5us", 500},
		{"1.5ms", 1500000},
		{"1.5d", 129600000000000},
		{"2562047h", 9223369200000000000},
		{"9223372036854775807ns", 9223372036854775807},
	}
	for _, tc := range tests {
		t.Run(tc.input, func(t *testing.T) {
			got, err := parseDuration(FieldInterval, tc.input)
			if err != nil {
				t.Fatalf("parseDuration(%q) error: %v", tc.input, err)
			}
			if got != tc.want {
				t.Errorf("parseDuration(%q) = %d, want %d", tc.input, got, tc.want)
			}
		})
	}
}

func TestDurationRejectsWithExactReason(t *testing.T) {
	tests := []struct {
		name  string
		input string
		want  Reason
	}{
		{"fractional nanosecond", "1.0000000001s", ReasonDurationNotExact},
		{"one and a half nanoseconds", "1.5ns", ReasonDurationNotExact},
		{"zero", "0s", ReasonNonPositive},
		{"zero with decimal", "0.0ms", ReasonNonPositive},
		{"negative", "-1h", ReasonDurationSyntax},
		{"explicit plus", "+1h", ReasonDurationSyntax},
		{"empty", "", ReasonEmpty},
		{"leading space", " 1h", ReasonDurationSyntax},
		{"space before unit", "1 h", ReasonDurationSyntax},
		{"unknown unit", "1w", ReasonDurationUnit},
		{"exponent", "1e3s", ReasonDurationUnit},
		{"unit without number", "h", ReasonDurationSyntax},
		{"two decimal points", "1..5s", ReasonDurationSyntax},
		{"non-ASCII digit", "１1h", ReasonDurationSyntax},
		{"hours overflow", "2562048h", ReasonDurationOverflow},
		{"nanoseconds overflow", "9223372036854775808ns", ReasonDurationOverflow},
		{"uppercase unit", "1H", ReasonDurationUnit},
		{"leading decimal point", ".5h", ReasonDurationSyntax},
		{"compound form", "1h30m", ReasonDurationUnit},
		{"trailing decimal point", "5.", ReasonDurationSyntax},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := parseDuration(FieldInterval, tc.input)
			requireReason(t, err, tc.want)
			if got != 0 {
				t.Errorf("parseDuration(%q) returned %d with an error, want zero", tc.input, got)
			}
		})
	}
}

func TestCreateDefaultsForRequiredOnlyInput(t *testing.T) {
	ep := mustCreate(t, baseCreate())
	if ep.Interval() != 3600000000000 {
		t.Errorf("Interval() = %d, want 3600000000000 (one hour)", ep.Interval())
	}
	if !ep.Enabled() {
		t.Errorf("Enabled() = false, want true")
	}
	if ep.Warning() != 2592000000000000 {
		t.Errorf("Warning() = %d, want 2592000000000000 (30 days)", ep.Warning())
	}
	if ep.Critical() != 604800000000000 {
		t.Errorf("Critical() = %d, want 604800000000000 (7 days)", ep.Critical())
	}
	if ep.Port() != 443 || ep.Label() != "Lab edge" || ep.TrustProfile() != "lab-ca" || ep.TrustVersion() != "v1" {
		t.Errorf("required fields not preserved: %+v", ep)
	}
}

func TestCreateExplicitOptionalValuesAreStoredExactly(t *testing.T) {
	in := baseCreate()
	in.Interval = str("2h")
	in.Enabled = boolp(false)
	in.Warning = str("10d")
	in.Critical = str("1d")
	ep := mustCreate(t, in)
	if ep.Interval() != 7200000000000 {
		t.Errorf("Interval() = %d, want 7200000000000", ep.Interval())
	}
	if ep.Enabled() {
		t.Errorf("Enabled() = true, want false")
	}
	if ep.Warning() != 864000000000000 {
		t.Errorf("Warning() = %d, want 864000000000000 (10 days)", ep.Warning())
	}
	if ep.Critical() != 86400000000000 {
		t.Errorf("Critical() = %d, want 86400000000000 (1 day)", ep.Critical())
	}
}

func TestThresholdRules(t *testing.T) {
	tests := []struct {
		name     string
		warning  *string
		critical *string
		want     Reason
	}{
		{"critical equals warning", str("1h"), str("1h"), ReasonThresholdOrder},
		{"critical above warning", str("1h"), str("2h"), ReasonThresholdOrder},
		{"critical zero", nil, str("0s"), ReasonNonPositive},
		{"warning zero", str("0s"), nil, ReasonNonPositive},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			in := baseCreate()
			in.Warning = tc.warning
			in.Critical = tc.critical
			_, err := Create(in)
			requireReason(t, err, tc.want)
		})
	}

	in := baseCreate()
	in.Warning = str("1h")
	in.Critical = str("30m")
	if _, err := Create(in); err != nil {
		t.Errorf("critical 30m under warning 1h rejected: %v", err)
	}
}

func TestPortRules(t *testing.T) {
	for _, input := range []string{"1", "65535"} {
		in := baseCreate()
		in.Port = input
		ep := mustCreate(t, in)
		want, _ := strconv.ParseUint(input, 10, 16)
		if uint64(ep.Port()) != want {
			t.Errorf("Port() for %q = %d, want %d", input, ep.Port(), want)
		}
	}

	tests := []struct {
		name  string
		input string
		want  Reason
	}{
		{"zero", "0", ReasonPortRange},
		{"above maximum", "65536", ReasonPortRange},
		{"plus sign", "+443", ReasonPortSyntax},
		{"minus sign", "-1", ReasonPortSyntax},
		{"decimal point", "443.0", ReasonPortSyntax},
		{"empty", "", ReasonEmpty},
		{"embedded space", "4 43", ReasonPortSyntax},
		{"leading zero", "0443", ReasonPortSyntax},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			in := baseCreate()
			in.Port = tc.input
			_, err := Create(in)
			requireReason(t, err, tc.want)
		})
	}
}

func TestLabelRules(t *testing.T) {
	preserved := []string{"Lab – ビル", "a\x1b[31m", "  padded  "}
	for _, label := range preserved {
		in := baseCreate()
		in.Label = label
		ep := mustCreate(t, in)
		if ep.Label() != label {
			t.Errorf("Label() = %q, want exact bytes %q", ep.Label(), label)
		}
	}

	tests := []struct {
		name  string
		label string
		want  Reason
	}{
		{"empty", "", ReasonEmpty},
		{"ASCII white space only", " \t\n", ReasonEmpty},
		{"ideographic space only", "　", ReasonEmpty},
		{"invalid UTF-8", "\xff", ReasonInvalidUTF8},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			in := baseCreate()
			in.Label = tc.label
			_, err := Create(in)
			requireReason(t, err, tc.want)
		})
	}
}

func TestDuplicateLabelAndTargetAreAllowed(t *testing.T) {
	a := mustCreate(t, baseCreate())
	b := mustCreate(t, baseCreate())
	if a != b {
		t.Errorf("two creates with the same label and target differ: %+v vs %+v", a, b)
	}
}

func TestCreateRejectionReturnsZeroValue(t *testing.T) {
	in := baseCreate()
	in.ConnectionHost = "https://example.com"
	ep, err := Create(in)
	requireReason(t, err, ReasonURLOrPath)
	if ep != (Endpoint{}) {
		t.Errorf("rejected Create returned a partial value: %+v", ep)
	}
}

func TestPatchOmittedFieldKeepsStoredValueNotCreateDefault(t *testing.T) {
	in := baseCreate()
	in.Interval = str("2h")
	stored := mustCreate(t, in)

	got, d := mustPatch(t, stored, PatchInput{Label: str("Renamed")})
	if got.Interval() != 7200000000000 {
		t.Errorf("Interval() = %d after label-only patch, want the stored 7200000000000", got.Interval())
	}
	if got.Label() != "Renamed" {
		t.Errorf("Label() = %q, want Renamed", got.Label())
	}
	if d.Outcome != OutcomeUpdated || !sameFields(d.ChangedFields, []Field{FieldLabel}) {
		t.Errorf("decision = %+v, want Updated with only the label changed", d)
	}
	if d.MonitoringIdentityChanged || !d.WriteRequired {
		t.Errorf("label-only edit: identity changed = %v, write required = %v; want false, true", d.MonitoringIdentityChanged, d.WriteRequired)
	}
}

func TestPatchRejectsClearingRequiredAndOptionalFields(t *testing.T) {
	stored := mustCreate(t, baseCreate())
	tests := []struct {
		name string
		in   PatchInput
		want Reason
	}{
		{"label cleared", PatchInput{Label: str("")}, ReasonEmpty},
		{"label blank", PatchInput{Label: str(" ")}, ReasonEmpty},
		{"host cleared", PatchInput{ConnectionHost: str("")}, ReasonEmpty},
		{"port cleared", PatchInput{Port: str("")}, ReasonEmpty},
		{"identity cleared", PatchInput{ExpectedIdentity: str("")}, ReasonEmpty},
		{"trust profile cleared", PatchInput{TrustProfile: str("")}, ReasonEmpty},
		{"trust version cleared", PatchInput{TrustVersion: str("")}, ReasonEmpty},
		{"interval cleared", PatchInput{Interval: str("")}, ReasonEmpty},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			ep, d, err := Patch(stored, tc.in)
			requireReason(t, err, tc.want)
			if ep != (Endpoint{}) || d.Outcome != 0 || d.WriteRequired {
				t.Errorf("rejected Patch returned a partial result: %+v %+v", ep, d)
			}
		})
	}
}

func TestPatchThresholdsAreCheckedAgainstStoredOtherValue(t *testing.T) {
	stored := mustCreate(t, baseCreate()) // warning 30d, critical 7d

	if _, _, err := Patch(stored, PatchInput{Critical: str("30d")}); err == nil {
		t.Errorf("critical equal to stored warning was accepted")
	} else {
		requireReason(t, err, ReasonThresholdOrder)
	}
	if _, _, err := Patch(stored, PatchInput{Warning: str("5d")}); err == nil {
		t.Errorf("warning below stored critical was accepted")
	} else {
		requireReason(t, err, ReasonThresholdOrder)
	}

	got, d := mustPatch(t, stored, PatchInput{Warning: str("2d"), Critical: str("1d")})
	if got.Warning() != 172800000000000 || got.Critical() != 86400000000000 {
		t.Errorf("thresholds = %d/%d, want 172800000000000/86400000000000", got.Warning(), got.Critical())
	}
	if d.Outcome != OutcomeUpdated {
		t.Errorf("Outcome = %d, want Updated", d.Outcome)
	}
}

func TestPatchRejectionReturnsZeroDecision(t *testing.T) {
	stored := mustCreate(t, baseCreate())
	ep, d, err := Patch(stored, PatchInput{Port: str("0")})
	requireReason(t, err, ReasonPortRange)
	if ep != (Endpoint{}) || d.Outcome != 0 || len(d.ChangedFields) != 0 || d.WriteRequired {
		t.Errorf("rejected Patch returned partial result: %+v %+v", ep, d)
	}
}

func TestPatchWithoutFieldsIsUnchanged(t *testing.T) {
	stored := mustCreate(t, baseCreate())
	got, d := mustPatch(t, stored, PatchInput{})
	if got != stored {
		t.Errorf("unchanged patch altered the stored value: %+v", got)
	}
	if d.Outcome != OutcomeUnchanged || d.ChangedFields != nil || d.MonitoringIdentityChanged || d.WriteRequired {
		t.Errorf("decision = %+v, want Unchanged with no changes and no write", d)
	}
}

func TestPatchEqualToEveryStoredValueIsUnchanged(t *testing.T) {
	in := baseCreate()
	in.ConnectionHost = "example.com"
	in.ExpectedIdentity = "example.com"
	in.Interval = str("2h")
	in.Enabled = boolp(false)
	in.Warning = str("10d")
	in.Critical = str("1d")
	stored := mustCreate(t, in)

	got, d := mustPatch(t, stored, PatchInput{
		Label:            str("Lab edge"),
		ConnectionHost:   str("EXAMPLE.com."),
		Port:             str("443"),
		ExpectedIdentity: str("EXAMPLE.com."),
		TrustProfile:     str("lab-ca"),
		TrustVersion:     str("v1"),
		Interval:         str("2h"),
		Enabled:          boolp(false),
		Warning:          str("10d"),
		Critical:         str("1d"),
	})
	if d.Outcome != OutcomeUnchanged || d.WriteRequired || d.ChangedFields != nil {
		t.Errorf("decision = %+v, want Unchanged with no write", d)
	}
	if got != stored {
		t.Errorf("equal patch altered the stored value: %+v", got)
	}
	if got.ConnectionHost().Display() != "example.com" || got.ExpectedIdentity().Display() != "example.com" {
		t.Errorf("equal patch replaced the stored display spelling")
	}
}

func TestPatchNoOpsKeepStoredValueAndDisplay(t *testing.T) {
	tests := []struct {
		name   string
		create CreateInput
		patch  PatchInput
	}{
		{
			name:   "same label",
			create: baseCreate(),
			patch:  PatchInput{Label: str("Lab edge")},
		},
		{
			name:   "repeated enable",
			create: baseCreate(),
			patch:  PatchInput{Enabled: boolp(true)},
		},
		{
			name: "repeated disable",
			create: func() CreateInput {
				in := baseCreate()
				in.Enabled = boolp(false)
				return in
			}(),
			patch: PatchInput{Enabled: boolp(false)},
		},
		{
			name: "DNS display and root dot",
			create: func() CreateInput {
				in := baseCreate()
				in.ConnectionHost = "example.com"
				return in
			}(),
			patch: PatchInput{ConnectionHost: str("EXAMPLE.com.")},
		},
		{
			name: "IPv6 bracket and case",
			create: func() CreateInput {
				in := baseCreate()
				in.ConnectionHost = "2001:db8::1"
				return in
			}(),
			patch: PatchInput{ConnectionHost: str("[2001:DB8::1]")},
		},
		{
			name: "IPv4-mapped spelling",
			create: func() CreateInput {
				in := baseCreate()
				in.ConnectionHost = "192.0.2.1"
				return in
			}(),
			patch: PatchInput{ConnectionHost: str("::ffff:192.0.2.1")},
		},
		{
			name: "expected identity display",
			create: func() CreateInput {
				in := baseCreate()
				in.ExpectedIdentity = "example.com"
				return in
			}(),
			patch: PatchInput{ExpectedIdentity: str("EXAMPLE.com.")},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			stored := mustCreate(t, tc.create)
			got, d := mustPatch(t, stored, tc.patch)
			if d.Outcome != OutcomeUnchanged || d.ChangedFields != nil || d.MonitoringIdentityChanged || d.WriteRequired {
				t.Errorf("decision = %+v, want Unchanged with no write", d)
			}
			if got != stored {
				t.Errorf("no-op altered the stored value: %+v", got)
			}
		})
	}
}

func TestDisplayPreservedOnEquivalentSpellingEdit(t *testing.T) {
	in := baseCreate()
	in.ConnectionHost = "example.com"
	stored := mustCreate(t, in)
	got, _ := mustPatch(t, stored, PatchInput{ConnectionHost: str("EXAMPLE.com.")})
	if got.ConnectionHost().Display() != "example.com" {
		t.Errorf("display = %q, want the stored example.com", got.ConnectionHost().Display())
	}
}

func TestSingleFieldChangesAreClassified(t *testing.T) {
	stored := mustCreate(t, baseCreate()) // interval 1h, enabled, warning 30d, critical 7d
	tests := []struct {
		name   string
		patch  PatchInput
		fields []Field
	}{
		{"label only", PatchInput{Label: str("Renamed")}, []Field{FieldLabel}},
		{"interval only", PatchInput{Interval: str("2h")}, []Field{FieldInterval}},
		{"warning only", PatchInput{Warning: str("10d")}, []Field{FieldWarning}},
		{"critical only", PatchInput{Critical: str("1d")}, []Field{FieldCritical}},
		{"enabled only", PatchInput{Enabled: boolp(false)}, []Field{FieldEnabled}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, d := mustPatch(t, stored, tc.patch)
			if d.Outcome != OutcomeUpdated || !d.WriteRequired {
				t.Errorf("Outcome = %d, WriteRequired = %v; want Updated and write", d.Outcome, d.WriteRequired)
			}
			if !sameFields(d.ChangedFields, tc.fields) {
				t.Errorf("ChangedFields = %v, want %v", d.ChangedFields, tc.fields)
			}
			if d.MonitoringIdentityChanged {
				t.Errorf("MonitoringIdentityChanged = true for a non-identity edit")
			}
		})
	}
}

func TestChangedFieldsFollowFixedOrder(t *testing.T) {
	stored := mustCreate(t, baseCreate())
	// Supply the fields in a different order from the reported order.
	_, d := mustPatch(t, stored, PatchInput{
		Critical:         str("1d"),
		Warning:          str("20d"),
		Enabled:          boolp(false),
		Interval:         str("2h"),
		TrustVersion:     str("v2"),
		TrustProfile:     str("prod-ca"),
		ExpectedIdentity: str("other.example.com"),
		Port:             str("8443"),
		ConnectionHost:   str("192.0.2.11"),
		Label:            str("Renamed"),
	})
	want := []Field{
		FieldLabel, FieldConnectionHost, FieldPort, FieldExpectedIdentity,
		FieldTrustProfile, FieldTrustVersion, FieldInterval, FieldEnabled,
		FieldWarning, FieldCritical,
	}
	if !sameFields(d.ChangedFields, want) {
		t.Errorf("ChangedFields = %v, want %v", d.ChangedFields, want)
	}
	if !d.MonitoringIdentityChanged {
		t.Errorf("MonitoringIdentityChanged = false for an edit of host, port, identity and trust")
	}
}

func TestMonitoringIdentityChangesAreReported(t *testing.T) {
	tests := []struct {
		name   string
		create CreateInput
		patch  PatchInput
		fields []Field
	}{
		{
			name:   "host canonical text",
			create: baseCreate(),
			patch:  PatchInput{ConnectionHost: str("192.0.2.11")},
			fields: []Field{FieldConnectionHost},
		},
		{
			name: "host kind DNS to IPv4",
			create: func() CreateInput {
				in := baseCreate()
				in.ConnectionHost = "lab.example.com"
				return in
			}(),
			patch:  PatchInput{ConnectionHost: str("192.0.2.10")},
			fields: []Field{FieldConnectionHost},
		},
		{
			name: "link-local scope",
			create: func() CreateInput {
				in := baseCreate()
				in.ConnectionHost = "fe80::1%eth0"
				return in
			}(),
			patch:  PatchInput{ConnectionHost: str("fe80::1%eth1")},
			fields: []Field{FieldConnectionHost},
		},
		{
			name:   "port",
			create: baseCreate(),
			patch:  PatchInput{Port: str("8443")},
			fields: []Field{FieldPort},
		},
		{
			name:   "identity DNS to DNS",
			create: baseCreate(),
			patch:  PatchInput{ExpectedIdentity: str("other.example.com")},
			fields: []Field{FieldExpectedIdentity},
		},
		{
			name:   "identity DNS to IP",
			create: baseCreate(),
			patch:  PatchInput{ExpectedIdentity: str("192.0.2.10")},
			fields: []Field{FieldExpectedIdentity},
		},
		{
			name: "identity IP to DNS",
			create: func() CreateInput {
				in := baseCreate()
				in.ExpectedIdentity = "192.0.2.10"
				return in
			}(),
			patch:  PatchInput{ExpectedIdentity: str("service.example.com")},
			fields: []Field{FieldExpectedIdentity},
		},
		{
			name:   "trust profile",
			create: baseCreate(),
			patch:  PatchInput{TrustProfile: str("prod-ca")},
			fields: []Field{FieldTrustProfile},
		},
		{
			name:   "trust version",
			create: baseCreate(),
			patch:  PatchInput{TrustVersion: str("v2")},
			fields: []Field{FieldTrustVersion},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			stored := mustCreate(t, tc.create)
			_, d := mustPatch(t, stored, tc.patch)
			if !sameFields(d.ChangedFields, tc.fields) {
				t.Errorf("ChangedFields = %v, want %v", d.ChangedFields, tc.fields)
			}
			if !d.MonitoringIdentityChanged || !d.WriteRequired {
				t.Errorf("identity changed = %v, write = %v; want true, true", d.MonitoringIdentityChanged, d.WriteRequired)
			}
		})
	}
}

func TestMonitoringIdentityRevertReportsChangeAtEachStep(t *testing.T) {
	a := mustCreate(t, baseCreate()) // host 192.0.2.10
	b, dAB := mustPatch(t, a, PatchInput{ConnectionHost: str("192.0.2.11")})
	if !dAB.MonitoringIdentityChanged {
		t.Fatalf("A to B reported no identity change")
	}
	back, dBA := mustPatch(t, b, PatchInput{ConnectionHost: str("192.0.2.10")})
	if !dBA.MonitoringIdentityChanged {
		t.Errorf("B back to A reported no identity change")
	}
	if back.ConnectionHost().Canonical() != "192.0.2.10" {
		t.Errorf("revert canonical = %q, want 192.0.2.10", back.ConnectionHost().Canonical())
	}

	// The same revert rule applies to the trust version.
	v1 := mustCreate(t, baseCreate())
	v2, dv12 := mustPatch(t, v1, PatchInput{TrustVersion: str("v2")})
	if !dv12.MonitoringIdentityChanged {
		t.Errorf("trust version v1 to v2 reported no identity change")
	}
	_, dv21 := mustPatch(t, v2, PatchInput{TrustVersion: str("v1")})
	if !dv21.MonitoringIdentityChanged {
		t.Errorf("trust version v2 back to v1 reported no identity change")
	}
}

func TestValuesDoNotUseClockRandomOrRuntimeState(t *testing.T) {
	parsed, err := parser.ParseFile(token.NewFileSet(), "values.go", nil, parser.ImportsOnly)
	if err != nil {
		t.Fatalf("parse values.go: %v", err)
	}
	for _, imp := range parsed.Imports {
		path, err := strconv.Unquote(imp.Path.Value)
		if err != nil {
			t.Fatalf("import path: %v", err)
		}
		forbidden := path == "time" || path == "math/rand" || path == "crypto/rand" ||
			path == "os" || path == "net" || (strings.HasPrefix(path, "net/") && path != "net/netip") ||
			strings.Contains(path, "/internal/")
		if forbidden {
			t.Errorf("values.go imports %q; values must be pure", path)
		}
	}
}
