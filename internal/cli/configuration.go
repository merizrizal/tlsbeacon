package cli

// This file adapts the policy, trust and endpoint command families to the registry operations that already exist.
// It adds no SQL, no write path and no locking: every command parses its own arguments, opens the registry once, runs
// one registry operation and closes the registry. No command resolves a name, dials, performs a TLS handshake or sends
// an HTTP request, so this file imports none of net, net/http, os/exec or crypto/tls (net/netip is parsing only).
//
// The registry connection settings come from a selected installation. A production build selects none, so every
// registry-backed command fails closed with configuration_error before it reads a file or opens a connection. Only a
// build made with the integration tag can select one, from inputs that the test harness provides.

import (
	"context"
	"errors"
	"net/netip"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/merizrizal/tlsbeacon/internal/config"
	"github.com/merizrizal/tlsbeacon/internal/endpoint"
	"github.com/merizrizal/tlsbeacon/internal/policy"
	"github.com/merizrizal/tlsbeacon/internal/registry"
	"github.com/merizrizal/tlsbeacon/internal/trust"
)

// operationTimeout bounds one registry-backed command, from opening the registry to its last operation.
const operationTimeout = 60 * time.Second

// Stable execution-failure codes, in addition to those declared with the response boundary.
const (
	codeNotFound             = "not_found"
	codeConfiguration        = "configuration_error"
	codeTrustConfiguration   = "trust_configuration_error"
	codePolicyConfiguration  = "policy_configuration_error"
	codeStorage              = "storage_error"
	codeCommitOutcomeUnknown = "commit_outcome_unknown"
	codePermission           = "permission_error"
)

const (
	// freshnessReason explains why registry records carry no freshness: no inspection history is retained.
	freshnessReason = "inspection_history_not_retained"
	// maxHumanTextBytes bounds operator-supplied and endpoint-supplied text in human output and diagnostics.
	maxHumanTextBytes = 512
	// maxProfileIDChars matches the registry limit for trust profile identifiers.
	maxProfileIDChars = 128
	// timeLayout renders a UTC instant with nine fractional digits.
	timeLayout = "2006-01-02T15:04:05.000000000Z"
)

// selectedInstallation supplies the protected local configuration of the one selected installation. It is nil in a
// production build, so no installation can be selected and every registry-backed command fails closed. Only an
// unexported init in a file compiled with the integration tag assigns it. Nothing else does. A nil configuration
// with a nil error means that nothing is selected, and is treated exactly like the nil function.
var selectedInstallation func() (*config.Config, error)

// userError is a failure that is ready to become an execution-failure response.
type userError struct {
	code, message, action string
}

func (e *userError) result(command string) result {
	return failure(command, e.code, e.message, e.action)
}

func invalid(message, action string) *userError {
	return &userError{codeInvalidInput, message, action}
}

// operation is one validated registry operation. It runs after the registry is open.
type operation func(ctx context.Context, reg *registry.Registry) result

// optionSpec describes one accepted option. An option with no value is a flag.
type optionSpec struct {
	name   string
	value  bool
	repeat bool
}

// commandDef is one registry-backed command: its options, its operand count and the pure step that validates the
// arguments and builds the operation.
type commandDef struct {
	specs    []optionSpec
	operands int
	prepare  func(p parsedArgs) (operation, *userError)
}

var endpointFieldSpecs = []optionSpec{
	{"label", true, false}, {"host", true, false}, {"port", true, false}, {"identity", true, false},
	{"trust-profile", true, false}, {"trust-version", true, false},
	{"interval", true, false}, {"warning", true, false}, {"critical", true, false}, {"enabled", true, false},
}

var trustImportSpecs = []optionSpec{{"profile", true, false}, {"mode", true, false}, {"source", true, false}}

// configurationCommands holds every command that works against the registry. inspect is not among them.
var configurationCommands = map[string]commandDef{
	"policy set": {specs: []optionSpec{
		{"allow", true, true}, {"deny", true, true}, {"metadata-extension", true, true}, {"deny-all", false, false},
	}, prepare: preparePolicySet},
	"policy show":   {prepare: preparePolicyShow},
	"trust import":  {specs: trustImportSpecs, prepare: prepareTrustImport},
	"trust refresh": {specs: []optionSpec{{"profile", true, false}, {"source", true, false}}, prepare: prepareTrustRefresh},
	"trust list":    {specs: []optionSpec{{"profile", true, false}}, prepare: prepareTrustList},
	"endpoint add":  {specs: endpointFieldSpecs, prepare: prepareEndpointAdd},
	"endpoint list": {prepare: prepareEndpointList},
	"endpoint show": {operands: 1, prepare: prepareEndpointShow},
	"endpoint edit": {specs: endpointFieldSpecs, operands: 1, prepare: prepareEndpointEdit},
	"endpoint enable": {operands: 1, prepare: func(p parsedArgs) (operation, *userError) {
		return prepareEndpointSwitch("endpoint enable", p, true)
	}},
	"endpoint disable": {operands: 1, prepare: func(p parsedArgs) (operation, *userError) {
		return prepareEndpointSwitch("endpoint disable", p, false)
	}},
}

// writeCommands lists the commands that can change the registry.
var writeCommands = map[string]bool{
	"policy set": true, "trust import": true, "trust refresh": true,
	"endpoint add": true, "endpoint edit": true, "endpoint enable": true, "endpoint disable": true,
}

// configurationHelp ends the help text. It replaces the statement that only help exists.
const configurationHelp = `Registry commands (each needs an installation; a build without one exits with status 2
and configuration_error, having read and connected to nothing):
  policy set (--deny-all | [--allow <rule>]... [--deny <rule>]... [--metadata-extension <cidr>]...)
      <rule> is comma-separated: cidr=<prefix>,ports=<n|lo-hi>[+<n|lo-hi>]...[,acks=<class>[+<class>]...][,target=<ip>][,zone=<name>]
      classes: private, loopback, link-local, special-use, metadata
  policy show
  trust import --profile <id> --mode system|custom --source <absolute path>
  trust refresh --profile <id> --source <absolute path>   (re-imports in the profile's own mode; selects nothing)
  trust list --profile <id>
  endpoint add --label <text> --host <host> --port <port> --identity <name|ip> --trust-profile <id> --trust-version <n>
      [--interval <d>] [--warning <d>] [--critical <d>] [--enabled true|false]
  endpoint edit <registration-id> [any option of endpoint add]   (only the options given change)
  endpoint list | show <registration-id> | enable <registration-id> | disable <registration-id>
Write --name=value when a value begins with "--". The values --json, -h and --help are global options and
cannot be a value except in the --name=value form.

inspect is not available in this build: it exits with status 2 without reading,
connecting to or changing anything.
`

// runConfiguration runs one registry-backed command. command is the canonical name, such as "endpoint add".
func runConfiguration(command string, args []string) result {
	def, ok := configurationCommands[command]
	if !ok {
		return notImplemented(command)
	}
	// Fail closed first, before any argument is read: with no selected installation nothing is read or opened.
	if selectedInstallation == nil {
		return noInstallation(command)
	}
	cfg, err := selectedInstallation()
	if err != nil {
		return mapStartupError(err).result(command)
	}
	if cfg == nil {
		return noInstallation(command)
	}
	parsed, uerr := parseArgs(def.specs, def.operands, args)
	if uerr != nil {
		return uerr.result(command)
	}
	op, uerr := def.prepare(parsed)
	if uerr != nil {
		return uerr.result(command)
	}
	settings, uerr := settingsOf(cfg)
	if uerr != nil {
		return uerr.result(command)
	}

	ctx, cancel := context.WithTimeout(context.Background(), operationTimeout)
	defer cancel()
	reg, err := registry.Open(ctx, settings)
	if err != nil {
		return mapStartupError(err).result(command)
	}
	// A failure to close cannot change a result that was already decided by the operation.
	defer func() { _ = reg.Close(context.Background()) }()
	return op(ctx, reg)
}

func noInstallation(command string) result {
	return failure(command, codeConfiguration,
		"no installation is selected, so the registry cannot be used",
		"This build cannot select an installation. Nothing was read, connected to or changed.")
}

// settingsOf turns the protected configuration into registry settings. The registry needs a password and refuses any
// transport other than the one it supports.
func settingsOf(cfg *config.Config) (registry.Settings, *userError) {
	if cfg.Database.Password == nil {
		return registry.Settings{}, &userError{codeConfiguration,
			"the configuration has no database.password, and the registry connection requires one",
			"Add database.password to the protected configuration file. Nothing was connected to or changed."}
	}
	return registry.Settings{
		Host:     cfg.Database.Host,
		Port:     uint16(cfg.Database.Port),
		Database: cfg.Database.Name,
		User:     cfg.Database.User,
		Password: cfg.Database.Password.Reveal(),
		SSLMode:  "disable",
	}, nil
}

// ---- Argument grammar ----

// parsedArgs holds validated option values. An option that was not given has no entry, which is how an omitted edit
// field differs from a field that was given an empty value.
type parsedArgs struct {
	operands []string
	values   map[string][]string
	flags    map[string]bool
}

// single returns the value of an option that was given, even when that value is empty.
func (p parsedArgs) single(name string) (string, bool) {
	v, ok := p.values[name]
	if !ok || len(v) == 0 {
		return "", false
	}
	return v[0], true
}

const grammarAction = "Run 'tlsbeacon help' to list the options of each command. Nothing was read, connected to or changed."

// parseArgs reads --name=value and --name value options and the operands. It rejects an unknown, repeated or
// malformed option without echoing the operator's text: only option names from the table are ever named.
func parseArgs(specs []optionSpec, operands int, args []string) (parsedArgs, *userError) {
	p := parsedArgs{values: map[string][]string{}, flags: map[string]bool{}}
	byName := make(map[string]optionSpec, len(specs))
	for _, s := range specs {
		byName[s.name] = s
	}
	for i := 0; i < len(args); i++ {
		a := args[i]
		if !strings.HasPrefix(a, "-") {
			p.operands = append(p.operands, a)
			continue
		}
		if !strings.HasPrefix(a, "--") {
			return parsedArgs{}, invalid("an option is not supported by this command", grammarAction)
		}
		name, val, hasVal := strings.Cut(a[2:], "=")
		spec, ok := byName[name]
		if !ok {
			return parsedArgs{}, invalid("an option is not supported by this command", grammarAction)
		}
		if !spec.value {
			if hasVal {
				return parsedArgs{}, invalid("option --"+spec.name+" takes no value", grammarAction)
			}
			if p.flags[spec.name] {
				return parsedArgs{}, invalid("option --"+spec.name+" was given more than once", grammarAction)
			}
			p.flags[spec.name] = true
			continue
		}
		if !hasVal {
			if i+1 >= len(args) || strings.HasPrefix(args[i+1], "--") {
				return parsedArgs{}, invalid("option --"+spec.name+" needs a value; write --"+spec.name+"=value when the value begins with --", grammarAction)
			}
			i++
			val = args[i]
		}
		if _, dup := p.values[spec.name]; dup && !spec.repeat {
			return parsedArgs{}, invalid("option --"+spec.name+" was given more than once", grammarAction)
		}
		p.values[spec.name] = append(p.values[spec.name], val)
	}
	switch {
	case operands == 0 && len(p.operands) > 0:
		return parsedArgs{}, invalid("this command takes no operands", grammarAction)
	case operands == 1 && len(p.operands) == 0:
		return parsedArgs{}, invalid("a registration ID operand is required", grammarAction)
	case operands == 1 && len(p.operands) > 1:
		return parsedArgs{}, invalid("only one registration ID may be given", grammarAction)
	}
	return p, nil
}

func requiredOption(p parsedArgs, name string) (string, *userError) {
	v, ok := p.single(name)
	if !ok {
		return "", invalid("option --"+name+" is required", grammarAction)
	}
	return v, nil
}

func parseBool(name, v string) (bool, *userError) {
	switch v {
	case "true":
		return true, nil
	case "false":
		return false, nil
	}
	return false, invalid("option --"+name+" must be true or false", grammarAction)
}

// optionalText returns a pointer to the option's value when it was given, and nil when it was omitted.
func optionalText(p parsedArgs, name string) *string {
	v, ok := p.single(name)
	if !ok {
		return nil
	}
	return &v
}

func optionalBool(p parsedArgs) (*bool, *userError) {
	v, ok := p.single("enabled")
	if !ok {
		return nil, nil
	}
	b, uerr := parseBool("enabled", v)
	if uerr != nil {
		return nil, uerr
	}
	return &b, nil
}

// createInput builds the creation input. Every required option must be present. An optional option that was not
// given is nil, so the creation default applies. A value that was given and is empty is passed on and refused by
// validation.
func createInput(p parsedArgs) (endpoint.CreateInput, *userError) {
	var in endpoint.CreateInput
	for _, f := range []struct {
		opt string
		dst *string
	}{
		{"label", &in.Label}, {"host", &in.ConnectionHost}, {"port", &in.Port},
		{"identity", &in.ExpectedIdentity}, {"trust-profile", &in.TrustProfile}, {"trust-version", &in.TrustVersion},
	} {
		v, uerr := requiredOption(p, f.opt)
		if uerr != nil {
			return endpoint.CreateInput{}, uerr
		}
		*f.dst = v
	}
	in.Interval = optionalText(p, "interval")
	in.Warning = optionalText(p, "warning")
	in.Critical = optionalText(p, "critical")
	enabled, uerr := optionalBool(p)
	if uerr != nil {
		return endpoint.CreateInput{}, uerr
	}
	in.Enabled = enabled
	return in, nil
}

// patchInput builds a partial edit. A field the operator did not give is nil and keeps its stored value.
func patchInput(p parsedArgs) (endpoint.PatchInput, *userError) {
	enabled, uerr := optionalBool(p)
	if uerr != nil {
		return endpoint.PatchInput{}, uerr
	}
	return endpoint.PatchInput{
		Label:            optionalText(p, "label"),
		ConnectionHost:   optionalText(p, "host"),
		Port:             optionalText(p, "port"),
		ExpectedIdentity: optionalText(p, "identity"),
		TrustProfile:     optionalText(p, "trust-profile"),
		TrustVersion:     optionalText(p, "trust-version"),
		Interval:         optionalText(p, "interval"),
		Enabled:          enabled,
		Warning:          optionalText(p, "warning"),
		Critical:         optionalText(p, "critical"),
	}, nil
}

// ---- Endpoint commands ----

func prepareEndpointAdd(p parsedArgs) (operation, *userError) {
	in, uerr := createInput(p)
	if uerr != nil {
		return nil, uerr
	}
	return func(ctx context.Context, reg *registry.Registry) result {
		m, err := reg.CreateEndpoint(ctx, in)
		if err != nil {
			return operationFailure("endpoint add", err)
		}
		return mutationResult("endpoint add", m)
	}, nil
}

func prepareEndpointEdit(p parsedArgs) (operation, *userError) {
	in, uerr := patchInput(p)
	if uerr != nil {
		return nil, uerr
	}
	id := p.operands[0]
	return func(ctx context.Context, reg *registry.Registry) result {
		m, err := reg.PatchEndpoint(ctx, id, in)
		if err != nil {
			return operationFailure("endpoint edit", err)
		}
		return mutationResult("endpoint edit", m)
	}, nil
}

func prepareEndpointSwitch(command string, p parsedArgs, enable bool) (operation, *userError) {
	id := p.operands[0]
	return func(ctx context.Context, reg *registry.Registry) result {
		var m registry.EndpointMutation
		var err error
		if enable {
			m, err = reg.EnableEndpoint(ctx, id)
		} else {
			m, err = reg.DisableEndpoint(ctx, id)
		}
		if err != nil {
			return operationFailure(command, err)
		}
		return mutationResult(command, m)
	}, nil
}

func prepareEndpointShow(p parsedArgs) (operation, *userError) {
	id := p.operands[0]
	return func(ctx context.Context, reg *registry.Registry) result {
		rec, err := reg.ShowEndpoint(ctx, id)
		if err != nil {
			return operationFailure("endpoint show", err)
		}
		return success("endpoint show", map[string]any{"endpoint": recordData(rec)}, "endpoint:\n"+recordHuman(rec, "  "))
	}, nil
}

func prepareEndpointList(parsedArgs) (operation, *userError) {
	return func(ctx context.Context, reg *registry.Registry) result {
		recs, err := reg.ListEndpoints(ctx)
		if err != nil {
			return operationFailure("endpoint list", err)
		}
		items := make([]any, 0, len(recs))
		var h strings.Builder
		h.WriteString("registrations: " + strconv.Itoa(len(recs)) + "\n")
		for _, rec := range recs {
			items = append(items, recordData(rec))
			h.WriteString("\n" + recordHuman(rec, "  "))
		}
		return success("endpoint list", map[string]any{"endpoints": items, "count": len(recs)}, h.String())
	}, nil
}

// ---- Trust commands ----

func validProfileID(id string) bool {
	n := utf8.RuneCountInString(id)
	return n >= 1 && n <= maxProfileIDChars && utf8.ValidString(id) && !strings.ContainsRune(id, 0) &&
		strings.TrimFunc(id, unicode.IsSpace) != ""
}

func profileOption(p parsedArgs) (string, *userError) {
	id, uerr := requiredOption(p, "profile")
	if uerr != nil {
		return "", uerr
	}
	if !validProfileID(id) {
		return "", invalid("option --profile must be 1 to 128 characters of valid text, not blank and without NUL",
			grammarAction)
	}
	return id, nil
}

func prepareTrustImport(p parsedArgs) (operation, *userError) {
	profile, uerr := profileOption(p)
	if uerr != nil {
		return nil, uerr
	}
	modeText, uerr := requiredOption(p, "mode")
	if uerr != nil {
		return nil, uerr
	}
	var mode trust.Mode
	switch modeText {
	case "system":
		mode = trust.ModeSystem
	case "custom":
		mode = trust.ModeCustom
	default:
		return nil, invalid("option --mode must be system or custom", grammarAction)
	}
	source, uerr := requiredOption(p, "source")
	if uerr != nil {
		return nil, uerr
	}
	return func(ctx context.Context, reg *registry.Registry) result {
		return importTrust(ctx, reg, "trust import", mode, profile, source)
	}, nil
}

// prepareTrustRefresh re-imports a profile from an explicit path in the mode the profile already holds. It selects
// nothing: a new version is never chosen by any endpoint here.
func prepareTrustRefresh(p parsedArgs) (operation, *userError) {
	profile, uerr := profileOption(p)
	if uerr != nil {
		return nil, uerr
	}
	source, uerr := requiredOption(p, "source")
	if uerr != nil {
		return nil, uerr
	}
	return func(ctx context.Context, reg *registry.Registry) result {
		versions, err := reg.ListTrustVersions(ctx, profile)
		if err != nil {
			return operationFailure("trust refresh", err)
		}
		if len(versions) == 0 {
			return failure("trust refresh", codeNotFound,
				"the trust profile has no versions, so there is nothing to refresh",
				"Run 'tlsbeacon trust import' to create the profile. Nothing was read from the source or changed.")
		}
		mode := trust.ModeCustom
		if versions[0].Mode == "system" {
			mode = trust.ModeSystem
		}
		return importTrust(ctx, reg, "trust refresh", mode, profile, source)
	}, nil
}

func importTrust(ctx context.Context, reg *registry.Registry, command string, mode trust.Mode, profile, source string) result {
	var snap trust.Snapshot
	var err error
	if mode == trust.ModeSystem {
		snap, err = trust.ImportSystem(profile, source)
	} else {
		snap, err = trust.ImportCustom(profile, source)
	}
	if err != nil {
		return operationFailure(command, err)
	}
	res, err := reg.ImportTrust(ctx, snap)
	if err != nil {
		return operationFailure(command, err)
	}
	state := "created"
	if res.Unchanged {
		state = "unchanged"
	}
	data := map[string]any{
		"result":            state,
		"trust_version":     trustVersionData(res.Version),
		"selection_changed": false,
	}
	human := "trust " + state + "\n" + trustVersionHuman(res.Version, "  ") +
		"  selection_changed: false (no endpoint selects a version because of this command)\n"
	return success(command, data, human)
}

func prepareTrustList(p parsedArgs) (operation, *userError) {
	profile, uerr := profileOption(p)
	if uerr != nil {
		return nil, uerr
	}
	return func(ctx context.Context, reg *registry.Registry) result {
		versions, err := reg.ListTrustVersions(ctx, profile)
		if err != nil {
			return operationFailure("trust list", err)
		}
		if len(versions) == 0 {
			return failure("trust list", codeNotFound,
				"the trust profile has no versions",
				"Run 'tlsbeacon trust import' to create the profile. Nothing was created or changed.")
		}
		items := make([]any, 0, len(versions))
		var h strings.Builder
		h.WriteString("trust profile: " + humanText(profile) + "\nversions: " + strconv.Itoa(len(versions)) + "\n")
		for _, v := range versions {
			items = append(items, trustVersionData(v))
			h.WriteString("\n" + trustVersionHuman(v, "  "))
		}
		return success("trust list", map[string]any{"profile_id": profile, "versions": items, "count": len(versions)}, h.String())
	}, nil
}

func trustVersionData(v registry.TrustVersion) map[string]any {
	return map[string]any{
		"profile_id":      v.ProfileID,
		"version":         v.Version,
		"mode":            v.Mode,
		"root_set_sha256": v.RootSetSHA256,
		"source_sha256":   v.SourceSHA256,
		"root_count":      len(v.Roots),
	}
}

func trustVersionHuman(v registry.TrustVersion, indent string) string {
	var b strings.Builder
	kv(&b, indent, "profile_id", humanText(v.ProfileID))
	kv(&b, indent, "version", humanText(v.Version))
	kv(&b, indent, "mode", v.Mode)
	kv(&b, indent, "root_set_sha256", v.RootSetSHA256)
	kv(&b, indent, "source_sha256", v.SourceSHA256)
	kv(&b, indent, "root_count", strconv.Itoa(len(v.Roots)))
	return b.String()
}

// ---- Policy commands ----

// classByName maps an acknowledgment name to its protected class. The public class is not acknowledgeable.
var classByName = map[string]policy.ClassSet{
	"private":     policy.ClassPrivate,
	"loopback":    policy.ClassLoopback,
	"link-local":  policy.ClassLinkLocal,
	"special-use": policy.ClassSpecialUse,
	"metadata":    policy.ClassMetadata,
}

// protectedClasses lists the protected class names in the canonical order of the policy package.
func protectedClasses() []string {
	all := policy.ClassPrivate | policy.ClassLoopback | policy.ClassLinkLocal | policy.ClassSpecialUse | policy.ClassMetadata
	return strings.Split(all.String(), ",")
}

const protectedClassSemantics = "An allow rule authorizes an address only if it acknowledges every protected class that the address belongs to. " +
	"Addresses outside every protected class need no acknowledgment but still need an allow rule. " +
	"A deny rule always wins. An address that no allow rule matches is denied. A policy with no rules denies every destination."

func preparePolicySet(p parsedArgs) (operation, *userError) {
	allow, deny, exts := p.values["allow"], p.values["deny"], p.values["metadata-extension"]
	denyAll := p.flags["deny-all"]
	switch {
	case denyAll && (len(allow) > 0 || len(deny) > 0 || len(exts) > 0):
		return nil, invalid("--deny-all cannot be combined with rules or metadata extensions", grammarAction)
	case !denyAll && len(allow) == 0 && len(deny) == 0 && len(exts) == 0:
		return nil, invalid("give at least one rule or metadata extension, or --deny-all to set a policy that denies every destination",
			"A bare 'policy set' is refused so that an omitted argument cannot replace the policy with deny-all. Nothing was changed.")
	}
	pol, uerr := buildPolicy(allow, deny, exts)
	if uerr != nil {
		return nil, uerr
	}
	return func(ctx context.Context, reg *registry.Registry) result {
		// The earlier state only decides the words "created" and "updated". A failed read must not block a
		// replacement, so it is ignored.
		_, had, readErr := reg.ActivePolicy(ctx)
		res, err := reg.ReplacePolicy(ctx, pol)
		if err != nil {
			return operationFailure("policy set", err)
		}
		state := "updated"
		switch {
		case res.Unchanged:
			state = "unchanged"
		case readErr == nil && !had:
			state = "created"
		}
		data := map[string]any{
			"result":                       state,
			"digest":                       res.Digest,
			"canonical_text":               pol.CanonicalText(),
			"classification_table_version": policy.ClassificationTableVersion,
		}
		human := "policy " + state + "\n  digest: " + res.Digest + "\n  classification_table_version: " +
			strconv.Itoa(policy.ClassificationTableVersion) + "\n  canonical_text:\n" + indentLines(pol.CanonicalText(), "    ")
		return success("policy set", data, human)
	}, nil
}

func buildPolicy(allow, deny, exts []string) (policy.Policy, *userError) {
	var rules []policy.Rule
	for i, spec := range allow {
		r, uerr := parseRule(policy.RuleAllow, "--allow", i+1, spec)
		if uerr != nil {
			return policy.Policy{}, uerr
		}
		rules = append(rules, r)
	}
	for i, spec := range deny {
		r, uerr := parseRule(policy.RuleDeny, "--deny", i+1, spec)
		if uerr != nil {
			return policy.Policy{}, uerr
		}
		rules = append(rules, r)
	}
	var prefixes []netip.Prefix
	for i, text := range exts {
		pfx, err := netip.ParsePrefix(text)
		if err != nil {
			return policy.Policy{}, invalid("--metadata-extension value "+strconv.Itoa(i+1)+" is not a CIDR prefix", grammarAction)
		}
		prefixes = append(prefixes, pfx)
	}
	pol, err := policy.NewPolicy(rules, prefixes)
	if err != nil {
		return policy.Policy{}, &userError{codePolicyConfiguration, "the policy was refused: " + boundedText(err.Error()),
			"Correct the rules and metadata extensions. The active policy was not changed."}
	}
	return pol, nil
}

// parseRule reads one rule: comma-separated key=value fields. A syntax problem is invalid_input and never echoes the
// text. A rule that parses but that the policy package refuses is policy_configuration_error.
func parseRule(kind policy.RuleKind, option string, n int, spec string) (policy.Rule, *userError) {
	where := option + " rule " + strconv.Itoa(n)
	bad := func(why string) (policy.Rule, *userError) {
		return policy.Rule{}, invalid(where+" is malformed: "+why, grammarAction)
	}
	var (
		prefix  netip.Prefix
		ports   []policy.PortRange
		acks    policy.ClassSet
		target  netip.Addr
		zone    string
		seen    = map[string]bool{}
		hasPort bool
	)
	for _, field := range strings.Split(spec, ",") {
		key, val, ok := strings.Cut(field, "=")
		if !ok {
			return bad("every field must be written key=value")
		}
		if seen[key] {
			return bad("a field was given more than once")
		}
		seen[key] = true
		switch key {
		case "cidr":
			pfx, err := netip.ParsePrefix(val)
			if err != nil {
				return bad("cidr is not a CIDR prefix")
			}
			prefix = pfx
		case "ports":
			rs, why := parsePortRanges(val)
			if why != "" {
				return bad(why)
			}
			ports, hasPort = rs, true
		case "acks":
			set, why := parseAcks(val)
			if why != "" {
				return bad(why)
			}
			acks = set
		case "target":
			a, err := netip.ParseAddr(val)
			if err != nil || a.Zone() != "" {
				return bad("target must be an IP address without a zone; give the zone in its own field")
			}
			target = a
		case "zone":
			zone = val
		default:
			return bad("a field name is not one of cidr, ports, acks, target, zone")
		}
	}
	if !seen["cidr"] || !hasPort {
		return bad("cidr and ports are required")
	}
	r, err := policy.NewRule(kind, prefix, ports, acks, target, zone)
	if err != nil {
		return policy.Rule{}, &userError{codePolicyConfiguration, where + " was refused: " + boundedText(err.Error()),
			"Correct the rule. The active policy was not changed."}
	}
	return r, nil
}

func parsePortRanges(v string) ([]policy.PortRange, string) {
	var out []policy.PortRange
	for _, part := range strings.Split(v, "+") {
		lo, hi, isRange := strings.Cut(part, "-")
		if !isRange {
			hi = lo
		}
		l, ok1 := decimalPort(lo)
		h, ok2 := decimalPort(hi)
		if !ok1 || !ok2 {
			return nil, "ports must be decimal numbers or lo-hi ranges, joined with +, without leading zeros"
		}
		out = append(out, policy.PortRange{Lo: l, Hi: h})
	}
	return out, ""
}

func decimalPort(s string) (uint16, bool) {
	if s == "" || (len(s) > 1 && s[0] == '0') {
		return 0, false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return 0, false
		}
	}
	n, err := strconv.ParseUint(s, 10, 16)
	if err != nil {
		return 0, false
	}
	return uint16(n), true
}

func parseAcks(v string) (policy.ClassSet, string) {
	var set policy.ClassSet
	for _, name := range strings.Split(v, "+") {
		class, ok := classByName[name]
		if !ok {
			return 0, "acks must name protected classes (private, loopback, link-local, special-use, metadata) joined with +"
		}
		set |= class
	}
	return set, ""
}

func preparePolicyShow(parsedArgs) (operation, *userError) {
	return func(ctx context.Context, reg *registry.Registry) result {
		rec, found, err := reg.ActivePolicy(ctx)
		if err != nil {
			return operationFailure("policy show", err)
		}
		data := map[string]any{
			"state":                        "absent",
			"digest":                       nil,
			"canonical_text":               nil,
			"classification_table_version": policy.ClassificationTableVersion,
			"protected_classes":            protectedClasses(),
			"protected_class_semantics":    protectedClassSemantics,
		}
		var h strings.Builder
		if found {
			data["state"] = "active"
			data["digest"] = rec.Digest
			data["canonical_text"] = rec.CanonicalText
			h.WriteString("policy: active\n  digest: " + rec.Digest + "\n  canonical_text:\n" + indentLines(rec.CanonicalText, "    "))
		} else {
			h.WriteString("policy: absent\n  No policy has been set. An absent policy is not an empty policy and is not allow-all.\n")
		}
		h.WriteString("  classification_table_version: " + strconv.Itoa(policy.ClassificationTableVersion) + "\n")
		h.WriteString("  protected_classes: " + strings.Join(protectedClasses(), ", ") + "\n")
		h.WriteString("  semantics: " + protectedClassSemantics + "\n")
		return success("policy show", data, h.String())
	}, nil
}

// ---- Results and rendering ----

func success(command string, data map[string]any, human string) result {
	return result{
		env: envelope{
			SchemaVersion: schemaVersion,
			Command:       command,
			Outcome:       outcomeSuccess,
			Data:          data,
		},
		exit:  exitSuccess,
		human: human,
	}
}

// fieldNames maps the endpoint package's change names to stable machine names.
var fieldNames = map[endpoint.Field]string{
	endpoint.FieldLabel:            "label",
	endpoint.FieldConnectionHost:   "connection_host",
	endpoint.FieldPort:             "port",
	endpoint.FieldExpectedIdentity: "expected_identity",
	endpoint.FieldTrustProfile:     "trust_profile",
	endpoint.FieldTrustVersion:     "trust_version",
	endpoint.FieldInterval:         "interval",
	endpoint.FieldEnabled:          "enabled",
	endpoint.FieldWarning:          "warning_threshold",
	endpoint.FieldCritical:         "critical_threshold",
}

func fieldName(f endpoint.Field) string {
	if n, ok := fieldNames[f]; ok {
		return n
	}
	return strings.ReplaceAll(string(f), " ", "_")
}

func mutationResult(command string, m registry.EndpointMutation) result {
	changed := make([]any, 0, len(m.ChangedFields))
	names := make([]string, 0, len(m.ChangedFields))
	for _, f := range m.ChangedFields {
		changed = append(changed, fieldName(f))
		names = append(names, fieldName(f))
	}
	data := map[string]any{
		"result":                      m.Result,
		"changed_fields":              changed,
		"monitoring_identity_changed": m.MonitoringIdentityChanged,
		"endpoint":                    recordData(m.Record),
	}
	var h strings.Builder
	h.WriteString("endpoint " + m.Result + "\n")
	h.WriteString("  changed_fields: " + listText(names) + "\n")
	h.WriteString("  monitoring_identity_changed: " + strconv.FormatBool(m.MonitoringIdentityChanged) + "\n")
	h.WriteString(recordHuman(m.Record, "  "))
	return success(command, data, h.String())
}

func kindText(k endpoint.Kind) string {
	switch k {
	case endpoint.KindDNSName:
		return "dns"
	case endpoint.KindIPv4:
		return "ipv4"
	case endpoint.KindIPv6:
		return "ipv6"
	}
	return "unknown"
}

func nsText(n endpoint.Nanoseconds) string { return strconv.FormatInt(int64(n), 10) }

func timeText(t time.Time) string { return t.UTC().Format(timeLayout) }

// recordData renders the complete effective record. Durations are exact decimal integer nanosecond strings.
// freshness is null with its reason: no inspection history is retained, so none is claimed.
func recordData(rec registry.EndpointRecord) map[string]any {
	ep := rec.Endpoint
	host, identity := ep.ConnectionHost(), ep.ExpectedIdentity()
	var zone any
	if host.Zone() != "" {
		zone = host.Zone()
	}
	return map[string]any{
		"registration_id":        rec.RegistrationID,
		"monitoring_id":          rec.MonitoringID,
		"configuration_revision": rec.Revision,
		"recorded_at":            timeText(rec.RecordedAt),
		"effective_configuration": map[string]any{
			"label": ep.Label(),
			"connection_host": map[string]any{
				"display":   host.Display(),
				"canonical": host.Canonical(),
				"kind":      kindText(host.Kind()),
				"zone":      zone,
			},
			"port": int(ep.Port()),
			"expected_identity": map[string]any{
				"display":   identity.Display(),
				"canonical": identity.Canonical(),
				"kind":      kindText(identity.Kind()),
			},
			"trust_profile_id": ep.TrustProfile(),
			"trust_version":    ep.TrustVersion(),
			"interval_ns":      nsText(ep.Interval()),
			"warning_ns":       nsText(ep.Warning()),
			"critical_ns":      nsText(ep.Critical()),
			"enabled":          ep.Enabled(),
		},
		"freshness":        nil,
		"freshness_reason": freshnessReason,
	}
}

// recordHuman carries the same facts as recordData. Operator-supplied and endpoint-supplied text is quoted, so
// control characters are escaped, and it is bounded.
func recordHuman(rec registry.EndpointRecord, indent string) string {
	ep := rec.Endpoint
	host, identity := ep.ConnectionHost(), ep.ExpectedIdentity()
	var b strings.Builder
	kv(&b, indent, "registration_id", humanText(rec.RegistrationID))
	kv(&b, indent, "monitoring_id", humanText(rec.MonitoringID))
	kv(&b, indent, "configuration_revision", strconv.Itoa(rec.Revision))
	kv(&b, indent, "recorded_at", timeText(rec.RecordedAt))
	kv(&b, indent, "label", humanText(ep.Label()))
	zone := "none"
	if host.Zone() != "" {
		zone = humanText(host.Zone())
	}
	kv(&b, indent, "connection_host", humanText(host.Display())+" canonical="+humanText(host.Canonical())+
		" kind="+kindText(host.Kind())+" zone="+zone)
	kv(&b, indent, "port", strconv.Itoa(int(ep.Port())))
	kv(&b, indent, "expected_identity", humanText(identity.Display())+" canonical="+humanText(identity.Canonical())+
		" kind="+kindText(identity.Kind()))
	kv(&b, indent, "trust_profile_id", humanText(ep.TrustProfile()))
	kv(&b, indent, "trust_version", humanText(ep.TrustVersion()))
	kv(&b, indent, "interval_ns", nsText(ep.Interval()))
	kv(&b, indent, "warning_ns", nsText(ep.Warning()))
	kv(&b, indent, "critical_ns", nsText(ep.Critical()))
	kv(&b, indent, "enabled", strconv.FormatBool(ep.Enabled()))
	kv(&b, indent, "freshness", "not available ("+freshnessReason+")")
	return b.String()
}

func kv(b *strings.Builder, indent, key, value string) {
	b.WriteString(indent + key + ": " + value + "\n")
}

func listText(items []string) string {
	if len(items) == 0 {
		return "none"
	}
	return strings.Join(items, ", ")
}

// indentLines prefixes every line of s. s ends with a newline or is empty.
func indentLines(s, indent string) string {
	var b strings.Builder
	for _, line := range strings.SplitAfter(s, "\n") {
		if line != "" {
			b.WriteString(indent + line)
		}
	}
	return b.String()
}

// humanText quotes operator-supplied or endpoint-supplied text so that control characters are escaped, and bounds it.
func humanText(s string) string {
	if len(s) > maxHumanTextBytes {
		cut := maxHumanTextBytes
		for cut > 0 && !utf8.RuneStart(s[cut]) {
			cut--
		}
		s = s[:cut] + "..."
	}
	return strconv.QuoteToGraphic(s)
}

// boundedText returns s with control and non-printable characters escaped and its length bounded. It is for text that
// is already a diagnostic sentence, where quotes would only add noise.
func boundedText(s string) string {
	var b strings.Builder
	for _, r := range s {
		if b.Len() >= maxHumanTextBytes {
			b.WriteString("...")
			break
		}
		if !unicode.IsPrint(r) && r != ' ' {
			q := strconv.QuoteToGraphic(string(r))
			b.WriteString(q[1 : len(q)-1])
			continue
		}
		b.WriteRune(r)
	}
	return b.String()
}

// ---- Error mapping ----

// stableOr returns code when it is a stable v1 code, and internal_error otherwise.
func stableOr(code string) string {
	for _, c := range stableErrorCodes {
		if c == code {
			return code
		}
	}
	return codeInternalError
}

func unexpected() *userError {
	return &userError{codeInternalError, "the operation failed in a way this build does not recognize",
		"No result was produced. This is a defect in the tool; report it. Read the configuration back before repeating any change."}
}

// mapStartupError maps a failure to load the configuration or to open the registry.
func mapStartupError(err error) *userError {
	var ce *config.Error
	var re *registry.Error
	switch {
	case errors.As(err, &ce):
		return &userError{stableOr(ce.Code), ce.Message, ce.Action}
	case errors.As(err, &re):
		switch re.Code {
		case registry.CodeConfiguration:
			return &userError{codeConfiguration,
				"the registry cannot be used: its connection settings are incomplete or unsupported, a PG environment variable is set, the registry is not initialized, or its format is not supported by this build",
				"Fix the connection settings, unset any PG environment variable, and ask the setup administrator to initialize the registry. This command never initializes it. Nothing was changed."}
		case registry.CodeStorage:
			return &userError{codeStorage,
				"could not connect to the registry or read its format marker",
				"Check that the database is running and reachable with the configured host, port, name and user. Nothing was changed."}
		}
	}
	return unexpected()
}

// operationFailure maps a failure of a registry or trust operation to an execution-failure response.
func operationFailure(command string, err error) result {
	return mapOperationError(command, err).result(command)
}

// mapOperationError maps every error that a command operation can return. An error that is not recognized becomes
// internal_error. It never copies raw driver text into a message.
func mapOperationError(command string, err error) *userError {
	var te *trust.Error
	var re *registry.Error
	switch {
	case errors.As(err, &te):
		return fromTrustError(te)
	case errors.As(err, &re):
		return fromRegistryError(command, re)
	}
	return unexpected()
}

func fromTrustError(e *trust.Error) *userError {
	text := boundedText(e.Error())
	switch e.Reason {
	case trust.ReasonInvalidProfileID, trust.ReasonInvalidPath:
		return &userError{codeInvalidInput, text, "Correct the profile ID or pass an absolute, clean path. Nothing was written."}
	case trust.ReasonOwnership, trust.ReasonWritableByOthers, trust.ReasonUnsafeMode, trust.ReasonSymbolicLink, trust.ReasonUnreadable:
		return &userError{codePermission, text,
			"Use a bundle that the current user can read and that is not writable by group or others, with no symbolic link on its path. Nothing was written. No other roots were substituted."}
	default:
		return &userError{codeTrustConfiguration, text,
			"Correct the bundle. Nothing was written. No other roots were substituted and no system roots were used."}
	}
}

func fromRegistryError(command string, e *registry.Error) *userError {
	write := writeCommands[command]
	switch e.Code {
	case registry.CodeInvalidInput:
		var ee *endpoint.Error
		if errors.As(e, &ee) {
			return &userError{codeInvalidInput, "an input value was rejected: " + boundedText(ee.Error()),
				"Correct the value and retry. Nothing was written."}
		}
		return &userError{codeInvalidInput, "an input value was rejected", "Correct the value and retry. Nothing was written."}
	case registry.CodeNotFound:
		return &userError{codeNotFound, "no registration with that ID exists",
			"Run 'tlsbeacon endpoint list' to see the registrations. Nothing was created or changed."}
	case registry.CodeConfiguration:
		switch {
		case strings.HasPrefix(command, "trust"):
			return &userError{codeTrustConfiguration,
				"the registry refused the trust material: the profile already holds roots from the other source mode, or the material cannot be stored",
				"Use the profile's own mode, or a new profile ID. Nothing was written."}
		case command == "policy set":
			return &userError{codePolicyConfiguration, "the registry could not accept the policy as given",
				"Check the rules and retry. The active policy was not changed."}
		case strings.HasPrefix(command, "endpoint") && write:
			return &userError{codeConfiguration,
				"the selected trust profile or version does not exist or does not verify",
				"Run 'tlsbeacon trust list --profile <id>' to see the stored versions. Nothing was written."}
		}
		return &userError{codeConfiguration, "the registry configuration cannot be used for this request",
			"Check the registry configuration. Nothing was changed."}
	case registry.CodeStorage:
		if write {
			return &userError{codeStorage, "the registry could not complete the change, and the change was not committed",
				"Check that the database is reachable and healthy, then read the configuration back before repeating the change."}
		}
		return &userError{codeStorage, "the registry could not be read, or a stored record failed verification",
			"Check that the database is reachable and healthy. Nothing was changed."}
	case registry.CodeCommitOutcomeUnknown:
		return &userError{codeCommitOutcomeUnknown,
			"the connection failed before the registry confirmed the commit, so the change may or may not have been stored",
			"Read the configuration back before doing anything else: 'endpoint list' or 'endpoint show', 'trust list' or 'policy show'. Do not repeat a creation blindly, and do not assume the change was rolled back."}
	}
	return unexpected()
}
