//go:build integration

package cli

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/merizrizal/tlsbeacon/internal/registry"
	"github.com/merizrizal/tlsbeacon/internal/trust"
	"github.com/merizrizal/tlsbeacon/tests/integration"
)

// The fixture is started once for this package, and the real command is built twice: with the integration tag, which
// can select an installation from a harness-provided file, and without it, as production is built. If either step
// fails the run fails. Nothing here skips a required case.
var (
	fixture        *integration.Fixture
	scratchDir     string
	integrationBin string
	productionBin  string
	baseConfig     string
)

const harnessEnv = "TLSBEACON_TEST_CONFIG"

func TestMain(m *testing.M) { os.Exit(runMain(m)) }

func runMain(m *testing.M) (code int) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	f, err := integration.Start(ctx)
	if err != nil {
		fmt.Fprintf(os.Stderr, "FAIL: PostgreSQL fixture did not start: %v\n", err)
		return 1
	}
	fixture = f
	defer func() {
		if err := f.Stop(); err != nil {
			fmt.Fprintf(os.Stderr, "FAIL: fixture teardown: %v\n", err)
			code = 1
		}
	}()

	scratchDir, err = os.MkdirTemp("", "tlsbeacon-cli-")
	if err != nil {
		fmt.Fprintf(os.Stderr, "FAIL: scratch directory: %v\n", err)
		return 1
	}
	defer os.RemoveAll(scratchDir)
	if err := os.Chmod(scratchDir, 0o700); err != nil {
		fmt.Fprintf(os.Stderr, "FAIL: scratch directory mode: %v\n", err)
		return 1
	}

	integrationBin = filepath.Join(scratchDir, "tlsbeacon-integration")
	productionBin = filepath.Join(scratchDir, "tlsbeacon")
	for _, b := range []struct {
		out  string
		args []string
	}{
		{integrationBin, []string{"build", "-tags", "integration", "-o", integrationBin, "github.com/merizrizal/tlsbeacon/cmd/tlsbeacon"}},
		{productionBin, []string{"build", "-o", productionBin, "github.com/merizrizal/tlsbeacon/cmd/tlsbeacon"}},
	} {
		if out, err := exec.Command("go", b.args...).CombinedOutput(); err != nil {
			fmt.Fprintf(os.Stderr, "FAIL: building %s: %v\n%s\n", b.out, err, out)
			return 1
		}
	}

	if err := registry.Init(ctx, settingsFor(integration.SetupRole, integration.Database), integration.SetupRole, integration.AppRole); err != nil {
		fmt.Fprintf(os.Stderr, "FAIL: registry setup: %v\n", err)
		return 1
	}
	baseConfig, err = writeConfig(scratchDir, configJSON(int(f.Port()), integration.Database, integration.AppRole, f.Password(integration.AppRole)), 0o600)
	if err != nil {
		fmt.Fprintf(os.Stderr, "FAIL: configuration file: %v\n", err)
		return 1
	}
	return m.Run()
}

func settingsFor(role, database string) registry.Settings {
	return registry.Settings{
		Host: fixture.Host(), Port: fixture.Port(), Database: database, User: role,
		Password: fixture.Password(role), SSLMode: "disable",
	}
}

func configJSON(port int, database, user, password string) string {
	db := map[string]any{"host": "127.0.0.1", "port": port, "name": database, "user": user}
	if password != "" {
		db["password"] = password
	}
	b, _ := json.Marshal(map[string]any{"schema_version": 1, "database": db})
	return string(b)
}

// writeConfig writes a file in a new owner-only directory under dir and sets its mode exactly.
func writeConfig(dir, body string, mode os.FileMode) (string, error) {
	sub, err := os.MkdirTemp(dir, "cfg-")
	if err != nil {
		return "", err
	}
	if err := os.Chmod(sub, 0o700); err != nil {
		return "", err
	}
	path := filepath.Join(sub, "config.json")
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		return "", err
	}
	return path, os.Chmod(path, mode)
}

// ---- Subprocess helpers ----

type proc struct {
	stdout, stderr string
	exit           int
}

// baseEnv is the whole environment of a subprocess: no PG variable, no inherited secret, one selected installation.
func baseEnv(extra ...string) []string {
	return append([]string{"PATH=/usr/bin:/bin", harnessEnv + "=" + baseConfig}, extra...)
}

// execRaw runs the real command and reports how it ended. It never touches a test handle, so a goroutine can use it.
func execRaw(bin string, env []string, args ...string) (proc, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, bin, args...)
	cmd.Env = env
	var so, se bytes.Buffer
	cmd.Stdout, cmd.Stderr = &so, &se
	return classify(cmd.Run(), so.String(), se.String())
}

// classify turns the end of a process into an exit status. A process killed by a signal is an error, not an exit.
func classify(err error, stdout, stderr string) (proc, error) {
	var ee *exec.ExitError
	switch {
	case err == nil:
		return proc{stdout, stderr, 0}, nil
	case errors.As(err, &ee) && ee.ExitCode() >= 0:
		return proc{stdout, stderr, ee.ExitCode()}, nil
	}
	return proc{stdout, stderr, -1}, fmt.Errorf("the command did not exit normally: %w (stderr %q)", err, stderr)
}

func exec1(t *testing.T, bin string, env []string, args ...string) proc {
	t.Helper()
	p, err := execRaw(bin, env, args...)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func integrationRun(t *testing.T, args ...string) proc {
	t.Helper()
	return exec1(t, integrationBin, baseEnv(), args...)
}

// jsonRun runs a command with --json against the selected installation and strictly decodes its one envelope.
func jsonRun(t *testing.T, args ...string) (decoded, proc) {
	t.Helper()
	p := integrationRun(t, append(slices.Clone(args), "--json")...)
	return decodeEnvelope(t, p.stdout), p
}

// ok runs a command that must succeed and checks the channel: one envelope, empty stderr, exit 0.
func ok(t *testing.T, args ...string) decoded {
	t.Helper()
	d, p := jsonRun(t, args...)
	command := strings.Join(commandWords(args), " ")
	if p.exit != 0 || p.stderr != "" || d.Outcome != "success" || d.SchemaVersion != "tlsbeacon.cli.v1" ||
		d.Command != command || d.DataIsNull || !d.ErrorIsNull {
		t.Fatalf("%v: exit=%d stderr=%q envelope=%+v, want one success envelope for %q", args, p.exit, p.stderr, d, command)
	}
	return d
}

// fails runs a command that must fail with the given code: one envelope with null data, empty stderr, exit 2.
func fails(t *testing.T, code string, args ...string) decoded {
	t.Helper()
	d, p := jsonRun(t, args...)
	if p.exit != 2 || p.stderr != "" || d.Outcome != "execution_failed" || !d.DataIsNull || d.ErrorIsNull || d.Error["code"] != code {
		t.Fatalf("%v: exit=%d stderr=%q envelope=%+v, want execution_failed %s", args, p.exit, p.stderr, d, code)
	}
	if d.Error["message"] == "" || d.Error["action"] == "" {
		t.Fatalf("%v: the failure has no message or action: %+v", args, d)
	}
	return d
}

func commandWords(args []string) []string {
	var words []string
	for _, a := range args {
		if strings.HasPrefix(a, "-") || len(words) == 2 || (len(words) == 1 && words[0] == "inspect") {
			break
		}
		words = append(words, a)
	}
	return words
}

func obj(t *testing.T, m map[string]any, key string) map[string]any {
	t.Helper()
	v, ok := m[key].(map[string]any)
	if !ok {
		t.Fatalf("%q is not an object in %v", key, m)
	}
	return v
}

func str(t *testing.T, m map[string]any, key string) string {
	t.Helper()
	v, ok := m[key].(string)
	if !ok {
		t.Fatalf("%q is not a string in %v", key, m)
	}
	return v
}

// ---- Database helpers ----

func superConn(t *testing.T) *pgx.Conn {
	t.Helper()
	c, err := fixture.Dial(context.Background(), integration.SuperUser, integration.Database)
	must(t, err)
	t.Cleanup(func() { _ = c.Close(context.Background()) })
	return c
}

func scalar(t *testing.T, sql string, args ...any) string {
	t.Helper()
	c, err := fixture.Dial(context.Background(), integration.SuperUser, integration.Database)
	must(t, err)
	defer func() { _ = c.Close(context.Background()) }()
	var s string
	must(t, c.QueryRow(context.Background(), sql, args...).Scan(&s))
	return s
}

func endpointRows(t *testing.T) int {
	t.Helper()
	n, err := strconv.Atoi(scalar(t, "SELECT count(*)::text FROM tlsbeacon.endpoint_configurations"))
	must(t, err)
	return n
}

func trustVersionRows(t *testing.T, profile string) int {
	t.Helper()
	n, err := strconv.Atoi(scalar(t, "SELECT count(*)::text FROM tlsbeacon.trust_versions WHERE profile_id = $1", profile))
	must(t, err)
	return n
}

func policyRevisionRows(t *testing.T) int {
	t.Helper()
	n, err := strconv.Atoi(scalar(t, "SELECT count(*)::text FROM tlsbeacon.policy_revisions"))
	must(t, err)
	return n
}

// ---- Trust material helpers ----

func newCA(t *testing.T, isCA bool) []byte {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	must(t, err)
	serial, err := rand.Int(rand.Reader, big.NewInt(1<<62))
	must(t, err)
	tmpl := &x509.Certificate{
		SerialNumber: serial, Subject: pkix.Name{CommonName: "cli test CA"},
		IsCA: isCA, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	must(t, err)
	return der
}

func pemOf(ders ...[]byte) []byte {
	var out []byte
	for _, der := range ders {
		out = append(out, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})...)
	}
	return out
}

// bundle writes data to a new owner-only directory, mode 0600 (os.MkdirTemp, because t.TempDir inherits the umask).
func bundle(t *testing.T, data []byte) string {
	t.Helper()
	dir, err := os.MkdirTemp(scratchDir, "bundle-")
	must(t, err)
	must(t, os.Chmod(dir, 0o700))
	path := filepath.Join(dir, "bundle.pem")
	must(t, os.WriteFile(path, data, 0o600))
	must(t, os.Chmod(path, 0o600))
	return path
}

// expectedRootDigest computes the root-set digest independently: sorted, deduplicated DER.
func expectedRootDigest(ders ...[]byte) string {
	sorted := slices.Clone(ders)
	slices.SortFunc(sorted, bytes.Compare)
	sorted = slices.CompactFunc(sorted, bytes.Equal)
	d := trust.RootSetDigestOf(sorted)
	return hex.EncodeToString(d[:])
}

func unique(prefix string) string {
	b := make([]byte, 6)
	_, _ = rand.Read(b)
	return prefix + "-" + hex.EncodeToString(b)
}

func importProfile(t *testing.T, mode string, ders ...[]byte) (profile string, path string) {
	t.Helper()
	profile = unique("profile")
	path = bundle(t, pemOf(ders...))
	ok(t, "trust", "import", "--profile", profile, "--mode", mode, "--source", path)
	return profile, path
}

// addWith builds endpoint add arguments in the --name=value form, so an empty value or one beginning with dashes is
// written exactly as given.
func addWith(label, host, port, identity, profile, version string, extra ...string) []string {
	return append([]string{"endpoint", "add", "--label=" + label, "--host=" + host, "--port=" + port,
		"--identity=" + identity, "--trust-profile=" + profile, "--trust-version=" + version}, extra...)
}

func addArgs(profile, version, label string, extra ...string) []string {
	return addWith(label, "example.test", "443", "example.test", profile, version, extra...)
}

func recordOf(t *testing.T, d decoded) map[string]any { return obj(t, d.Data, "endpoint") }

func configOf(t *testing.T, rec map[string]any) map[string]any {
	return obj(t, rec, "effective_configuration")
}

// ---- C1: surface and channels ----

func TestEveryRegistryCommandWritesOneEnvelope(t *testing.T) {
	ders := [][]byte{newCA(t, true)}
	profile := unique("surface")
	path := bundle(t, pemOf(ders...))
	other := bundle(t, pemOf(newCA(t, true)))

	covered := map[string]bool{}
	step := func(d decoded) { covered[d.Command] = true }

	step(ok(t, "trust", "import", "--profile", profile, "--mode", "custom", "--source", path))
	step(ok(t, "trust", "refresh", "--profile", profile, "--source", other))
	step(ok(t, "trust", "list", "--profile", profile))
	step(ok(t, "policy", "set", "--allow", "cidr=10.0.0.0/8,ports=443,acks=private"))
	step(ok(t, "policy", "show"))
	added := ok(t, addArgs(profile, "1", "surface")...)
	step(added)
	id := str(t, recordOf(t, added), "registration_id")
	step(ok(t, "endpoint", "list"))
	step(ok(t, "endpoint", "show", id))
	step(ok(t, "endpoint", "edit", id, "--label", "surface edited"))
	step(ok(t, "endpoint", "disable", id))
	step(ok(t, "endpoint", "enable", id))

	for _, name := range registryCommands() {
		if !covered[name] {
			t.Errorf("no envelope was checked for %q", name)
		}
	}
}

// ---- C2: startup and storage errors ----

func TestStartupAndStorageErrors(t *testing.T) {
	const wrongPassword = "wrong-password-canary-7731"
	valid := configJSON(int(fixture.Port()), integration.Database, integration.AppRole, fixture.Password(integration.AppRole))
	mk := func(body string, mode os.FileMode) string {
		path, err := writeConfig(scratchDir, body, mode)
		must(t, err)
		return path
	}
	symlinkTo := func(target string) string {
		sub, err := os.MkdirTemp(scratchDir, "link-")
		must(t, err)
		must(t, os.Chmod(sub, 0o700))
		link := filepath.Join(sub, "config.json")
		must(t, os.Symlink(target, link))
		return link
	}
	dirLink := func() string {
		sub, err := os.MkdirTemp(scratchDir, "dirlink-")
		must(t, err)
		must(t, os.Chmod(sub, 0o700))
		real := filepath.Dir(baseConfig)
		must(t, os.Symlink(real, filepath.Join(sub, "real")))
		return filepath.Join(sub, "real", "config.json")
	}
	groupWritable := func() string {
		path := mk(valid, 0o600)
		must(t, os.Chmod(filepath.Dir(path), 0o770))
		t.Cleanup(func() { _ = os.Chmod(filepath.Dir(path), 0o700) })
		return path
	}
	unreadable := func() string {
		if os.Geteuid() == 0 {
			t.Fatal("this case needs a non-root user: a root-owned run can read a mode 0200 file")
		}
		return mk(valid, 0o200)
	}

	cases := []struct {
		name string
		env  []string
		code string
		text string
	}{
		{"no installation selected", []string{"PATH=/usr/bin:/bin"}, "configuration_error", "no installation is selected"},
		{"configuration file is absent", baseEnvWith(filepath.Join(scratchDir, "absent", "config.json")), "configuration_error", "does not exist"},
		{"relative configuration path", baseEnvWith("config.json"), "invalid_input", "absolute"},
		{"file mode 0644", baseEnvWith(mk(valid, 0o644)), "permission_error", "accessible to group or others"},
		{"file mode 0000 style (unreadable)", baseEnvWith(unreadable()), "permission_error", "cannot be opened"},
		{"symbolic link to a valid file", baseEnvWith(symlinkTo(baseConfig)), "permission_error", "symbolic link"},
		{"symbolic link in a parent directory", baseEnvWith(dirLink()), "permission_error", "symbolic link"},
		{"group-writable parent directory", baseEnvWith(groupWritable()), "permission_error", "writable by group or others"},
		{"malformed JSON", baseEnvWith(mk(`{"schema_version":`, 0o600)), "configuration_error", "incomplete"},
		{"unknown field", baseEnvWith(mk(`{"schema_version":1,"database":{"host":"h","port":1,"name":"n","user":"u"},"extra":1}`, 0o600)), "configuration_error", "not allowed"},
		{"missing password", baseEnvWith(mk(configJSON(int(fixture.Port()), integration.Database, integration.AppRole, ""), 0o600)), "configuration_error", "database.password"},
		{"wrong password", baseEnvWith(mk(configJSON(int(fixture.Port()), integration.Database, integration.AppRole, wrongPassword), 0o600)), "storage_error", "could not connect"},
		{"unreachable database", baseEnvWith(mk(configJSON(closedPort(t), integration.Database, integration.AppRole, fixture.Password(integration.AppRole)), 0o600)), "storage_error", "could not connect"},
		{"database without the registry marker", baseEnvWith(mk(configJSON(int(fixture.Port()), integration.NegDatabase, integration.AppRole, fixture.Password(integration.AppRole)), 0o600)), "configuration_error", "not initialized"},
		{"PG environment variable set", append(baseEnv(), "PGHOST=elsewhere.invalid"), "configuration_error", "PG environment variable"},
	}
	secrets := []string{fixture.Password(integration.AppRole), fixture.Password(integration.SetupRole), fixture.Password(integration.SuperUser), wrongPassword}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			before := endpointRows(t)
			for _, jsonMode := range []bool{true, false} {
				args := []string{"endpoint", "list"}
				if jsonMode {
					args = append(args, "--json")
				}
				p := exec1(t, integrationBin, tc.env, args...)
				for _, out := range []string{p.stdout, p.stderr} {
					for _, secret := range secrets {
						if strings.Contains(out, secret) {
							t.Fatalf("a database password reached the output: %q", out)
						}
					}
					if strings.Contains(out, "elsewhere.invalid") {
						t.Fatalf("a connection default reached the output: %q", out)
					}
				}
				if p.exit != 2 {
					t.Fatalf("exit = %d, want 2 (stdout %q stderr %q)", p.exit, p.stdout, p.stderr)
				}
				message := p.stderr
				if jsonMode {
					d := decodeEnvelope(t, p.stdout)
					if p.stderr != "" || d.Outcome != "execution_failed" || !d.DataIsNull || d.Error["code"] != tc.code {
						t.Fatalf("envelope = %+v stderr = %q, want execution_failed %s", d, p.stderr, tc.code)
					}
					message = d.Error["message"]
				} else if p.stdout != "" || !strings.Contains(p.stderr, "["+tc.code+"]") {
					t.Fatalf("stdout=%q stderr=%q, want a [%s] diagnostic on stderr only", p.stdout, p.stderr, tc.code)
				}
				if !strings.Contains(message, tc.text) {
					t.Errorf("message %q lacks %q", message, tc.text)
				}
			}
			if after := endpointRows(t); after != before {
				t.Fatalf("a failed startup changed the registry: %d rows, was %d", after, before)
			}
		})
	}
}

func baseEnvWith(configPath string) []string {
	return []string{"PATH=/usr/bin:/bin", harnessEnv + "=" + configPath}
}

// ---- C3: trust ----

func TestTrustImportRefreshAndList(t *testing.T) {
	a, b, c := newCA(t, true), newCA(t, true), newCA(t, true)
	profile := unique("trust")
	path := bundle(t, pemOf(a, b))
	raw, err := os.ReadFile(path)
	must(t, err)
	sourceDigest := sha256.Sum256(raw)
	endpointsBefore := endpointRows(t)

	// Custom import creates version 1 with the exact identity of the roots.
	d := ok(t, "trust", "import", "--profile", profile, "--mode", "custom", "--source", path)
	if d.Data["result"] != "created" || d.Data["selection_changed"] != false {
		t.Fatalf("import data = %v", d.Data)
	}
	v := obj(t, d.Data, "trust_version")
	if v["profile_id"] != profile || v["version"] != "1" || v["mode"] != "custom" ||
		v["root_set_sha256"] != expectedRootDigest(a, b) || v["source_sha256"] != hex.EncodeToString(sourceDigest[:]) || v["root_count"] != float64(2) {
		t.Fatalf("trust_version = %v", v)
	}

	// Identical canonical roots, reordered and duplicated, from a new file: unchanged, the same version, nothing written.
	again := bundle(t, pemOf(b, a, b))
	d = ok(t, "trust", "refresh", "--profile", profile, "--source", again)
	if d.Data["result"] != "unchanged" || obj(t, d.Data, "trust_version")["version"] != "1" {
		t.Fatalf("identical refresh = %v", d.Data)
	}
	if n := trustVersionRows(t, profile); n != 1 {
		t.Fatalf("identical refresh wrote a version: %d rows", n)
	}

	// Different roots: refresh creates version 2 and selects it for no endpoint. The same path overwritten also works.
	must(t, os.WriteFile(path, pemOf(c), 0o600))
	d = ok(t, "trust", "refresh", "--profile", profile, "--source", path)
	v = obj(t, d.Data, "trust_version")
	if d.Data["result"] != "created" || v["version"] != "2" || v["root_set_sha256"] != expectedRootDigest(c) || v["mode"] != "custom" {
		t.Fatalf("changed refresh = %v", d.Data)
	}
	if endpointRows(t) != endpointsBefore {
		t.Fatal("a trust refresh changed endpoint rows")
	}
	if n := scalar(t, "SELECT count(*)::text FROM tlsbeacon.endpoint_configurations WHERE trust_profile_id = $1", profile); n != "0" {
		t.Fatalf("%s endpoint rows select the refreshed profile", n)
	}

	// List shows both versions in numeric order.
	d = ok(t, "trust", "list", "--profile", profile)
	versions := d.Data["versions"].([]any)
	if d.Data["profile_id"] != profile || d.Data["count"] != float64(2) || len(versions) != 2 ||
		versions[0].(map[string]any)["version"] != "1" || versions[1].(map[string]any)["version"] != "2" ||
		versions[0].(map[string]any)["root_set_sha256"] != expectedRootDigest(a, b) {
		t.Fatalf("list = %v", d.Data)
	}

	// A profile holds one source mode: an import in the other mode is refused and writes nothing.
	d = fails(t, "trust_configuration_error", "trust", "import", "--profile", profile, "--mode", "system", "--source", bundle(t, pemOf(newCA(t, true))))
	if n := trustVersionRows(t, profile); n != 2 {
		t.Fatalf("a refused import changed the versions: %d rows", n)
	}

	// System mode is stored as system, and refresh re-imports in the profile's own mode.
	sysProfile := unique("system")
	sysPath := bundle(t, pemOf(a))
	d = ok(t, "trust", "import", "--profile", sysProfile, "--mode", "system", "--source", sysPath)
	if obj(t, d.Data, "trust_version")["mode"] != "system" {
		t.Fatalf("system import = %v", d.Data)
	}
	d = ok(t, "trust", "refresh", "--profile", sysProfile, "--source", bundle(t, pemOf(a, b)))
	if v := obj(t, d.Data, "trust_version"); v["mode"] != "system" || v["version"] != "2" {
		t.Fatalf("system refresh = %v", d.Data)
	}

	// Unknown profiles are not_found and nothing is created.
	missing := unique("absent")
	fails(t, "not_found", "trust", "list", "--profile", missing)
	fails(t, "not_found", "trust", "refresh", "--profile", missing, "--source", bundle(t, pemOf(a)))
	if n := trustVersionRows(t, missing); n != 0 {
		t.Fatalf("a refresh of an unknown profile created %d versions", n)
	}
}

func TestTrustFailuresGiveStableReasonsAndWriteNothing(t *testing.T) {
	nonCA := newCA(t, false)
	keyBlock := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: []byte("0123456789abcdef0123456789abcdef")})
	cases := []struct {
		name string
		data []byte
		mode os.FileMode
		code string
	}{
		{"private key", append(pemOf(newCA(t, true)), keyBlock...), 0o600, "trust_configuration_error"},
		{"empty file", nil, 0o600, "trust_configuration_error"},
		{"non-CA certificate", pemOf(nonCA), 0o600, "trust_configuration_error"},
		{"malformed PEM", []byte("-----BEGIN CERTIFICATE-----\nnot base64 !!\n-----END CERTIFICATE-----\n"), 0o600, "trust_configuration_error"},
		{"text outside PEM", append([]byte("note\n"), pemOf(newCA(t, true))...), 0o600, "trust_configuration_error"},
		{"writable by others", pemOf(newCA(t, true)), 0o666, "permission_error"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			profile := unique("bad")
			path := bundle(t, tc.data)
			must(t, os.Chmod(path, tc.mode))
			d := fails(t, tc.code, "trust", "import", "--profile", profile, "--mode", "custom", "--source", path)
			if !strings.Contains(d.Error["action"], "Nothing was written") {
				t.Errorf("the action must say that nothing was written: %q", d.Error["action"])
			}
			if n := trustVersionRows(t, profile); n != 0 {
				t.Fatalf("a refused import wrote %d versions", n)
			}
			fails(t, "not_found", "trust", "list", "--profile", profile)
		})
	}

	t.Run("relative path", func(t *testing.T) {
		fails(t, "invalid_input", "trust", "import", "--profile", unique("rel"), "--mode", "custom", "--source", "bundle.pem")
	})
	t.Run("missing file", func(t *testing.T) {
		fails(t, "trust_configuration_error", "trust", "import", "--profile", unique("gone"), "--mode", "custom", "--source", filepath.Join(scratchDir, "no-such", "bundle.pem"))
	})
	t.Run("symbolic link source", func(t *testing.T) {
		real := bundle(t, pemOf(newCA(t, true)))
		link := filepath.Join(filepath.Dir(real), "link.pem")
		must(t, os.Symlink(real, link))
		fails(t, "permission_error", "trust", "import", "--profile", unique("sym"), "--mode", "custom", "--source", link)
	})
	t.Run("no roots are substituted", func(t *testing.T) {
		d := fails(t, "trust_configuration_error", "trust", "import", "--profile", unique("none"), "--mode", "custom", "--source", bundle(t, nil))
		if !strings.Contains(d.Error["action"], "No other roots were substituted") {
			t.Errorf("action = %q", d.Error["action"])
		}
	})
}

// ---- C4: policy ----

func TestPolicySetShowAndReplace(t *testing.T) {
	// The runtime role cannot delete the pointer, so the setup is done by the fixture superuser: this test then holds
	// whatever order the other tests ran in.
	_, err := superConn(t).Exec(context.Background(), "DELETE FROM tlsbeacon.policy_active")
	must(t, err)

	// Absent policy: success that states there is none, never allow-all or an empty valid policy.
	d := ok(t, "policy", "show")
	if d.Data["state"] != "absent" || d.Data["digest"] != nil || d.Data["canonical_text"] != nil ||
		d.Data["classification_table_version"] != float64(1) {
		t.Fatalf("absent policy = %v", d.Data)
	}
	classes := toStrings(d.Data["protected_classes"].([]any))
	if !slices.Equal(classes, []string{"link-local", "loopback", "metadata", "private", "special-use"}) ||
		!strings.Contains(str(t, d.Data, "protected_class_semantics"), "denied") {
		t.Fatalf("protected class semantics = %v", d.Data)
	}
	human := integrationRun(t, "policy", "show")
	if human.exit != 0 || human.stderr != "" || !strings.Contains(human.stdout, "policy: absent") ||
		!strings.Contains(human.stdout, "not allow-all") || strings.Contains(human.stdout, "digest: ") {
		t.Fatalf("human absent policy: %+v", human)
	}

	// A valid rule set is created, and show returns its exact identity.
	revisionsBefore := policyRevisionRows(t)
	rules := []string{"policy", "set", "--allow", "cidr=10.0.0.0/8,ports=443+8443-8450,acks=private", "--allow", "cidr=8.8.8.0/24,ports=443",
		"--deny", "cidr=10.1.0.0/16,ports=1-65535", "--metadata-extension", "10.9.9.0/24"}
	d = ok(t, rules...)
	digest := str(t, d.Data, "digest")
	text := str(t, d.Data, "canonical_text")
	sum := sha256.Sum256([]byte(text))
	if d.Data["result"] != "created" || digest != hex.EncodeToString(sum[:]) || d.Data["classification_table_version"] != float64(1) {
		t.Fatalf("set = %v", d.Data)
	}
	for _, want := range []string{"rule kind=allow prefix=10.0.0.0/8 ports=443-443,8443-8450 acks=private", "rule kind=deny prefix=10.1.0.0/16",
		"metadata-extension prefix=10.9.9.0/24"} {
		if !strings.Contains(text, want) {
			t.Errorf("canonical text lacks %q:\n%s", want, text)
		}
	}
	if policyRevisionRows(t) != revisionsBefore+1 {
		t.Fatal("a new policy did not add exactly one revision")
	}
	shown := ok(t, "policy", "show")
	if shown.Data["state"] != "active" || shown.Data["digest"] != digest || shown.Data["canonical_text"] != text {
		t.Fatalf("show after set = %v", shown.Data)
	}
	humanShown := integrationRun(t, "policy", "show")
	if !strings.Contains(humanShown.stdout, "digest: "+digest) || !strings.Contains(humanShown.stdout, "rule kind=deny prefix=10.1.0.0/16") {
		t.Fatalf("human policy lacks the digest or text:\n%s", humanShown.stdout)
	}

	// The same rules in another order, with a duplicate: unchanged, the same digest, no new revision.
	d = ok(t, "policy", "set", "--deny", "cidr=10.1.0.0/16,ports=1-65535", "--allow", "cidr=8.8.8.0/24,ports=443",
		"--allow", "cidr=10.0.0.0/8,ports=8443-8450+443,acks=private", "--allow", "cidr=8.8.8.0/24,ports=443", "--metadata-extension", "10.9.9.0/24")
	if d.Data["result"] != "unchanged" || d.Data["digest"] != digest {
		t.Fatalf("identical replacement = %v", d.Data)
	}
	if policyRevisionRows(t) != revisionsBefore+1 {
		t.Fatal("an identical replacement wrote a revision")
	}

	// Invalid rules are refused and the active policy is untouched.
	for _, tc := range []struct {
		code string
		args []string
	}{
		{"policy_configuration_error", []string{"policy", "set", "--deny", "cidr=10.0.0.0/8,ports=443,acks=private"}},
		{"policy_configuration_error", []string{"policy", "set", "--allow", "cidr=10.0.0.1/8,ports=443,acks=private"}},
		{"invalid_input", []string{"policy", "set", "--allow", "cidr=10.0.0.0/8"}},
		{"invalid_input", []string{"policy", "set"}},
		{"invalid_input", []string{"policy", "set", "--deny-all", "--allow", "cidr=10.0.0.0/8,ports=443,acks=private"}},
	} {
		fails(t, tc.code, tc.args...)
		if got := ok(t, "policy", "show"); got.Data["digest"] != digest {
			t.Fatalf("%v changed the active policy: %v", tc.args, got.Data)
		}
	}
	if policyRevisionRows(t) != revisionsBefore+1 {
		t.Fatal("a refused policy wrote a revision")
	}

	// A valid empty rule set is the deny-all policy, not an absent one.
	d = ok(t, "policy", "set", "--deny-all")
	if d.Data["result"] != "updated" || d.Data["digest"] == digest || strings.Contains(str(t, d.Data, "canonical_text"), "rule kind=") {
		t.Fatalf("deny-all = %v", d.Data)
	}
	if got := ok(t, "policy", "show"); got.Data["state"] != "active" {
		t.Fatalf("deny-all policy shown as %v", got.Data["state"])
	}
	// Reactivating the earlier rules reuses the stored revision and reports an update.
	d = ok(t, rules...)
	if d.Data["result"] != "updated" || d.Data["digest"] != digest {
		t.Fatalf("reactivation = %v", d.Data)
	}
}

// ---- C5, C6: endpoint lifecycle and freshness ----

func TestEndpointLifecycle(t *testing.T) {
	a, b := newCA(t, true), newCA(t, true)
	profile, path := importProfile(t, "custom", a)
	must(t, os.WriteFile(path, pemOf(b), 0o600))
	ok(t, "trust", "refresh", "--profile", profile, "--source", path) // version 2

	checkFreshness := func(rec map[string]any) {
		t.Helper()
		if v, present := rec["freshness"]; !present || v != nil || rec["freshness_reason"] != "inspection_history_not_retained" {
			t.Fatalf("freshness = %#v (present %v) reason %v, want null with inspection_history_not_retained", v, present, rec["freshness_reason"])
		}
	}

	// Add with every default. The target name does not resolve and must not need to.
	started := time.Now()
	d := ok(t, "endpoint", "add", "--label", "defaults", "--host", "Does-Not-Exist.Invalid.", "--port", "443",
		"--identity", "Does-Not-Exist.Invalid", "--trust-profile", profile, "--trust-version", "1")
	if elapsed := time.Since(started); elapsed > 15*time.Second {
		t.Errorf("registering a name that does not resolve took %s", elapsed)
	}
	if d.Data["result"] != "created" || d.Data["monitoring_identity_changed"] != false || len(d.Data["changed_fields"].([]any)) != 0 {
		t.Fatalf("add data = %v", d.Data)
	}
	first := recordOf(t, d)
	cfg := configOf(t, first)
	host := obj(t, cfg, "connection_host")
	identity := obj(t, cfg, "expected_identity")
	if !strings.HasPrefix(str(t, first, "registration_id"), "reg-") || !strings.HasPrefix(str(t, first, "monitoring_id"), "mon-") ||
		first["configuration_revision"] != float64(1) || cfg["label"] != "defaults" || cfg["port"] != float64(443) ||
		cfg["enabled"] != true || cfg["interval_ns"] != "3600000000000" || cfg["warning_ns"] != "2592000000000000" ||
		cfg["critical_ns"] != "604800000000000" || cfg["trust_profile_id"] != profile || cfg["trust_version"] != "1" ||
		host["display"] != "Does-Not-Exist.Invalid." || host["canonical"] != "does-not-exist.invalid" || host["kind"] != "dns" || host["zone"] != nil ||
		identity["display"] != "Does-Not-Exist.Invalid" || identity["canonical"] != "does-not-exist.invalid" || identity["kind"] != "dns" {
		t.Fatalf("defaults record = %v", first)
	}
	if _, err := time.Parse("2006-01-02T15:04:05.999999999Z", str(t, first, "recorded_at")); err != nil {
		t.Errorf("recorded_at = %q: %v", first["recorded_at"], err)
	}
	checkFreshness(first)
	firstID, firstMonitoring := str(t, first, "registration_id"), str(t, first, "monitoring_id")

	// Add with explicit options, disabled, an IP target with a separate DNS identity and a scoped IPv6 host.
	d = ok(t, "endpoint", "add", "--label", "explicit", "--host", "192.0.2.10", "--port", "8443", "--identity", "svc.example.test",
		"--trust-profile", profile, "--trust-version", "2", "--interval", "90s", "--warning", "10d", "--critical", "36h", "--enabled", "false")
	explicit := recordOf(t, d)
	cfg = configOf(t, explicit)
	if cfg["interval_ns"] != "90000000000" || cfg["warning_ns"] != "864000000000000" || cfg["critical_ns"] != "129600000000000" ||
		cfg["enabled"] != false || cfg["trust_version"] != "2" || obj(t, cfg, "connection_host")["kind"] != "ipv4" ||
		obj(t, cfg, "expected_identity")["kind"] != "dns" || cfg["port"] != float64(8443) {
		t.Fatalf("explicit record = %v", explicit)
	}
	explicitID := str(t, explicit, "registration_id")
	scoped := ok(t, "endpoint", "add", "--label", "scoped", "--host", "[fe80::1%eth0]", "--port", "443", "--identity", "10.0.0.1",
		"--trust-profile", profile, "--trust-version", "1")
	if h := obj(t, configOf(t, recordOf(t, scoped)), "connection_host"); h["kind"] != "ipv6" || h["zone"] != "eth0" || h["canonical"] != "fe80::1" {
		t.Fatalf("scoped host = %v", h)
	}

	// Duplicate label and target are allowed: a separate registration.
	dup := ok(t, addArgs(profile, "1", "defaults")...)
	if str(t, recordOf(t, dup), "registration_id") == firstID || str(t, recordOf(t, dup), "monitoring_id") == firstMonitoring {
		t.Fatal("a duplicate registration reused an identifier")
	}

	// Refused adds write nothing.
	rowsBefore := endpointRows(t)
	for _, tc := range []struct {
		name, code string
		args       []string
	}{
		{"absent trust profile", "configuration_error", addArgs(unique("nope"), "1", "x")},
		{"absent trust version", "configuration_error", addArgs(profile, "99", "x")},
		{"port zero", "invalid_input", addWith("x", "example.test", "0", "example.test", profile, "1")},
		{"port with a sign", "invalid_input", addWith("x", "example.test", "+443", "example.test", profile, "1")},
		{"url as host", "invalid_input", addWith("x", "https://example.test", "443", "example.test", profile, "1")},
		{"host and port combined", "invalid_input", addWith("x", "example.test:443", "443", "example.test", profile, "1")},
		{"wildcard identity", "invalid_input", addWith("x", "example.test", "443", "*.example.test", profile, "1")},
		{"critical not below warning", "invalid_input", addArgs(profile, "1", "x", "--warning", "1d", "--critical", "2d")},
		{"empty label", "invalid_input", addWith("", "example.test", "443", "example.test", profile, "1")},
		{"blank label", "invalid_input", addWith("   ", "example.test", "443", "example.test", profile, "1")},
		{"missing required option", "invalid_input", []string{"endpoint", "add", "--label", "x"}},
		{"non-exact duration", "invalid_input", addArgs(profile, "1", "x", "--interval", "1.5ns")},
		{"unknown duration unit", "invalid_input", addArgs(profile, "1", "x", "--interval", "1w")},
		{"enabled is not a boolean", "invalid_input", addArgs(profile, "1", "x", "--enabled", "yes")},
	} {
		t.Run("refused/"+tc.name, func(t *testing.T) {
			fails(t, tc.code, tc.args...)
			if endpointRows(t) != rowsBefore {
				t.Fatal("a refused add wrote a row")
			}
		})
	}

	rejected := fails(t, "invalid_input", addWith("x", "example.test", "0", "example.test", profile, "1")...)
	if !strings.Contains(rejected.Error["message"], "port") || !strings.Contains(rejected.Error["action"], "Nothing was written") {
		t.Fatalf("a rejected value must name its field and say that nothing was written: %+v", rejected.Error)
	}

	// Show matches the record that add returned, field for field.
	shown := recordOf(t, ok(t, "endpoint", "show", firstID))
	if !jsonEqual(first, shown) {
		t.Fatalf("show differs from add:\n%v\n%v", first, shown)
	}
	checkFreshness(shown)

	// Edit presence semantics. Label only: the monitoring identity is kept.
	d = ok(t, "endpoint", "edit", firstID, "--label", "renamed")
	if d.Data["result"] != "updated" || d.Data["monitoring_identity_changed"] != false ||
		!slices.Equal(toStrings(d.Data["changed_fields"].([]any)), []string{"label"}) {
		t.Fatalf("label edit = %v", d.Data)
	}
	renamed := recordOf(t, d)
	if renamed["configuration_revision"] != float64(2) || renamed["monitoring_id"] != firstMonitoring ||
		configOf(t, renamed)["label"] != "renamed" || configOf(t, renamed)["port"] != float64(443) || configOf(t, renamed)["interval_ns"] != "3600000000000" {
		t.Fatalf("after the label edit: %v", renamed)
	}

	// Canonical no-ops write nothing: the stored revision, the identifiers and the display spelling are returned.
	for _, args := range [][]string{
		{"endpoint", "edit", firstID},
		{"endpoint", "edit", firstID, "--label", "renamed"},
		{"endpoint", "edit", firstID, "--host", "DOES-NOT-EXIST.invalid"},
		{"endpoint", "edit", firstID, "--identity=does-not-exist.INVALID."},
		{"endpoint", "edit", firstID, "--interval", "60m", "--warning", "720h", "--critical", "168h"},
		{"endpoint", "edit", firstID, "--enabled", "true"},
		{"endpoint", "enable", firstID},
	} {
		rows := endpointRows(t)
		d = ok(t, args...)
		got := recordOf(t, d)
		if d.Data["result"] != "unchanged" || len(d.Data["changed_fields"].([]any)) != 0 || d.Data["monitoring_identity_changed"] != false ||
			got["configuration_revision"] != float64(2) || got["monitoring_id"] != firstMonitoring ||
			obj(t, configOf(t, got), "connection_host")["display"] != "Does-Not-Exist.Invalid." || got["recorded_at"] != renamed["recorded_at"] {
			t.Fatalf("%v was not a no-op: %v", args, d.Data)
		}
		if endpointRows(t) != rows {
			t.Fatalf("%v wrote a row", args)
		}
	}

	// An explicit empty required field is invalid input, not an omission.
	fails(t, "invalid_input", "endpoint", "edit", firstID, "--label=")
	fails(t, "invalid_input", "endpoint", "edit", firstID, "--host=")
	fails(t, "invalid_input", "endpoint", "edit", firstID, "--port=")
	fails(t, "invalid_input", "endpoint", "edit", firstID, "--identity=")
	fails(t, "invalid_input", "endpoint", "edit", firstID, "--critical", "999d") // merged with the stored warning
	if got := recordOf(t, ok(t, "endpoint", "show", firstID)); got["configuration_revision"] != float64(2) {
		t.Fatalf("a refused edit advanced the revision: %v", got["configuration_revision"])
	}

	// Identity changes allocate a fresh monitoring ID, including a return to an earlier value.
	d = ok(t, "endpoint", "edit", firstID, "--port", "8444", "--label", "second name")
	changed := recordOf(t, d)
	if d.Data["monitoring_identity_changed"] != true || !slices.Equal(toStrings(d.Data["changed_fields"].([]any)), []string{"label", "port"}) ||
		changed["monitoring_id"] == firstMonitoring || changed["configuration_revision"] != float64(3) {
		t.Fatalf("port edit = %v", d.Data)
	}
	d = ok(t, "endpoint", "edit", firstID, "--port", "443")
	reverted := recordOf(t, d)
	if d.Data["monitoring_identity_changed"] != true || reverted["monitoring_id"] == firstMonitoring || reverted["monitoring_id"] == changed["monitoring_id"] ||
		reverted["configuration_revision"] != float64(4) {
		t.Fatalf("revert = %v", d.Data)
	}
	d = ok(t, "endpoint", "edit", firstID, "--trust-version", "2")
	afterTrust := recordOf(t, d)
	if d.Data["monitoring_identity_changed"] != true || afterTrust["monitoring_id"] == reverted["monitoring_id"] ||
		configOf(t, afterTrust)["trust_version"] != "2" || !slices.Equal(toStrings(d.Data["changed_fields"].([]any)), []string{"trust_version"}) {
		t.Fatalf("trust version edit = %v", d.Data)
	}
	fails(t, "configuration_error", "endpoint", "edit", firstID, "--trust-version", "99")
	d = ok(t, "endpoint", "edit", firstID, "--interval", "2h", "--warning", "20d", "--critical", "3d")
	if got := recordOf(t, d); d.Data["monitoring_identity_changed"] != false || got["monitoring_id"] != afterTrust["monitoring_id"] ||
		configOf(t, got)["interval_ns"] != "7200000000000" || configOf(t, got)["warning_ns"] != "1728000000000000" ||
		configOf(t, got)["critical_ns"] != "259200000000000" {
		t.Fatalf("threshold edit = %v", d.Data)
	}

	// Enable and disable: repeated calls are no-ops, and a disabled record stays visible.
	rev := ok(t, "endpoint", "show", firstID)
	revision := recordOf(t, rev)["configuration_revision"]
	d = ok(t, "endpoint", "disable", explicitID)
	if d.Data["result"] != "unchanged" { // already disabled at creation
		t.Fatalf("disabling a disabled record = %v", d.Data)
	}
	d = ok(t, "endpoint", "disable", firstID)
	if d.Data["result"] != "updated" || configOf(t, recordOf(t, d))["enabled"] != false || d.Data["monitoring_identity_changed"] != false ||
		!slices.Equal(toStrings(d.Data["changed_fields"].([]any)), []string{"enabled"}) || recordOf(t, d)["configuration_revision"] != revision.(float64)+1 {
		t.Fatalf("disable = %v", d.Data)
	}
	if d = ok(t, "endpoint", "disable", firstID); d.Data["result"] != "unchanged" {
		t.Fatalf("repeated disable = %v", d.Data)
	}
	d = ok(t, "endpoint", "enable", firstID)
	if d.Data["result"] != "updated" || configOf(t, recordOf(t, d))["enabled"] != true {
		t.Fatalf("enable = %v", d.Data)
	}
	if d = ok(t, "endpoint", "enable", firstID); d.Data["result"] != "unchanged" {
		t.Fatalf("repeated enable = %v", d.Data)
	}
	d = ok(t, "endpoint", "edit", firstID, "--enabled", "false")
	if d.Data["result"] != "updated" || configOf(t, recordOf(t, d))["enabled"] != false {
		t.Fatalf("edit --enabled false = %v", d.Data)
	}

	// List includes disabled records, distinctly, in the order of their first revision, each with null freshness.
	d = ok(t, "endpoint", "list")
	items := d.Data["endpoints"].([]any)
	if d.Data["count"] != float64(len(items)) {
		t.Fatalf("count = %v for %d items", d.Data["count"], len(items))
	}
	order := map[string]int{}
	enabledOf := map[string]bool{}
	for i, item := range items {
		rec := item.(map[string]any)
		checkFreshness(rec)
		order[str(t, rec, "registration_id")] = i
		enabledOf[str(t, rec, "registration_id")] = configOf(t, rec)["enabled"].(bool)
	}
	for _, id := range []string{firstID, explicitID, str(t, recordOf(t, scoped), "registration_id"), str(t, recordOf(t, dup), "registration_id")} {
		if _, present := order[id]; !present {
			t.Fatalf("list lacks registration %s", id)
		}
	}
	if !(order[firstID] < order[explicitID] && order[explicitID] < order[str(t, recordOf(t, scoped), "registration_id")] &&
		order[str(t, recordOf(t, scoped), "registration_id")] < order[str(t, recordOf(t, dup), "registration_id")]) {
		t.Fatalf("list order = %v, want the order of first revisions", order)
	}
	if enabledOf[firstID] || enabledOf[explicitID] || !enabledOf[str(t, recordOf(t, dup), "registration_id")] {
		t.Fatalf("enabled states in the list = %v", enabledOf)
	}

	// An unknown ID is not_found for every operand command, and no row is created.
	rows := endpointRows(t)
	for _, args := range [][]string{
		{"endpoint", "show", "reg-does-not-exist"}, {"endpoint", "edit", "reg-does-not-exist", "--label", "x"},
		{"endpoint", "enable", "reg-does-not-exist"}, {"endpoint", "disable", "reg-does-not-exist"},
		{"endpoint", "show", strings.Repeat("r", 500)},
	} {
		fails(t, "not_found", args...)
	}
	if endpointRows(t) != rows {
		t.Fatal("an unknown ID created a row")
	}
}

func jsonEqual(a, b any) bool {
	x, _ := json.Marshal(a)
	y, _ := json.Marshal(b)
	return bytes.Equal(x, y)
}

// ---- C7: human mode ----

func TestHumanModeCarriesTheSameFactsAndKeepsStdoutAndStderrApart(t *testing.T) {
	profile, _ := importProfile(t, "custom", newCA(t, true))
	p := integrationRun(t, addArgs(profile, "1", "human label", "--interval", "2h")...)
	if p.exit != 0 || p.stderr != "" || !strings.HasPrefix(p.stdout, "endpoint created\n") {
		t.Fatalf("human add: %+v", p)
	}
	for _, want := range []string{"registration_id: \"reg-", "monitoring_id: \"mon-", "configuration_revision: 1", "label: \"human label\"",
		"connection_host: \"example.test\" canonical=\"example.test\" kind=dns zone=none", "port: 443", "trust_profile_id: \"" + profile + "\"",
		"trust_version: \"1\"", "interval_ns: 7200000000000", "warning_ns: 2592000000000000", "critical_ns: 604800000000000", "enabled: true",
		"freshness: not available (inspection_history_not_retained)", "changed_fields: none", "monitoring_identity_changed: false"} {
		if !strings.Contains(p.stdout, want) {
			t.Errorf("human add output lacks %q:\n%s", want, p.stdout)
		}
	}
	if strings.Contains(p.stdout, "schema_version") {
		t.Error("human output carries a JSON envelope")
	}

	list := integrationRun(t, "endpoint", "list")
	if list.exit != 0 || list.stderr != "" || !strings.HasPrefix(list.stdout, "registrations: ") || !strings.Contains(list.stdout, "human label") {
		t.Fatalf("human list: %+v", list)
	}
	tl := integrationRun(t, "trust", "list", "--profile", profile)
	if tl.exit != 0 || tl.stderr != "" || !strings.Contains(tl.stdout, "mode: custom") || !strings.Contains(tl.stdout, "root_set_sha256: ") {
		t.Fatalf("human trust list: %+v", tl)
	}
	ps := integrationRun(t, "policy", "set", "--deny-all")
	if ps.exit != 0 || ps.stderr != "" || !strings.Contains(ps.stdout, "digest: ") {
		t.Fatalf("human policy set: %+v", ps)
	}

	for _, args := range [][]string{
		{"endpoint", "show", "reg-missing"}, {"endpoint", "add", "--label", "x"}, {"trust", "list", "--profile", unique("none")},
		{"policy", "set", "--allow", "cidr=nope,ports=1"}, {"endpoint", "edit", "reg-missing", "--label", "x"},
	} {
		f := integrationRun(t, args...)
		if f.exit != 2 || f.stdout != "" || !strings.HasPrefix(f.stderr, "tlsbeacon: error [") || strings.Count(f.stderr, "\n") != 2 {
			t.Errorf("%v: human failure = %+v, want exit 2, empty stdout and a two-line diagnostic on stderr", args, f)
		}
	}
}

// ---- C8: credentials and control text ----

func TestPasswordsNeverAppearAndControlTextIsEscaped(t *testing.T) {
	profile, _ := importProfile(t, "custom", newCA(t, true))
	hostile := "evil\x1b[31m label\nINJECTED: line\u202e"

	// JSON round-trips the label exactly, as one line.
	d := ok(t, addArgs(profile, "1", hostile)...)
	rec := recordOf(t, d)
	if configOf(t, rec)["label"] != hostile {
		t.Fatalf("the label did not round-trip: %q", configOf(t, rec)["label"])
	}
	id := str(t, rec, "registration_id")

	// Human output escapes it, so nothing can start a new line or a terminal sequence.
	for _, args := range [][]string{{"endpoint", "show", id}, {"endpoint", "list"}, addArgs(profile, "1", hostile)} {
		p := integrationRun(t, args...)
		if p.exit != 0 || p.stderr != "" {
			t.Fatalf("%v: %+v", args, p)
		}
		if strings.ContainsAny(p.stdout, "\x1b\u202e") || strings.Contains(p.stdout, "\nINJECTED") {
			t.Fatalf("%v: control text reached human output: %q", args, p.stdout)
		}
	}

	// A path with control characters is escaped in diagnostics, human and JSON.
	badPath := "/tmp/no-such\x1b[31m\nINJECTED: line"
	h := integrationRun(t, "trust", "import", "--profile", unique("ctl"), "--mode", "custom", "--source", badPath)
	if h.exit != 2 || h.stdout != "" || strings.ContainsAny(h.stderr, "\x1b") || strings.Count(h.stderr, "\n") != 2 || strings.Contains(h.stderr, "\nINJECTED") {
		t.Fatalf("human diagnostic for a hostile path: %+v", h)
	}
	j := fails(t, "invalid_input", "trust", "import", "--profile", unique("ctl"), "--mode", "custom", "--source", "relative\x1b[31m\nINJECTED")
	if strings.ContainsAny(j.Error["message"]+j.Error["action"], "\x1b\n") {
		t.Fatalf("a control character reached the diagnostic: %+v", j.Error)
	}

	// No command, success or failure, ever prints the database password or any other fixture password.
	secrets := []string{fixture.Password(integration.AppRole), fixture.Password(integration.SetupRole), fixture.Password(integration.SuperUser)}
	for _, args := range [][]string{
		{"endpoint", "list"}, {"endpoint", "show", id}, {"policy", "show"}, {"trust", "list", "--profile", profile},
		{"endpoint", "show", "reg-missing"}, {"endpoint", "add", "--label", "x"}, {"help"}, {"inspect", id},
	} {
		for _, extra := range [][]string{nil, {"--json"}} {
			p := integrationRun(t, append(slices.Clone(args), extra...)...)
			for _, secret := range secrets {
				if strings.Contains(p.stdout, secret) || strings.Contains(p.stderr, secret) {
					t.Fatalf("%v%v printed a database password", args, extra)
				}
			}
		}
	}
	// The configuration file's own text is never echoed either, even when it is rejected.
	bad, err := writeConfig(scratchDir, `{"schema_version":1,"database":{"host":"h","port":1,"name":"n","user":"u","password":"canary-in-config"},"zzz":1}`, 0o600)
	must(t, err)
	p := exec1(t, integrationBin, baseEnvWith(bad), "endpoint", "list", "--json")
	if strings.Contains(p.stdout+p.stderr, "canary-in-config") || strings.Contains(p.stdout+p.stderr, "zzz") {
		t.Fatalf("configuration content was echoed: %q %q", p.stdout, p.stderr)
	}
}

// ---- C9: output failure after a mutation ----

func TestOutputFailureAfterACommittedMutationIsExit2WithReadBackGuidance(t *testing.T) {
	profile, _ := importProfile(t, "custom", newCA(t, true))
	for _, jsonMode := range []bool{true, false} {
		label := unique("output-failure")
		args := addArgs(profile, "1", label)
		if jsonMode {
			args = append(args, "--json")
		}
		stderr, exit := runWithBrokenStdout(t, args...)
		if exit != 2 || !strings.Contains(stderr, "[output_error]") || !strings.Contains(stderr, "before repeating any change, read the configuration back") {
			t.Fatalf("json=%v: exit=%d stderr=%q, want exit 2, output_error and read-back guidance", jsonMode, exit, stderr)
		}
		if strings.Contains(strings.ToLower(stderr), "rerun") {
			t.Fatalf("json=%v: stderr tells the operator to rerun a command that committed a change: %q", jsonMode, stderr)
		}
		if strings.Contains(stderr, "schema_version") || strings.Contains(stderr, fixture.Password(integration.AppRole)) {
			t.Fatalf("stderr carries an envelope or a password: %q", stderr)
		}
		// The mutation was committed even though its result could not be delivered.
		list := ok(t, "endpoint", "list")
		found := 0
		for _, item := range list.Data["endpoints"].([]any) {
			if configOf(t, item.(map[string]any))["label"] == label {
				found++
			}
		}
		if found != 1 {
			t.Fatalf("json=%v: %d registrations with the label after the failed delivery, want exactly 1", jsonMode, found)
		}
	}
	stderr, exit := runWithBrokenStdout(t, "policy", "set", "--deny-all", "--json")
	if exit != 2 || !strings.Contains(stderr, "[output_error]") || !strings.Contains(stderr, "before repeating any change, read the configuration back") {
		t.Fatalf("policy set with a broken stdout: exit=%d stderr=%q", exit, stderr)
	}
	if strings.Contains(strings.ToLower(stderr), "rerun") {
		t.Fatalf("policy set with a broken stdout tells the operator to rerun: %q", stderr)
	}
	if got := ok(t, "policy", "show"); got.Data["state"] != "active" {
		t.Fatalf("the policy mutation was not committed: %v", got.Data)
	}
}

// runWithBrokenStdout runs the real command with standard output connected to a pipe whose reader is closed.
func runWithBrokenStdout(t *testing.T, args ...string) (stderr string, exit int) {
	t.Helper()
	r, w, err := os.Pipe()
	must(t, err)
	must(t, r.Close())
	defer w.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, integrationBin, args...)
	cmd.Env = baseEnv()
	var se bytes.Buffer
	cmd.Stdout, cmd.Stderr = w, &se
	p, err := classify(cmd.Run(), "", se.String())
	must(t, err)
	return p.stderr, p.exit
}

// ---- C12: inspect ----

func TestInspectStaysUnavailableAndTouchesNothing(t *testing.T) {
	// The configuration points at a port where nothing listens. If inspect read it and connected, the failure would be
	// storage_error. It must stay the fixed not-implemented failure instead.
	deadConfig, err := writeConfig(scratchDir, configJSON(closedPort(t), integration.Database, integration.AppRole, "whatever"), 0o600)
	must(t, err)
	for _, env := range [][]string{baseEnv(), baseEnvWith(deadConfig), {"PATH=/usr/bin:/bin"}} {
		for _, extra := range [][]string{nil, {"--json"}} {
			p := exec1(t, integrationBin, env, append([]string{"inspect", "reg-any"}, extra...)...)
			if p.exit != 2 {
				t.Fatalf("exit = %d, want 2", p.exit)
			}
			text := p.stderr
			if len(extra) > 0 {
				d := decodeEnvelope(t, p.stdout)
				if d.Command != "inspect" || d.Outcome != "execution_failed" || d.Error["code"] != "internal_error" || !d.DataIsNull {
					t.Fatalf("envelope = %+v", d)
				}
				text = d.Error["message"] + " " + d.Error["action"]
			}
			if !strings.Contains(text, "not implemented") || !strings.Contains(text, "Nothing was read, connected to or changed") {
				t.Fatalf("inspect output = %q", text)
			}
		}
	}
}

// ---- C14: serialization smoke ----

func TestConcurrentEditsAreSerializedWithNoLostUpdate(t *testing.T) {
	profile, _ := importProfile(t, "custom", newCA(t, true))
	d := ok(t, addArgs(profile, "1", "start")...)
	id := str(t, recordOf(t, d), "registration_id")
	const workers = 6

	var wg sync.WaitGroup
	outcomes := make([]proc, workers)
	errs := make([]error, workers)
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			outcomes[i], errs[i] = execRaw(integrationBin, baseEnv(), "endpoint", "edit", id, "--label", "writer-"+strconv.Itoa(i), "--json")
		}()
	}
	wg.Wait()
	for i, p := range outcomes {
		must(t, errs[i])
		env := decodeEnvelope(t, p.stdout)
		if p.exit != 0 || p.stderr != "" || env.Data["result"] != "updated" {
			t.Fatalf("writer %d: %+v / %+v", i, p, env.Data)
		}
	}
	final := recordOf(t, ok(t, "endpoint", "show", id))
	if final["configuration_revision"] != float64(1+workers) {
		t.Fatalf("revision = %v after %d concurrent edits, want %d (a lost update)", final["configuration_revision"], workers, 1+workers)
	}
	labels := scalar(t, "SELECT string_agg(label, ',' ORDER BY configuration_revision) FROM tlsbeacon.endpoint_configurations WHERE registration_id = $1", id)
	if got := strings.Split(labels, ","); len(got) != workers+1 || got[0] != "start" {
		t.Fatalf("revision chain = %v", got)
	}
	seen := map[string]bool{}
	for _, l := range strings.Split(labels, ",")[1:] {
		seen[l] = true
	}
	if len(seen) != workers {
		t.Fatalf("revision chain holds %d distinct writers, want %d: %s", len(seen), workers, labels)
	}
}

// ---- C15: the production build ----

func TestProductionBuildHasNoSelectorAndFailsClosed(t *testing.T) {
	prodBytes, err := os.ReadFile(productionBin)
	must(t, err)
	integBytes, err := os.ReadFile(integrationBin)
	must(t, err)
	if bytes.Contains(prodBytes, []byte(harnessEnv)) {
		t.Fatalf("the production binary contains the harness selector name %q", harnessEnv)
	}
	if !bytes.Contains(integBytes, []byte(harnessEnv)) {
		t.Fatalf("the integration binary does not contain %q: the comparison proves nothing", harnessEnv)
	}

	pointed := baseEnv()                                       // a valid installation, offered through the harness variable
	absent := baseEnvWith(filepath.Join(scratchDir, "absent")) // a path that does not exist
	rows := endpointRows(t)
	for _, env := range [][]string{pointed, absent, {"PATH=/usr/bin:/bin"}} {
		for _, command := range registryCommands() {
			args := append(strings.Fields(command), "--json")
			p := exec1(t, productionBin, env, args...)
			d := decodeEnvelope(t, p.stdout)
			if p.exit != 2 || p.stderr != "" || d.Outcome != "execution_failed" || d.Command != command || !d.DataIsNull ||
				d.Error["code"] != "configuration_error" || !strings.Contains(d.Error["message"], "no installation is selected") ||
				!strings.Contains(d.Error["action"], "Nothing was read, connected to or changed") {
				t.Fatalf("production %s: exit=%d stderr=%q envelope=%+v", command, p.exit, p.stderr, d)
			}
		}
	}
	if endpointRows(t) != rows {
		t.Fatal("the production build changed the registry")
	}

	// Help works in the production build and says what is available.
	h := exec1(t, productionBin, []string{"PATH=/usr/bin:/bin"}, "help")
	if h.exit != 0 || h.stderr != "" || !strings.Contains(h.stdout, "inspect is not available in this build") {
		t.Fatalf("production help: %+v", h)
	}
}

func TestBuiltCommandRejectsUnknownOptionsWithoutEchoingThem(t *testing.T) {
	const canary = "canary-option-5520"
	for _, args := range [][]string{
		{"endpoint", "list", "--" + canary},
		{"endpoint", "add", "--" + canary, "x"},
		{"endpoint", "show", "reg-1", "reg-2", "--json"},
		{"policy", "set", "--" + canary + "=1"},
	} {
		p := integrationRun(t, args...)
		if p.exit != 2 || strings.Contains(p.stdout+p.stderr, canary) {
			t.Fatalf("%v: %+v", args, p)
		}
	}
}
