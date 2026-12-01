// Package integration starts and stops the disposable, run-owned PostgreSQL fixture for the integration
// tests (ADR-001 §3, test-only Docker exception). It is test infrastructure only, and product code never imports it.
//
// It creates only resources labelled with its own run ID, checks each resource's identity before it is removed,
// and never runs a project-wide or name-based down or prune. Passwords are generated in memory. The only one
// written to disk is the superuser secret, which sits in a 0700 run directory that is removed on teardown.
package integration

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
)

//go:embed compose.yaml
var composeFile []byte

// Names and the pinned image. The image is the digest the owner chose; the observed server version is checked by tests.
const (
	ProjectPrefix = "tlsbeacon-c7-"
	Image         = "postgres@sha256:1018733457011bf88d81db98cf43aac6d5150afc18787dbe204771fedf80ff95"
	Database      = "tlsbeacon_fixture"
	NegDatabase   = "tlsbeacon_neg"
	SuperUser     = "postgres"
	SetupRole     = "tlsbeacon_setup"
	AppRole       = "tlsbeacon_app"
	ProofRoleA    = "tlsbeacon_proof_a"
	ProofRoleB    = "tlsbeacon_proof_b"
	WitnessSchema = "tlsbeacon_witness"

	runLabel = "tlsbeacon.run_id"
	host     = "127.0.0.1"
)

// Fixture is one run-owned PostgreSQL fixture.
type Fixture struct {
	RunID   string
	Project string

	port        uint16
	imageID     string
	containerID string
	volumeIDs   []string
	networkIDs  []string
	dir         string
	composePath string
	composeEnv  []string
	passwords   map[string]string
	hbaSHA256   string
}

// Start creates the run-owned fixture and returns once PostgreSQL accepts the superuser connection and the setup,
// application, proof and witness objects exist. On any failure it tears down what this run created.
func Start(ctx context.Context) (*Fixture, error) {
	runID, err := randomHex(8)
	if err != nil {
		return nil, err
	}
	f := &Fixture{RunID: runID, Project: ProjectPrefix + runID, passwords: make(map[string]string)}
	for _, role := range []string{SuperUser, SetupRole, AppRole, ProofRoleA, ProofRoleB} {
		pw, err := randomHex(24)
		if err != nil {
			return nil, err
		}
		f.passwords[role] = pw
	}
	if err := f.start(ctx); err != nil {
		if stopErr := f.Stop(); stopErr != nil {
			return nil, fmt.Errorf("%w; teardown also failed: %v", err, stopErr)
		}
		return nil, err
	}
	return f, nil
}

// Host returns the loopback address the fixture is bound to.
func (f *Fixture) Host() string { return host }

// Port returns the loopback host port published for PostgreSQL 5432.
func (f *Fixture) Port() uint16 { return f.port }

// Password returns the generated password for a fixture role.
func (f *Fixture) Password(role string) string { return f.passwords[role] }

// HBASHA256 returns the SHA-256 of the fixture's pg_hba.conf as written for this run.
func (f *Fixture) HBASHA256() string { return f.hbaSHA256 }

// ImageID returns the local image ID the run used.
func (f *Fixture) ImageID() string { return f.imageID }

// ContainerID returns the run-owned PostgreSQL container ID.
func (f *Fixture) ContainerID() string { return f.containerID }

// Dial opens a direct connection as role to database. It returns the driver error unchanged, so callers can
// inspect the SQLSTATE.
func (f *Fixture) Dial(ctx context.Context, role, database string) (*pgx.Conn, error) {
	pw, ok := f.passwords[role]
	if !ok {
		return nil, fmt.Errorf("unknown fixture role %q", role)
	}
	cfg, err := pgx.ParseConfig(connString(f.port, database, role, pw))
	if err != nil {
		return nil, errors.New("fixture connection string rejected")
	}
	return pgx.ConnectConfig(ctx, cfg)
}

// WitnessToken reads the bootstrap witness back over the superuser connection.
func (f *Fixture) WitnessToken(ctx context.Context) (string, error) {
	c, err := f.Dial(ctx, SuperUser, Database)
	if err != nil {
		return "", err
	}
	defer func() { _ = c.Close(ctx) }()
	var token string
	err = c.QueryRow(ctx, "SELECT token FROM "+pgx.Identifier{WitnessSchema}.Sanitize()+".attestation").Scan(&token)
	return token, err
}

// Stop removes only resources whose run-ID label is this run's. Each candidate is inspected for its run and
// project labels before removal. Containers are removed by ID, then volumes and networks. The run directory is
// removed last. Stop never runs a project-wide down or a name-based prune.
func (f *Fixture) Stop() error {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	var errs []error

	containers, err := f.listByLabel(ctx, "container")
	errs = appendIf(errs, err)
	anonymous, err := f.containerAnonymousVolumes(ctx, containers)
	errs = appendIf(errs, err)
	for _, id := range containers {
		if err := f.check(ctx, "container", id); err != nil {
			errs = append(errs, err)
			continue
		}
		_, err := docker(ctx, "rm", "-f", id)
		errs = appendIf(errs, err)
	}

	networks, err := f.listByLabel(ctx, "network")
	errs = appendIf(errs, err)
	for _, id := range networks {
		if err := f.check(ctx, "network", id); err != nil {
			errs = append(errs, err)
			continue
		}
		_, err := docker(ctx, "network", "rm", id)
		errs = appendIf(errs, err)
	}

	volumes, err := f.listByLabel(ctx, "volume")
	errs = appendIf(errs, err)
	for _, id := range volumes {
		if err := f.check(ctx, "volume", id); err != nil {
			errs = append(errs, err)
			continue
		}
		_, err := docker(ctx, "volume", "rm", id)
		errs = appendIf(errs, err)
	}

	for _, name := range anonymous {
		errs = appendIf(errs, f.removeAnonymous(ctx, name))
	}

	for _, kind := range []string{"container", "network", "volume"} {
		left, err := f.listByLabel(ctx, kind)
		errs = appendIf(errs, err)
		if len(left) != 0 {
			errs = append(errs, fmt.Errorf("run-owned %s resources remain after teardown: %d", kind, len(left)))
		}
	}
	if f.dir != "" {
		errs = appendIf(errs, os.RemoveAll(f.dir))
	}
	return errors.Join(errs...)
}

func (f *Fixture) start(ctx context.Context) error {
	for _, check := range [][]string{
		{"ps", "-aq", "--filter", "label=com.docker.compose.project=" + f.Project},
		{"network", "ls", "-q", "--filter", "name=" + f.Project},
		{"volume", "ls", "-q", "--filter", "name=" + f.Project},
	} {
		out, err := docker(ctx, check...)
		if err != nil {
			return err
		}
		if out != "" {
			return fmt.Errorf("refusing project %s: a resource with that name already exists", f.Project)
		}
	}
	if id, err := docker(ctx, "image", "inspect", "--format", "{{.Id}}", Image); err == nil {
		f.imageID = id
	}

	dir, err := os.MkdirTemp("", "tlsbeacon-c7-")
	if err != nil {
		return err
	}
	f.dir = dir
	if err := os.Chmod(dir, 0o700); err != nil {
		return err
	}
	secretDir := filepath.Join(dir, "secrets")
	if err := os.Mkdir(secretDir, 0o700); err != nil {
		return err
	}
	f.composePath = filepath.Join(dir, "compose.yaml")
	hbaPath := filepath.Join(dir, "pg_hba.conf")
	secretPath := filepath.Join(secretDir, "superuser_password")
	hba := []byte(hbaContent())
	hbaDigest := sha256.Sum256(hba)
	f.hbaSHA256 = hex.EncodeToString(hbaDigest[:])
	for _, w := range []struct {
		path string
		data []byte
		mode os.FileMode
	}{
		{f.composePath, composeFile, 0o600},
		{hbaPath, hba, 0o644},
		{secretPath, []byte(f.passwords[SuperUser] + "\n"), 0o644},
	} {
		if err := os.WriteFile(w.path, w.data, w.mode); err != nil {
			return err
		}
		if err := os.Chmod(w.path, w.mode); err != nil {
			return err
		}
	}
	f.composeEnv = []string{
		"TLSBEACON_C7_PROJECT=" + f.Project,
		"TLSBEACON_C7_RUN_ID=" + f.RunID,
		"TLSBEACON_C7_DATABASE=" + Database,
		"TLSBEACON_C7_HBA_FILE=" + hbaPath,
		"TLSBEACON_C7_SECRET_DIR=" + secretDir,
	}
	if _, err := f.compose(ctx, "up", "-d"); err != nil {
		return err
	}
	if err := f.discover(ctx); err != nil {
		return err
	}
	if err := f.verifyContainer(ctx); err != nil {
		return err
	}
	if err := f.resolvePort(ctx); err != nil {
		return err
	}
	if err := f.waitReady(ctx); err != nil {
		return err
	}
	return f.provision(ctx)
}

// discover records the run-owned container, volume and network IDs. Each is found by its run-ID label.
func (f *Fixture) discover(ctx context.Context) error {
	containers, err := f.listByLabel(ctx, "container")
	if err != nil {
		return err
	}
	if len(containers) != 1 {
		return fmt.Errorf("expected one run-owned container, found %d", len(containers))
	}
	f.containerID = containers[0]
	f.volumeIDs, err = f.listByLabel(ctx, "volume")
	if err != nil {
		return err
	}
	f.networkIDs, err = f.listByLabel(ctx, "network")
	return err
}

// verifyContainer checks the exposure and identity the ADR requires: not privileged, no host network, no Docker
// socket, the run and project labels, and the pinned image digest.
func (f *Fixture) verifyContainer(ctx context.Context) error {
	out, err := docker(ctx, "container", "inspect", "--format",
		`{{.Image}}|{{.HostConfig.Privileged}}|{{.HostConfig.NetworkMode}}|{{index .Config.Labels "com.docker.compose.project"}}|{{index .Config.Labels "tlsbeacon.run_id"}}|{{range .Mounts}}{{.Source}};{{end}}`,
		f.containerID)
	if err != nil {
		return err
	}
	p := strings.Split(out, "|")
	if len(p) != 6 {
		return errors.New("unexpected container inspect output")
	}
	switch {
	case p[1] != "false":
		return errors.New("container is privileged")
	case p[2] == "host":
		return errors.New("container uses host networking")
	case p[3] != f.Project || p[4] != f.RunID:
		return errors.New("container labels do not match this run")
	case strings.Contains(p[5], "docker.sock"):
		return errors.New("container mounts the Docker socket")
	}
	if f.imageID == "" {
		f.imageID = p[0]
	}
	if p[0] != f.imageID {
		return errors.New("container image differs from the image inspected before start")
	}
	digests, err := docker(ctx, "image", "inspect", "--format", `{{range .RepoDigests}}{{.}} {{end}}`, f.imageID)
	if err != nil {
		return err
	}
	if !strings.Contains(digests, Image) {
		return errors.New("image does not carry the pinned digest")
	}
	return nil
}

// resolvePort reads back the published port and requires it to be bound to 127.0.0.1 only.
func (f *Fixture) resolvePort(ctx context.Context) error {
	out, err := docker(ctx, "port", f.containerID, "5432/tcp")
	if err != nil {
		return err
	}
	ls := lines(out)
	if len(ls) != 1 || !strings.HasPrefix(ls[0], host+":") {
		return fmt.Errorf("port is not bound to %s only", host)
	}
	p, err := strconv.ParseUint(strings.TrimPrefix(ls[0], host+":"), 10, 16)
	if err != nil {
		return err
	}
	f.port = uint16(p)
	return nil
}

// waitReady polls the superuser connection until PostgreSQL accepts it. It fails early if the container stops.
func (f *Fixture) waitReady(ctx context.Context) error {
	deadline := time.Now().Add(2 * time.Minute)
	for {
		state, err := docker(ctx, "container", "inspect", "--format", "{{.State.Status}}", f.containerID)
		if err != nil {
			return err
		}
		if state != "running" {
			return fmt.Errorf("container is %s, not running", state)
		}
		c, err := f.Dial(ctx, SuperUser, "postgres")
		if err == nil {
			return c.Close(ctx)
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("PostgreSQL did not accept the superuser connection: %w", err)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(time.Second):
		}
	}
}

// provision creates the setup, application and proof roles, the negative-test database and the witness, all
// over the superuser connection. Roles are non-superuser. PUBLIC's default CONNECT is revoked.
func (f *Fixture) provision(ctx context.Context) error {
	admin, err := f.Dial(ctx, SuperUser, "postgres")
	if err != nil {
		return err
	}
	defer func() { _ = admin.Close(ctx) }()
	for _, role := range []string{SetupRole, AppRole, ProofRoleA, ProofRoleB} {
		stmt := "CREATE ROLE " + ident(role) + " LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS PASSWORD '" + f.passwords[role] + "'"
		if _, err := admin.Exec(ctx, stmt); err != nil {
			return fmt.Errorf("create role: %w", err)
		}
	}
	for _, stmt := range []string{
		"CREATE DATABASE " + ident(NegDatabase) + " OWNER " + ident(SetupRole),
		"REVOKE CONNECT ON DATABASE " + ident(Database) + " FROM PUBLIC",
		"GRANT CONNECT, CREATE ON DATABASE " + ident(Database) + " TO " + ident(SetupRole),
		"GRANT CONNECT ON DATABASE " + ident(Database) + " TO " + ident(AppRole),
		"REVOKE CONNECT ON DATABASE " + ident(NegDatabase) + " FROM PUBLIC",
		"GRANT CONNECT ON DATABASE " + ident(NegDatabase) + " TO " + ident(AppRole),
	} {
		if _, err := admin.Exec(ctx, stmt); err != nil {
			return fmt.Errorf("provision database access: %w", err)
		}
	}

	fixtureDB, err := f.Dial(ctx, SuperUser, Database)
	if err != nil {
		return err
	}
	defer func() { _ = fixtureDB.Close(ctx) }()
	witness := ident(WitnessSchema)
	for _, stmt := range []string{
		"REVOKE CREATE ON SCHEMA public FROM PUBLIC",
		"CREATE SCHEMA " + witness,
		"REVOKE ALL ON SCHEMA " + witness + " FROM PUBLIC",
		"CREATE TABLE " + witness + ".attestation (token text PRIMARY KEY)",
	} {
		if _, err := fixtureDB.Exec(ctx, stmt); err != nil {
			return fmt.Errorf("provision witness: %w", err)
		}
	}
	if _, err := fixtureDB.Exec(ctx, "INSERT INTO "+witness+".attestation (token) VALUES ($1)", "witness-"+f.RunID); err != nil {
		return fmt.Errorf("write witness: %w", err)
	}
	return nil
}

// listByLabel returns the IDs of run-owned resources of one kind, found by the run-ID label only.
func (f *Fixture) listByLabel(ctx context.Context, kind string) ([]string, error) {
	var args []string
	switch kind {
	case "container":
		args = []string{"ps", "-aq"}
	case "volume":
		args = []string{"volume", "ls", "-q"}
	case "network":
		args = []string{"network", "ls", "-q"}
	default:
		return nil, fmt.Errorf("unknown resource kind %q", kind)
	}
	args = append(args, "--filter", "label="+runLabel+"="+f.RunID)
	out, err := docker(ctx, args...)
	if err != nil {
		return nil, err
	}
	return lines(out), nil
}

// containerAnonymousVolumes returns the anonymous volumes attached to this run's containers. The image declares its
// data path as a volume, so Docker creates an anonymous volume unless a named mount covers that path. Labelled
// run-owned volumes are handled separately.
func (f *Fixture) containerAnonymousVolumes(ctx context.Context, containers []string) ([]string, error) {
	var names []string
	for _, id := range containers {
		out, err := docker(ctx, "container", "inspect", "--format", `{{range .Mounts}}{{if eq .Type "volume"}}{{.Name}} {{end}}{{end}}`, id)
		if err != nil {
			return nil, err
		}
		for _, name := range strings.Fields(out) {
			labels, err := docker(ctx, "volume", "inspect", "--format", "{{json .Labels}}", name)
			if err != nil {
				return nil, err
			}
			if strings.Contains(labels, `"com.docker.volume.anonymous"`) {
				names = append(names, name)
			}
		}
	}
	return names, nil
}

// removeAnonymous removes an anonymous volume that was attached to this run's container, once nothing is attached to it.
func (f *Fixture) removeAnonymous(ctx context.Context, name string) error {
	attached, err := docker(ctx, "ps", "-aq", "--filter", "volume="+name)
	if err != nil {
		return err
	}
	if attached != "" {
		return fmt.Errorf("anonymous volume %s is still attached; not removed", name)
	}
	_, err = docker(ctx, "volume", "rm", name)
	return err
}

// check re-verifies a recorded ID and its run and project labels immediately before removal.
func (f *Fixture) check(ctx context.Context, kind, id string) error {
	var format string
	switch kind {
	case "container":
		format = `{{index .Config.Labels "tlsbeacon.run_id"}}|{{index .Config.Labels "com.docker.compose.project"}}`
	default:
		format = `{{index .Labels "tlsbeacon.run_id"}}|{{index .Labels "com.docker.compose.project"}}`
	}
	out, err := docker(ctx, kind, "inspect", "--format", format, id)
	if err != nil {
		return err
	}
	if out != f.RunID+"|"+f.Project {
		return fmt.Errorf("%s %s does not carry this run's labels; not removed", kind, id)
	}
	return nil
}

func (f *Fixture) compose(ctx context.Context, args ...string) (string, error) {
	full := append([]string{"compose", "-p", f.Project, "-f", f.composePath}, args...)
	return run(ctx, f.composeEnv, "docker", full...)
}

func docker(ctx context.Context, args ...string) (string, error) {
	return run(ctx, nil, "docker", args...)
}

func run(ctx context.Context, extraEnv []string, name string, args ...string) (string, error) {
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Env = append(os.Environ(), extraEnv...)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return "", fmt.Errorf("%s %s: %w: %s", name, args[0], err, strings.TrimSpace(stderr.String()))
	}
	return strings.TrimSpace(stdout.String()), nil
}

// hbaContent is the fixture's pg_hba.conf. The first matching rule wins. The proof principals are rejected on every
// transport and database before any allow rule. The superuser, setup and application roles use SCRAM on TCP only.
func hbaContent() string {
	return fmt.Sprintf(`# Fixture pg_hba.conf (test only). The first matching rule wins. Generated per run.
# TYPE  DATABASE                 USER                         ADDRESS        METHOD
local   all                      %[1]s                                       reject
local   all                      %[2]s                                       reject
host    all                      %[1]s                        0.0.0.0/0      reject
host    all                      %[2]s                        0.0.0.0/0      reject
host    all                      %[1]s                        ::/0           reject
host    all                      %[2]s                        ::/0           reject
local   all                      postgres                                    peer
host    all                      postgres                     0.0.0.0/0      scram-sha-256
host    %[3]s,%[4]s              %[5]s,%[6]s                  0.0.0.0/0      scram-sha-256
host    all                      all                          0.0.0.0/0      reject
`, ProofRoleA, ProofRoleB, Database, NegDatabase, SetupRole, AppRole)
}

func connString(port uint16, database, user, password string) string {
	return fmt.Sprintf("host=%s port=%d dbname=%s user=%s password=%s sslmode=disable connect_timeout=10 application_name=tlsbeacon-fixture",
		host, port, quote(database), quote(user), quote(password))
}

func quote(v string) string {
	return "'" + strings.NewReplacer(`\`, `\\`, `'`, `\'`).Replace(v) + "'"
}

func ident(name string) string { return pgx.Identifier{name}.Sanitize() }

func lines(out string) []string {
	var r []string
	for _, l := range strings.Split(out, "\n") {
		if l = strings.TrimSpace(l); l != "" {
			r = append(r, l)
		}
	}
	return r
}

func appendIf(errs []error, err error) []error {
	if err != nil {
		return append(errs, err)
	}
	return errs
}

func randomHex(n int) (string, error) {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}
