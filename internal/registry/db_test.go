package registry

import (
	"context"
	"errors"
	"io"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

func codeOf(err error) Code {
	var e *Error
	if errors.As(err, &e) {
		return e.Code
	}
	return ""
}

func TestFormatVersionIsThree(t *testing.T) {
	if FormatVersion != 3 {
		t.Fatalf("FormatVersion = %d, want 3", FormatVersion)
	}
	if err := checkFormatVersion(3); err != nil {
		t.Fatalf("version 3 refused: %v", err)
	}
	// Versions 2 and older lack the endpoint revision timestamp, so they are refused rather than read partially.
	for _, v := range []int{0, 1, 2, 4, -1} {
		if got := codeOf(checkFormatVersion(v)); got != CodeConfiguration {
			t.Fatalf("version %d: code %q, want %q", v, got, CodeConfiguration)
		}
	}
}

func TestClassifyCommit(t *testing.T) {
	cases := []struct {
		name string
		err  error
		want Code
	}{
		{"constraint rejection is not committed", &pgconn.PgError{Code: "23505"}, CodeStorage},
		{"data rejection is not committed", &pgconn.PgError{Code: "22001"}, CodeStorage},
		{"lost connection is ambiguous", io.ErrUnexpectedEOF, CodeCommitOutcomeUnknown},
		{"server shutdown is ambiguous", &pgconn.PgError{Code: "57P01"}, CodeCommitOutcomeUnknown},
		{"connection failure class is ambiguous", &pgconn.PgError{Code: "08006"}, CodeCommitOutcomeUnknown},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := codeOf(classifyCommit(tc.err)); got != tc.want {
				t.Fatalf("code %q, want %q", got, tc.want)
			}
		})
	}
}

func TestClassifyMarkerReadFailures(t *testing.T) {
	cases := []struct {
		name string
		err  error
		want Code
	}{
		{"no marker row", pgx.ErrNoRows, CodeConfiguration},
		{"missing relation", &pgconn.PgError{Code: "42P01"}, CodeConfiguration},
		{"missing schema", &pgconn.PgError{Code: "3F000"}, CodeConfiguration},
		{"permission denied reading marker", &pgconn.PgError{Code: "42501"}, CodeStorage},
		{"connection lost while reading", io.ErrUnexpectedEOF, CodeStorage},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := codeOf(markerError(tc.err)); got != tc.want {
				t.Fatalf("code %q, want %q", got, tc.want)
			}
		})
	}
}

func TestErrorTextCarriesCodeOnly(t *testing.T) {
	e := &Error{Code: CodeStorage, cause: errors.New("password=secret-value")}
	if got := e.Error(); got != "registry: storage_error" {
		t.Fatalf("Error() = %q, want only the code", got)
	}
	if !errors.Is(e, e.cause) {
		t.Fatal("cause is not reachable through Unwrap")
	}
}

func TestSettingsValidation(t *testing.T) {
	valid := Settings{Host: "127.0.0.1", Port: 5432, Database: "d", User: "u", Password: "p", SSLMode: "disable"}
	if err := valid.validate(); err != nil {
		t.Fatalf("valid settings refused: %v", err)
	}
	cases := map[string]Settings{
		"empty":        {},
		"no host":      {Port: 5432, Database: "d", User: "u", Password: "p", SSLMode: "disable"},
		"no password":  {Host: "h", Port: 5432, Database: "d", User: "u", SSLMode: "disable"},
		"tls required": {Host: "h", Port: 5432, Database: "d", User: "u", Password: "p", SSLMode: "require"},
	}
	for name, s := range cases {
		if got := codeOf(s.validate()); got != CodeConfiguration {
			t.Fatalf("%s: code %q, want %q", name, got, CodeConfiguration)
		}
	}
}

func TestSettingsStringRedactsPassword(t *testing.T) {
	s := Settings{Host: "127.0.0.1", Port: 1, Database: "d", User: "u", Password: "do-not-print", SSLMode: "disable"}
	if strings.Contains(s.String(), "do-not-print") {
		t.Fatalf("String() leaks the password: %s", s.String())
	}
}

func TestQuoteValueEscapesBackslashAndQuote(t *testing.T) {
	if got, want := quoteValue(`a'b\c`), `'a\'b\\c'`; got != want {
		t.Fatalf("quoteValue = %s, want %s", got, want)
	}
}

func TestConnStringNamesEverySettingExplicitly(t *testing.T) {
	s := Settings{Host: "127.0.0.1", Port: 55555, Database: "d", User: "u", Password: "p", SSLMode: "disable"}
	cs := s.connString()
	for _, want := range []string{"host='127.0.0.1'", "port=55555", "dbname='d'", "user='u'", "password='p'", "sslmode=disable"} {
		if !strings.Contains(cs, want) {
			t.Fatalf("connection string %q lacks %q", cs, want)
		}
	}
}

func TestLibpqEnvironmentDefaultsAreRefused(t *testing.T) {
	t.Setenv("PGHOST", "example.invalid")
	if got := codeOf(refuseLibpqDefaults()); got != CodeConfiguration {
		t.Fatalf("code %q, want %q while a PG* variable is set", got, CodeConfiguration)
	}
}

func TestOpenAndInitRefuseInvalidSettingsWithoutNetwork(t *testing.T) {
	ctx := context.Background()
	if r, err := Open(ctx, Settings{}); r != nil || codeOf(err) != CodeConfiguration {
		t.Fatalf("Open(empty) = %v, %v; want configuration error and no registry", r, err)
	}
	s := Settings{Host: "127.0.0.1", Port: 1, Database: "d", User: "app", Password: "p", SSLMode: "disable"}
	if got := codeOf(Init(ctx, s, "setup", "app")); got != CodeConfiguration {
		t.Fatalf("Init by a non-setup role: code %q, want %q", got, CodeConfiguration)
	}
}
