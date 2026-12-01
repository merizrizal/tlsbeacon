//go:build integration

package cli

import (
	"os"

	"github.com/merizrizal/tlsbeacon/internal/config"
)

// harnessConfigEnv names the environment variable through which a test harness hands the CLI the absolute path of a
// protected configuration file. It exists only in a build made with the integration tag, so a production build has
// no way to select an installation. The file is read through the protected loader, with all of its ownership,
// permission and symbolic-link checks.
const harnessConfigEnv = "TLSBEACON_TEST_CONFIG"

func init() { selectedInstallation = harnessInstallation }

// harnessInstallation loads the configuration that the harness selected. With nothing selected it returns neither a
// configuration nor an error, which the caller treats exactly as a production build does, and it reads nothing.
func harnessInstallation() (*config.Config, error) {
	path := os.Getenv(harnessConfigEnv)
	if path == "" {
		return nil, nil
	}
	return config.Load(path)
}
