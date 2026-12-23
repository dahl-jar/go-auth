package postgresstoretest

import (
	"io/fs"
	"os"
	"path/filepath"
	"testing"

	testlogs "github.com/dahl-jar/go-auth/library/internal/test-logs"
)

const (
	upgradesDir = "../../upgrades"
	baseline    = "0000_session.sql"
)

func Upgrades(t *testing.T) []string {
	t.Helper()
	entries, err := os.ReadDir(upgradesDir)
	testlogs.Must(t, err)
	var scripts []string
	for _, entry := range entries {
		if entry.Type().IsRegular() && filepath.Ext(entry.Name()) == ".sql" {
			scripts = append(scripts, entry.Name())
		}
	}
	if len(scripts) <= 1 || scripts[0] != baseline {
		t.Fatal("missing baseline or upgrade")
	}
	return scripts
}

func ScriptText(t *testing.T, name string) string {
	t.Helper()
	script, err := fs.ReadFile(os.DirFS(upgradesDir), name)
	testlogs.Must(t, err)
	return string(script)
}
