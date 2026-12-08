package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestGenDocsCardsCLI(t *testing.T) {
	t.Chdir(filepath.Join("..", ".."))

	t.Run("check reference", func(t *testing.T) {
		require.NoError(t, run([]string{"--check-reference"}))
	})

	t.Run("show rich card", func(t *testing.T) {
		require.NoError(t, run([]string{"--show", "wan_speed_test", "--style", "rich"}))
	})

	t.Run("show extra recipe card", func(t *testing.T) {
		require.NoError(t, run([]string{"--show", "recipe_diff_http_expiring", "--style", "default"}))
	})

	t.Run("dump json", func(t *testing.T) {
		outPath := filepath.Join(t.TempDir(), "catalog.json")
		require.NoError(t, run([]string{"--dump-json", outPath}))

		raw, err := os.ReadFile(outPath) // #nosec G304 -- test reads file written to t.TempDir().
		require.NoError(t, err)

		var payload map[string]any
		require.NoError(t, json.Unmarshal(raw, &payload))
		assert.GreaterOrEqual(t, len(payload), 39)
	})

	t.Run("invalid invocations", func(t *testing.T) {
		cases := [][]string{
			nil,
			{"--unknown-flag"},
			{"--check-reference", "--show", "wan_speed_test"},
			{"--show", "wan_speed_test", "--style", "invalid"},
			{"--show", "no_such_tool"},
		}
		for _, args := range cases {
			require.Error(t, run(args))
		}
	})
}
