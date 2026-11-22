package cmd

import (
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
)

// TestConfigContract runs every file under tests/contract/configs through the
// same entry point as `barbacana --validate`. Files in must-load/ have to
// load. Files in must-fail/ have to be rejected, with an error that contains
// the text after "# expect-error:" on their first line. The files are
// expectations: see tests/contract/README.md before changing any of them.
func TestConfigContract(t *testing.T) {
	root, err := filepath.Abs(filepath.Join("..", "tests", "contract"))
	if err != nil {
		t.Fatal(err)
	}
	// Configs refer to fixtures (OpenAPI specs) relative to tests/contract.
	t.Chdir(root)

	for _, verdict := range []string{"must-load", "must-fail"} {
		files, err := filepath.Glob(filepath.Join(root, "configs", verdict, "*.yaml"))
		if err != nil {
			t.Fatal(err)
		}
		sort.Strings(files)
		if len(files) == 0 {
			t.Fatalf("no configs found in %s", verdict)
		}
		for _, file := range files {
			t.Run(verdict+"/"+filepath.Base(file), func(t *testing.T) {
				err := runValidate(file)
				if verdict == "must-load" {
					if err != nil {
						t.Fatalf("config must load but was rejected: %v", err)
					}
					return
				}
				want := expectedError(t, file)
				if err == nil {
					t.Fatalf("config must be rejected (expect-error %q) but it loaded", want)
				}
				if !strings.Contains(err.Error(), want) {
					t.Fatalf("error does not contain %q:\n%v", want, err)
				}
			})
		}
	}
}

func expectedError(t *testing.T, file string) string {
	t.Helper()
	raw, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	first, _, _ := strings.Cut(string(raw), "\n")
	want, ok := strings.CutPrefix(first, "# expect-error:")
	want = strings.TrimSpace(want)
	if !ok || want == "" {
		t.Fatalf("first line of %s must be \"# expect-error: <substring>\"", file)
	}
	return want
}
