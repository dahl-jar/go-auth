package layouttests

import (
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"testing/fstest"
)

const (
	testsDir      = "tests"
	mocksDir      = "mocks"
	helperSuffix  = "-test"
	folderPattern = "^[a-z]+(-[a-z]+)*$"
	modulePrefix  = "library/"
	queriesDir    = "queries"
	mockPath      = testsDir + "/" + mocksDir

	goPlacement   = "should keep Go files in the module packages"
	testPlacement = "should keep tests in tests folders"
	noTestdata    = "should reject testdata"
	flatUnits     = "should keep units flat"
	folderNames   = "should use lowercase words joined by hyphens"
)

var rules = [...]string{goPlacement, testPlacement, noTestdata, flatUnits, folderNames}

func TestShouldKeepRepoLayout(t *testing.T) {
	t.Parallel()
	root, err := filepath.Abs("../..")
	if err != nil {
		t.Fatal(err)
	}

	findings, err := walkLayout(os.DirFS(root))
	if err != nil {
		t.Fatal(err)
	}

	for _, rule := range rules {
		t.Run(rule, func(t *testing.T) {
			t.Parallel()
			for _, relPath := range findings[rule] {
				t.Errorf("%s: %s", relPath, rule)
			}
		})
	}
}

func TestShouldDetectLayoutViolations(t *testing.T) {
	t.Parallel()

	for _, row := range layoutCases() {
		t.Run(row.name, func(t *testing.T) {
			t.Parallel()
			findings, err := walkLayout(row.tree)
			if err != nil {
				t.Fatal(err)
			}

			for _, rule := range rules {
				got, want := findings[rule], row.want[rule]
				if !slices.Equal(got, want) {
					t.Errorf("%s = %v, want %v", rule, got, want)
				}
			}
		})
	}
}

type layoutCase struct {
	name string
	tree fstest.MapFS
	want map[string][]string
}

func layoutCases() []layoutCase {
	const (
		mockGo      = "library/session/tests/mocks/queries/x.go"
		helperGo    = "library/postgres-store/postgres-store-test/queries/x.go"
		storeGo     = "library/postgres-store/queries/x.go"
		rootGo      = "x.go"
		moduleGo    = "library/x.go"
		dockerGo    = "docker/x.go"
		dockerTest  = "docker/tests/x_test.go"
		nestedTest  = "library/tests/sub/tests/x_test.go"
		sub         = "library/tests/sub"
		testdata    = "library/testdata"
		extra       = "library/tests/extra"
		nestedUnit  = "library/tests/sub/unit"
		topHelper   = "library/password-test"
		wrongHelper = "library/session/password-test"
		badName     = "docker/bad_name"
	)

	return []layoutCase{
		{name: "should accept the approved tree", tree: approvedTree()},
		{
			name: "should reject misplaced Go files",
			tree: fstest.MapFS{rootGo: {}, moduleGo: {}, dockerGo: {}, mockGo: {}, helperGo: {}, storeGo: {}},
			want: map[string][]string{goPlacement: {dockerGo, helperGo, storeGo, mockGo, moduleGo, rootGo}},
		},
		{
			name: "should reject misplaced tests",
			tree: fstest.MapFS{dockerTest: {}, nestedTest: {}},
			want: map[string][]string{
				testPlacement: {dockerTest, nestedTest},
				goPlacement:   {dockerTest},
				flatUnits:     {sub, "library/tests/sub/tests"},
			},
		},
		{
			name: noTestdata,
			tree: fstest.MapFS{testdata: {Mode: fs.ModeDir}},
			want: map[string][]string{noTestdata: {testdata}},
		},
		{
			name: "should reject invalid children",
			tree: fstest.MapFS{
				extra:       {Mode: fs.ModeDir},
				nestedUnit:  {Mode: fs.ModeDir},
				topHelper:   {Mode: fs.ModeDir},
				wrongHelper: {Mode: fs.ModeDir},
			},
			want: map[string][]string{flatUnits: {topHelper, wrongHelper, extra, sub, nestedUnit}},
		},
		{
			name: "should reject invalid folder names",
			tree: fstest.MapFS{badName: {Mode: fs.ModeDir}},
			want: map[string][]string{folderNames: {badName}},
		},
	}
}

func approvedTree() fstest.MapFS {
	return fstest.MapFS{
		"README.md":                                                        {},
		"docker/compose.yaml":                                              {},
		"library/go.mod":                                                   {},
		"library/go.sum":                                                   {},
		"library/.golangci.yml":                                            {},
		"library/tests/repo_layout_test.go":                                {},
		"library/tests/mocks":                                              {Mode: fs.ModeDir},
		"library/password/password_hasher.go":                              {},
		"library/password/tests/password_hasher_test.go":                   {},
		"library/access-token/access_token_issuer.go":                      {},
		"library/access-token/tests/access_token_issuer_test.go":           {},
		"library/session/session_service.go":                               {},
		"library/session/session_store.go":                                 {},
		"library/session/session_errors.go":                                {},
		"library/session/opaque_token.go":                                  {},
		"library/session/tests/session_service_test.go":                    {},
		"library/session/tests/opaque_token_test.go":                       {},
		"library/session/tests/mocks/user_mocks.go":                        {},
		"library/session/tests/mocks/query_mocks.go":                       {},
		"library/session/tests/mocks/queries/read_rows.sql":                {},
		"library/postgres-store/tests/mocks/query_mocks.go":                {},
		"library/postgres-store/tests/mocks/queries/read_user.sql":         {},
		"library/postgres-store/postgres-store-test/queries/seed_user.sql": {},
		"library/postgres-store/postgres_session_store.go":                 {},
		"library/postgres-store/schema.sql":                                {},
		"library/postgres-store/queries/read_user.sql":                     {},
		"library/postgres-store/tests/postgres_session_store_test.go":      {},
		"library/postgres-store/postgres-store-test/test_database.go":      {},
	}
}

var folderName = regexp.MustCompile(folderPattern)

func walkLayout(tree fs.FS) (map[string][]string, error) {
	findings := make(map[string][]string)
	err := fs.WalkDir(tree, ".", func(relPath string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if relPath == "." {
			return nil
		}
		parent := path.Dir(relPath)
		name := entry.Name()
		if !entry.IsDir() {
			checkFile(findings, relPath, parent, name)
			return nil
		}
		if parent == "." && strings.HasPrefix(name, ".") {
			return fs.SkipDir
		}
		checkFolder(findings, relPath, name)
		return nil
	})
	return findings, err
}

func checkFolder(findings map[string][]string, relPath, name string) {
	if name == "testdata" {
		findings[noTestdata] = append(findings[noTestdata], relPath)
	}
	if !allowedChild(relPath) {
		findings[flatUnits] = append(findings[flatUnits], relPath)
	}
	if !folderName.MatchString(name) {
		findings[folderNames] = append(findings[folderNames], relPath)
	}
}

func checkFile(findings map[string][]string, relPath, parent, name string) {
	relative, inside := strings.CutPrefix(parent, modulePrefix)
	unit, child, _ := strings.Cut(relative, "/")
	inPackage := inside && !queryFolder(unit, child) && !strings.HasSuffix(unit, helperSuffix)
	if strings.HasSuffix(name, ".go") && !inPackage {
		findings[goPlacement] = append(findings[goPlacement], relPath)
	}
	if strings.HasSuffix(name, "_test.go") && !inTestsFolder(parent, unit, child, inPackage) {
		findings[testPlacement] = append(findings[testPlacement], relPath)
	}
}

func inTestsFolder(parent, unit, child string, inPackage bool) bool {
	if parent == modulePrefix+testsDir {
		return true
	}
	return inPackage && unit != testsDir && child == testsDir
}

func allowedChild(relPath string) bool {
	relative, inside := strings.CutPrefix(relPath, modulePrefix)
	if !inside {
		return true
	}
	unit, child, nested := strings.Cut(relative, "/")
	if !nested {
		return !strings.HasSuffix(unit, helperSuffix)
	}
	if unit == testsDir {
		return child == mocksDir
	}
	return child == testsDir || child == mockPath || child == unit+helperSuffix || queryFolder(unit, child)
}

func queryFolder(unit, child string) bool {
	return unit == "postgres-store" && child == queriesDir || child == mockPath+"/"+queriesDir || child == unit+helperSuffix+"/"+queriesDir
}
