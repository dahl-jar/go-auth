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
	repoTop       = "../.."
	moduleDir     = "library"
	testsDir      = "tests"
	mocksDir      = "mocks"
	helperSuffix  = "-test"
	forbiddenDir  = "testdata"
	dotPrefix     = "."
	goSuffix      = ".go"
	testSuffix    = "_test.go"
	folderPattern = "^[a-z]+(-[a-z]+)*$"
	slash         = "/"
	modulePrefix  = moduleDir + slash
	moduleTests   = modulePrefix + testsDir
	storeQueries  = modulePrefix + "postgres-store/queries"
	unitMocks     = testsDir + slash + mocksDir

	goPlacement   = "should keep Go files in the module packages"
	testPlacement = "should keep tests in tests folders"
	noTestdata    = "should reject testdata"
	flatUnits     = "should keep units flat"
	folderNames   = "should use lowercase words joined by hyphens"
)

var rules = [...]string{goPlacement, testPlacement, noTestdata, flatUnits, folderNames}

func TestShouldKeepRepoLayout(t *testing.T) {
	t.Parallel()
	const violation = "%s: %s"
	root, err := filepath.Abs(repoTop)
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
				t.Errorf(violation, relPath, rule)
			}
		})
	}
}

func TestShouldDetectLayoutViolations(t *testing.T) {
	t.Parallel()
	const mismatch = "%s = %v, want %v"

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
					t.Errorf(mismatch, rule, got, want)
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
		approved        = "should accept the approved tree"
		misplacedGo     = "should reject misplaced Go files"
		misplacedTests  = "should reject misplaced tests"
		invalidChildren = "should reject invalid children"
		invalidNames    = "should reject invalid folder names"

		rootGo      = "x.go"
		moduleGo    = "library/x.go"
		dockerGo    = "docker/x.go"
		dockerTest  = "docker/tests/x_test.go"
		nestedTest  = "library/tests/sub/tests/x_test.go"
		sub         = "library/tests/sub"
		subTests    = "library/tests/sub/tests"
		testdata    = "library/testdata"
		extra       = "library/tests/extra"
		nestedUnit  = "library/tests/sub/unit"
		topHelper   = "library/password-test"
		wrongHelper = "library/session/password-test"
		badName     = "docker/bad_name"
	)

	return []layoutCase{
		{name: approved, tree: approvedTree()},
		{
			name: misplacedGo,
			tree: fstest.MapFS{rootGo: {}, moduleGo: {}, dockerGo: {}},
			want: map[string][]string{goPlacement: {dockerGo, moduleGo, rootGo}},
		},
		{
			name: misplacedTests,
			tree: fstest.MapFS{dockerTest: {}, nestedTest: {}},
			want: map[string][]string{
				testPlacement: {dockerTest, nestedTest},
				goPlacement:   {dockerTest},
				flatUnits:     {sub, subTests},
			},
		},
		{
			name: noTestdata,
			tree: fstest.MapFS{testdata: {Mode: fs.ModeDir}},
			want: map[string][]string{noTestdata: {testdata}},
		},
		{
			name: invalidChildren,
			tree: fstest.MapFS{
				extra:       {Mode: fs.ModeDir},
				nestedUnit:  {Mode: fs.ModeDir},
				topHelper:   {Mode: fs.ModeDir},
				wrongHelper: {Mode: fs.ModeDir},
			},
			want: map[string][]string{flatUnits: {topHelper, wrongHelper, extra, sub, nestedUnit}},
		},
		{
			name: invalidNames,
			tree: fstest.MapFS{badName: {Mode: fs.ModeDir}},
			want: map[string][]string{folderNames: {badName}},
		},
	}
}

func approvedTree() fstest.MapFS {
	const (
		readme       = "README.md"
		compose      = "docker/compose.yaml"
		modFile      = "library/go.mod"
		sumFile      = "library/go.sum"
		lintFile     = "library/.golangci.yml"
		layoutFile   = "library/tests/repo_layout_test.go"
		layoutMocks  = "library/tests/mocks"
		hasher       = "library/password/password_hasher.go"
		hasherTest   = "library/password/tests/password_hasher_test.go"
		issuer       = "library/access-token/access_token_issuer.go"
		issuerTest   = "library/access-token/tests/access_token_issuer_test.go"
		service      = "library/session/session_service.go"
		store        = "library/session/session_store.go"
		errorsFile   = "library/session/session_errors.go"
		opaque       = "library/session/opaque_token.go"
		serviceTest  = "library/session/tests/session_service_test.go"
		opaqueTest   = "library/session/tests/opaque_token_test.go"
		userMocks    = "library/session/tests/mocks/user_mocks.go"
		postgres     = "library/postgres-store/postgres_session_store.go"
		schema       = "library/postgres-store/schema.sql"
		query        = "library/postgres-store/queries/read_user.sql"
		postgresTest = "library/postgres-store/tests/postgres_session_store_test.go"
		database     = "library/postgres-store/postgres-store-test/test_database.go"
	)

	return fstest.MapFS{
		readme:       {},
		compose:      {},
		modFile:      {},
		sumFile:      {},
		lintFile:     {},
		layoutFile:   {},
		layoutMocks:  {Mode: fs.ModeDir},
		hasher:       {},
		hasherTest:   {},
		issuer:       {},
		issuerTest:   {},
		service:      {},
		store:        {},
		errorsFile:   {},
		opaque:       {},
		serviceTest:  {},
		opaqueTest:   {},
		userMocks:    {},
		postgres:     {},
		schema:       {},
		query:        {},
		postgresTest: {},
		database:     {},
	}
}

var folderName = regexp.MustCompile(folderPattern)

func walkLayout(tree fs.FS) (map[string][]string, error) {
	findings := make(map[string][]string)
	err := fs.WalkDir(tree, dotPrefix, func(relPath string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if relPath == dotPrefix {
			return nil
		}
		parent := path.Dir(relPath)
		name := entry.Name()
		if !entry.IsDir() {
			checkFile(findings, relPath, parent, name)
			return nil
		}
		if parent == dotPrefix && strings.HasPrefix(name, dotPrefix) {
			return fs.SkipDir
		}
		checkFolder(findings, relPath, name)
		return nil
	})
	return findings, err
}

func checkFolder(findings map[string][]string, relPath, name string) {
	if name == forbiddenDir {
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
	unit, child, _ := strings.Cut(relative, slash)
	inPackage := inside && parent != storeQueries && !strings.HasSuffix(unit, helperSuffix)
	if strings.HasSuffix(name, goSuffix) && !inPackage {
		findings[goPlacement] = append(findings[goPlacement], relPath)
	}
	if strings.HasSuffix(name, testSuffix) && !inTestsFolder(parent, unit, child, inPackage) {
		findings[testPlacement] = append(findings[testPlacement], relPath)
	}
}

func inTestsFolder(parent, unit, child string, inPackage bool) bool {
	if parent == moduleTests {
		return true
	}
	return inPackage && unit != testsDir && child == testsDir
}

func allowedChild(relPath string) bool {
	relative, inside := strings.CutPrefix(relPath, modulePrefix)
	if !inside || relPath == storeQueries {
		return true
	}
	unit, child, nested := strings.Cut(relative, slash)
	if !nested {
		return !strings.HasSuffix(unit, helperSuffix)
	}
	if unit == testsDir {
		return child == mocksDir
	}
	return child == testsDir || child == unitMocks || child == unit+helperSuffix
}
