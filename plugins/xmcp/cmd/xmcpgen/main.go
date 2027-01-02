package main

import (
	"flag"
	"fmt"
	"os"
	"strings"

	"github.com/nathan77886/xkit/plugins/xmcp/xmcpgen"
)

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintf(os.Stderr, "%v\n", err)
		os.Exit(1)
	}
}

func run(args []string) error {
	fs := flag.NewFlagSet("xmcpgen", flag.ContinueOnError)
	modelsFlag := fs.String("models", "", "comma-separated Go model directories to scan")
	recursive := fs.Bool("recursive", false, "recursively scan model directories")
	outFile := fs.String("out", "", "output Go file path")
	pkgName := fs.String("pkg", "", "Go package name for the generated file")
	varName := fs.String("var", "Catalog", "exported SchemaCatalog variable name")
	defaultSchema := fs.String("schema", "", "default SQL schema name")
	strictAllowlist := fs.Bool("strict-allowlist", false, "set StrictAllowlist=true on generated catalog")
	strictSensitive := fs.Bool("strict-sensitive", true, "fail when sensitive-looking columns lack explicit access labels")
	policyFile := fs.String("policy", "", "optional sidecar JSON policy file")
	checkMode := fs.Bool("check", false, "verify sensitive-column gates and check generated file for drift without writing")

	if err := fs.Parse(args); err != nil {
		return err
	}

	var dirs []string
	for _, part := range strings.Split(*modelsFlag, ",") {
		if trimmed := strings.TrimSpace(part); trimmed != "" {
			dirs = append(dirs, trimmed)
		}
	}
	if len(dirs) == 0 {
		return fmt.Errorf("xmcpgen: -models is required")
	}
	if strings.TrimSpace(*outFile) == "" {
		return fmt.Errorf("xmcpgen: -out is required")
	}
	if strings.TrimSpace(*pkgName) == "" {
		return fmt.Errorf("xmcpgen: -pkg is required")
	}

	cfg := xmcpgen.Config{
		ModelDirs:            dirs,
		Recursive:            *recursive,
		OutFile:              *outFile,
		PackageName:          *pkgName,
		VarName:              *varName,
		DefaultSchema:        *defaultSchema,
		StrictAllowlist:      *strictAllowlist,
		StrictSensitiveCheck: strictSensitive,
		PolicyFile:           *policyFile,
	}

	if *checkMode {
		return xmcpgen.Verify(cfg)
	}
	return xmcpgen.Generate(cfg)
}
