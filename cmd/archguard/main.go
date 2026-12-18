package main

import (
	"encoding/base64"
	"encoding/json"
	"flag"
	"fmt"
	"os"

	"github.com/nathan77886/xkit/archtest"
)

// Encoded public-repo desensitization tokens (base64 so this source file never
// contains forbidden literals).
var defaultEncodedForbiddenTokens = []string{
	"dW5pZnVu",
	"bmF0aGFuLWNsdWI=",
	"bmF0aGFuY2x1Yg==",
	"dGd3cw==",
	"dGdzYWZl",
	"dGdnYW1l",
	"aHgtZ2FtZQ==",
	"aHgtYml6",
	"angtZ2FtZQ==",
	"d2FuZ2h1",
	"YmFvd2FuZw==",
	"bml4aWFuZw==",
	"eXlwYXk=",
	"a2twYXk=",
	"b2twYXk=",
	"YW5vbnk=",
	"Y2FzaGllcg==",
	"aG9uZ2Jhbw==",
	"cmVkcGFja2V0",
	"dHJvbnRyYW5zZmVy",
	"dG9udHJhbnNmZXI=",
	"dXNkdA==",
	"dHJ4",
}

func decodeTokens(encoded []string) []string {
	out := make([]string, 0, len(encoded))
	for _, item := range encoded {
		raw, err := base64.StdEncoding.DecodeString(item)
		if err == nil && len(raw) > 0 {
			out = append(out, string(raw))
		}
	}
	return out
}

func main() {
	root := flag.String("root", ".", "repository root directory")
	configPath := flag.String("config", "", "optional JSON config path")
	baselinePath := flag.String("baseline", "", "optional ratchet baseline JSON path")
	writeBaseline := flag.String("write-baseline", "", "write current violations as ratchet baseline JSON")
	desensitize := flag.Bool("desensitize", true, "enable built-in public-repo desensitization token scan")
	flag.Parse()

	cfg := archtest.DefaultConfig(*root)
	if *configPath != "" {
		raw, err := os.ReadFile(*configPath)
		if err != nil {
			fmt.Fprintf(os.Stderr, "archguard: read config: %v\n", err)
			os.Exit(2)
		}
		if err := json.Unmarshal(raw, &cfg); err != nil {
			fmt.Fprintf(os.Stderr, "archguard: parse config: %v\n", err)
			os.Exit(2)
		}
		if cfg.RootDir == "" {
			cfg.RootDir = *root
		}
	}
	if *baselinePath != "" {
		cfg.BaselinePath = *baselinePath
	}
	if *desensitize {
		cfg.ForbiddenTokens = append(cfg.ForbiddenTokens, decodeTokens(defaultEncodedForbiddenTokens)...)
	}

	if *writeBaseline != "" {
		cfgNoBase := cfg
		cfgNoBase.BaselinePath = ""
		violations, err := archtest.Run(cfgNoBase)
		if err != nil {
			fmt.Fprintf(os.Stderr, "archguard: %v\n", err)
			os.Exit(2)
		}
		b := archtest.BuildBaseline(violations)
		if err := archtest.WriteBaseline(*writeBaseline, b); err != nil {
			fmt.Fprintf(os.Stderr, "archguard: write baseline: %v\n", err)
			os.Exit(2)
		}
		fmt.Printf("archguard: wrote baseline with %d violations to %s\n", len(violations), *writeBaseline)
		return
	}

	violations, err := archtest.Run(cfg)
	if err != nil {
		fmt.Fprintf(os.Stderr, "archguard: %v\n", err)
		os.Exit(2)
	}
	if len(violations) > 0 {
		for _, v := range violations {
			fmt.Fprintln(os.Stderr, v.String())
		}
		fmt.Fprintf(os.Stderr, "archguard: found %d violation(s)\n", len(violations))
		os.Exit(1)
	}
	fmt.Println("archguard: OK (0 violations)")
}
