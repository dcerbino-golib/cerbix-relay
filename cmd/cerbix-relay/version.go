package main

import (
	"runtime"
	"runtime/debug"
	"strings"
)

// version is injected at build time, for example:
//
//	go build -ldflags "-X main.version=vX.Y.Z" ./cmd/cerbix-relay
//
// Without injection a clean tagged module version from the build information
// is used, otherwise "dev". No release has been published.
var version string

// versionString reports the version, the VCS revision recorded by the Go
// toolchain (if any) and the Go version. It never runs a subprocess.
func versionString() string {
	return format(version, readBuildInfo())
}

type buildFacts struct {
	module, revision string
	modified         bool
}

func readBuildInfo() buildFacts {
	var b buildFacts
	info, ok := debug.ReadBuildInfo()
	if !ok {
		return b
	}
	b.module = info.Main.Version
	for _, s := range info.Settings {
		switch s.Key {
		case "vcs.revision":
			b.revision = s.Value
		case "vcs.modified":
			b.modified = s.Value == "true"
		}
	}
	return b
}

func format(injected string, b buildFacts) string {
	v := injected
	if v == "" {
		v = "dev"
		// Only a clean tagged module version is shown; Go pseudo-versions
		// (v0.0.0-<time>-<rev>, +dirty) are development builds.
		if b.module != "" && b.module != "(devel)" && !strings.ContainsAny(b.module, "-+") {
			v = b.module
		}
	}
	out := []string{"cerbix-relay " + v}
	if b.revision != "" {
		r := b.revision
		if len(r) > 12 {
			r = r[:12]
		}
		if b.modified {
			r += "-dirty"
		}
		out = append(out, "revision "+r)
	}
	out = append(out, runtime.Version(), runtime.GOOS+"/"+runtime.GOARCH)
	return strings.Join(out, " ")
}
