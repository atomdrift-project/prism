package main

import "testing"

func TestURLFilename(t *testing.T) {
	const asset = "https://release-assets.githubusercontent.com/github-production-release-asset/1180642359/a0e99ebe-6675-4a33-8552-f9e0e978af7b"
	tests := []struct{ name, arrived, url, want string }{
		{"branch archive", "main", "https://codeload.github.com/sickn33/agentic-awesome-skills/zip/refs/heads/main", "sickn33-agentic-awesome-skills-main.zip"},
		{"short ref", "HEAD", "https://codeload.github.com/3kh0/slick/tar.gz/HEAD", "3kh0-slick-HEAD.tar.gz"},
		{"tag archive", "v1.0.5", "https://codeload.github.com/NousResearch/hermes-agent/tar.gz/refs/tags/v1.0.5", "NousResearch-hermes-agent-v1.0.5.tar.gz"},
		{"branch with a slash", "x", "https://codeload.github.com/o/r/zip/refs/heads/feat/x", "o-r-feat-x.zip"},
		{"archive link", "main.zip", "https://github.com/o/r/archive/refs/heads/main.zip", "o-r-main.zip"},
		{"release asset", "a0e99ebe-6675-4a33-8552-f9e0e978af7b", asset + "?sig=x&response-content-disposition=attachment%3B%20filename%3Dxalgorix-linux-amd64", "xalgorix-linux-amd64"},
		{"release asset naming a path", "a0e99ebe-6675-4a33-8552-f9e0e978af7b", asset + "?response-content-disposition=attachment%3B%20filename%3D%22..%2F..%2Fx%22", "x"},
		{"release asset naming nothing", "a0e99ebe-6675-4a33-8552-f9e0e978af7b", asset + "?response-content-disposition=attachment", "a0e99ebe-6675-4a33-8552-f9e0e978af7b"},
		{"bare word", "latest", "https://api.github.com/repos/0xJacky/nginx-ui/releases/latest", "repos-0xJacky-nginx-ui-releases-latest"},
		{"bare word alone", "install", "https://get.example.sh/install?x=1", "get.example.sh-install"},
		{"its own name", "heart.jar", "https://raw.githubusercontent.com/9yuri-lol/fun-stuff/main/heart.jar", "heart.jar"},
		{"collector's name", "o-r-f6f6868.tar.gz", "https://github.com/o/r/archive/f6f6868.tar.gz", "o-r-f6f6868.tar.gz"},
		{"uploaded, then seen at a URL", "main", "https://example.com/payload.bin", "main"},
		{"no URL", "main", "", "main"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := urlFilename(tt.arrived, tt.url); got != tt.want {
				t.Errorf("urlFilename(%q, %q) = %q, want %q", tt.arrived, tt.url, got, tt.want)
			}
		})
	}
}

func TestVersionedFilename(t *testing.T) {
	const commit = "f6f686855a672e3868d648cef056312392e3a417"
	tests := []struct{ name, file, version, want string }{
		{"extension", "befogbeeabkgikihdaiakpgcfafjfgci.crx", "1.4.0", "befogbeeabkgikihdaiakpgcfafjfgci-1.4.0.crx"},
		{"no extension", "xalgorix-linux-amd64", "v4.6.239", "xalgorix-linux-amd64-v4.6.239"},
		{"dot that is no extension", "PixelFlasher_Ubuntu_24.04", "v9.1", "PixelFlasher_Ubuntu_24.04-v9.1"},
		{"double extension", "source.tar.gz", "2.0.1", "source-2.0.1.tar.gz"},
		{"commit", "o-r-main.zip", commit, "o-r-main-f6f6868.zip"},
		{"commit in full", "o-r-" + commit + ".tar.gz", commit, "o-r-" + commit + ".tar.gz"},
		{"ref with a slash", "tool.zip", "cli/v2", "tool-cli-v2.zip"},
		{"has it", "qwen-code-0.30.8.tgz", "0.30.8", "qwen-code-0.30.8.tgz"},
		{"has it without the v", "r-1.0.5.tar.gz", "v1.0.5", "r-1.0.5.tar.gz"},
		{"has it without the epoch", "libxt6t64_1.3.1-1_arm64.deb", "1:1.3.1-1", "libxt6t64_1.3.1-1_arm64.deb"},
		{"has it without the metadata", "v8.0.4_2Bincompatible.zip", "v8.0.4+incompatible", "v8.0.4_2Bincompatible.zip"},
		{"has it punctuated otherwise", "apps-console-1.2.505-source.tar.gz", "apps/console/1.2.505", "apps-console-1.2.505-source.tar.gz"},
		{"wheel", "pyln_client-25.2-py3-none-any.whl", "25.02", "pyln_client-25.2-py3-none-any.whl"},
		{"dotfile", ".bashrc", "1.2", ".bashrc"},
		{"no version", "tool.zip", "", "tool.zip"},
		{"no name", "", "1.2", ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := versionedFilename(tt.file, tt.version); got != tt.want {
				t.Errorf("versionedFilename(%q, %q) = %q, want %q", tt.file, tt.version, got, tt.want)
			}
		})
	}
}
