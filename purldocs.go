package main

import (
	"html/template"
	"net/http"
)

// purlTemplate renders the page of package stores: which have a PURL here, and
// one to try from each.
var purlTemplate *template.Template

// purlStore is one package store forager collects from.
type purlStore struct {
	Name string
	// Examples are PURLs the index answers: one, or two where one spelling
	// does not show the whole form.
	Examples []purlExample
}

// purlExample is a PURL as a person would type it.
type purlExample string

// Href is the example's own page, where pasting it in the search box leads.
func (p purlExample) Href() string {
	_, base, version := normalizePURL(string(p))
	return purlPageURL(base, version)
}

// purlEcosystem is a language, system or application, and the stores that
// serve it.
type purlEcosystem struct {
	Name   string
	Stores []purlStore
}

// purlFamily is one card of the page: ecosystems of a kind.
type purlFamily struct {
	ID, Name   string
	Ecosystems []purlEcosystem
}

type purlPageData struct {
	Nonce       string // script-src nonce
	StyleNonce  string // style-src nonce
	BuildCommit string
	Families    []purlFamily
	Chrome      chrome
	Stores      int
}

// purlFamilies lists every store forager polls (pkg/goodfeed's Sources) whose
// packages are filed under a PURL, and no other. A store is left out until the
// index holds something under its PURL, so that no example opens an empty page.
//
// Beamline's purls.js documents the same stores for API callers: change one,
// change both.
var purlFamilies = []purlFamily{
	{"languages", "Languages", []purlEcosystem{
		{".NET", []purlStore{{"NuGet", []purlExample{"pkg:nuget/TUnit"}}}},
		{"Dart", []purlStore{{"pub.dev", []purlExample{"pkg:pub/http"}}}},
		{"Elixir and Erlang", []purlStore{{"Hex", []purlExample{"pkg:hex/phoenix"}}}},
		{"Go", []purlStore{{"Go modules", []purlExample{"pkg:golang/golang.org/x/crypto", "pkg:golang/github.com/gin-gonic/gin"}}}},
		{"Java and Clojure", []purlStore{
			{"Maven Central", []purlExample{"pkg:maven/com.google.guava/guava"}},
			{"Clojars", []purlExample{"pkg:clojars/ring"}},
		}},
		{"JavaScript", []purlStore{
			{"npm", []purlExample{"pkg:npm/axios", "pkg:npm/@types/node"}},
			{"JSR", []purlExample{"pkg:jsr/@std/async"}},
			{"Appflare", []purlExample{"pkg:appflare/rdyrct"}},
		}},
		{"Perl", []purlStore{{"CPAN", []purlExample{"pkg:cpan/Moose"}}}},
		{"PHP", []purlStore{{"Packagist", []purlExample{"pkg:composer/laravel/framework"}}}},
		{"Python", []purlStore{
			{"PyPI", []purlExample{"pkg:pypi/requests"}},
			{"conda-forge", []purlExample{"pkg:conda/numpy"}},
		}},
		{"R", []purlStore{{"CRAN", []purlExample{"pkg:cran/ggplot2"}}}},
		{"Ruby", []purlStore{{"RubyGems", []purlExample{"pkg:gem/rails"}}}},
		{"Rust", []purlStore{{"crates.io", []purlExample{"pkg:cargo/tokio"}}}},
	}},
	{"systems", "Operating systems", []purlEcosystem{
		{"Alpine", []purlStore{{"Alpine packages", []purlExample{"pkg:apk/alpine/curl"}}}},
		{"Arch", []purlStore{
			{"Arch packages", []purlExample{"pkg:alpm/arch/curl"}},
			{"AUR", []purlExample{"pkg:alpm/aur/yay"}},
		}},
		{"Debian", []purlStore{{"Debian packages", []purlExample{"pkg:deb/debian/git"}}}},
		{"Fedora", []purlStore{
			{"Fedora packages", []purlExample{"pkg:rpm/fedora/curl"}},
			{"RPM Fusion", []purlExample{"pkg:rpm/rpmfusion/ffmpeg"}},
		}},
		{"FreeBSD", []purlStore{{"FreeBSD packages", []purlExample{"pkg:freebsd/vim"}}}},
		{"Linux", []purlStore{{"Snap Store", []purlExample{"pkg:snap/firefox"}}}},
		{"macOS", []purlStore{
			{"Homebrew formulae", []purlExample{"pkg:brew/netlify-cli"}},
			{"Homebrew casks", []purlExample{"pkg:brew/homebrew/cask/firefox"}},
			{"MacPorts", []purlExample{"pkg:macports/curl"}},
			{"Nixpkgs", []purlExample{"pkg:nix/curl"}},
			{"aqua", []purlExample{"pkg:aqua/cli/cli"}},
			{"asdf", []purlExample{"pkg:asdf/nodejs"}},
		}},
		{"NetBSD", []purlStore{{"pkgsrc", []purlExample{"pkg:netbsd/curl"}}}},
		{"OpenBSD", []purlStore{{"OpenBSD packages", []purlExample{"pkg:openbsd/vim"}}}},
		{"openSUSE", []purlStore{{"openSUSE packages", []purlExample{"pkg:rpm/opensuse/curl"}}}},
		{"Ubuntu", []purlStore{{"Ubuntu packages", []purlExample{"pkg:deb/ubuntu/curl"}}}},
		{"Wolfi", []purlStore{{"Wolfi packages", []purlExample{"pkg:apk/wolfi/curl"}}}},
	}},
	{"extensions", "Extensions and plugins", []purlEcosystem{
		{"Chrome", []purlStore{{"Chrome Web Store", []purlExample{"pkg:chrome-extension/cjpalhdlnbpafiamejdnhcphjbkeiagm"}}}},
		{"Firefox", []purlStore{{"Firefox Add-ons", []purlExample{"pkg:firefox/ublock-origin"}}}},
		{"JetBrains", []purlStore{{"JetBrains Marketplace", []purlExample{"pkg:jetbrains/org.jetbrains.kotlin"}}}},
		{"VS Code", []purlStore{
			{"Visual Studio Marketplace", []purlExample{"pkg:vscode-extension/ms-python/python"}},
			{"Open VSX", []purlExample{"pkg:vscode-extension/redhat/java?repository_url=https://open-vsx.org"}},
			{"Cursor", []purlExample{"pkg:vscode-extension/anthropic/claude-code?repository_url=https://marketplace.cursorapi.com"}},
		}},
		{"WordPress", []purlStore{{"WordPress plugins", []purlExample{"pkg:wordpress/woocommerce"}}}},
	}},
	{"ai", "AI", []purlEcosystem{
		{"Agent skills", []purlStore{{"ClawHub", []purlExample{"pkg:clawhub/steipete/github"}}}},
		{"ComfyUI", []purlStore{{"Comfy Registry", []purlExample{"pkg:comfyui/comfyui-impact-pack"}}}},
		{"Dify", []purlStore{{"Dify Marketplace", []purlExample{"pkg:dify/langgenius/openai"}}}},
		{"Models", []purlStore{
			{"Hugging Face", []purlExample{"pkg:huggingface/google-bert/bert-base-uncased"}},
			{"Ollama", []purlExample{"pkg:ollama/timdedid/qwen3-1.7b-cyber"}},
		}},
	}},
	{"source", "Source and infrastructure", []purlEcosystem{
		{"Containers", []purlStore{{"Docker Hub", []purlExample{"pkg:oci/nginx?repository_url=docker.io/library/nginx"}}}},
		{"GitHub", []purlStore{{"Repositories, releases, actions", []purlExample{"pkg:github/actions/checkout"}}}},
		{"Terraform", []purlStore{{"Terraform Registry", []purlExample{"pkg:terraform/hashicorp/google"}}}},
	}},
}

func handlePURLs(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Link", fontPreloadLink)
	data := purlPageData{
		Nonce:       nonceFor(r),
		StyleNonce:  styleNonceFor(r),
		BuildCommit: buildCommit,
		Chrome:      newChrome(r, ""),
		Families:    purlFamilies,
	}
	for _, f := range purlFamilies {
		for _, e := range f.Ecosystems {
			data.Stores += len(e.Stores)
		}
	}
	if err := purlTemplate.Execute(w, data); err != nil {
		logger.Error("template execution failed", "template", "purl", "error", err)
	}
}
