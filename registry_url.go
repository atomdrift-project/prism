package main

import (
	"net/url"
	"strings"

	"github.com/atomdrift-project/hopper/pkgparse"
)

// registryPage addresses the page a store has about a package: never a
// download.
type registryPage struct {
	// page is the package's page. {name} stands for the package's name and
	// {id} for the same with dots between its parts, as extension
	// marketplaces spell it.
	page string
	// pin joins a version to the end of page, where the store has a page for
	// each release. Empty where it does not.
	pin string
}

// registryPages holds each store's page under the source hopper names it by
// (pkgparse.Source), or under its host for an extension marketplace a
// repository_url picks. A key ending in "/" is for names in parts, where the
// store addresses those differently. A store with no page for a package has a
// search for its name, or its recipe.
var registryPages = map[string]registryPage{
	// Languages.
	"cargo":             {"https://crates.io/crates/{name}", "/"},
	"clojars":           {"https://clojars.org/{name}", "/versions/"},
	"composer":          {"https://packagist.org/packages/{name}", "#"},
	"conda":             {"https://anaconda.org/conda-forge/{name}", "/files?version="},
	"cpan":              {"https://metacpan.org/dist/{name}", ""},
	"cran":              {"https://cran.r-project.org/package={name}", ""},
	"gem":               {"https://rubygems.org/gems/{name}", "/versions/"},
	"golang":            {"https://pkg.go.dev/{name}", "@"},
	"hackage":           {"https://hackage.haskell.org/package/{name}", "-"},
	"hex":               {"https://hex.pm/packages/{name}", "/"},
	"jsr":               {"https://jsr.io/{name}", "@"},
	"luarocks":          {"https://luarocks.org/search?q={name}", ""},
	"luarocks/":         {"https://luarocks.org/modules/{name}", "/"},
	"maven":             {"https://central.sonatype.com/artifact/{name}", "/"},
	"npm":               {"https://www.npmjs.com/package/{name}", "/v/"},
	"nuget":             {"https://www.nuget.org/packages/{name}", "/"},
	"powershellgallery": {"https://www.powershellgallery.com/packages/{name}", "/"},
	"pub":               {"https://pub.dev/packages/{name}", "/versions/"},
	"pypi":              {"https://pypi.org/project/{name}", "/"},
	"appflare":          {"https://appflare.dev/apps/{name}/", ""},

	// Operating systems.
	"alpine":        {"https://pkgs.alpinelinux.org/packages?name={name}", ""},
	"aqua":          {"https://github.com/aquaproj/aqua-registry/tree/main/pkgs/{name}", ""},
	"arch":          {"https://archlinux.org/packages/?name={name}", ""},
	"asdf":          {"https://github.com/asdf-vm/asdf-plugins/blob/master/plugins/{name}", ""},
	"aur":           {"https://aur.archlinux.org/packages/{name}", ""},
	"chocolatey":    {"https://community.chocolatey.org/packages/{name}", "/"},
	"debian":        {"https://packages.debian.org/{name}", ""},
	"fedora":        {"https://packages.fedoraproject.org/search?query={name}", ""},
	"freebsd":       {"https://ports.freebsd.org/cgi/ports.cgi?query={name}&stype=name", ""},
	"freebsd/":      {"https://www.freshports.org/{name}", ""},
	"gentoo":        {"https://gpo.zugaina.org/{name}", ""}, // overlays too
	"homebrew":      {"https://formulae.brew.sh/formula/{name}", ""},
	"homebrew-cask": {"https://formulae.brew.sh/cask/{name}", ""},
	"macports":      {"https://ports.macports.org/port/{name}", ""},
	"netbsd":        {"https://pkgsrc.se/search.php?so={name}", ""},
	"netbsd/":       {"https://pkgsrc.se/{name}", ""},
	"nixpkgs":       {"https://search.nixos.org/packages?show={name}&query={name}", ""},
	"openbsd":       {"https://openports.pl/search?pkgname={name}", ""},
	"openbsd/":      {"https://openports.pl/path/{name}", ""},
	"opensuse":      {"https://software.opensuse.org/package/{name}", ""},
	"rpmfusion":     {"https://github.com/rpmfusion/{name}", ""},
	"scoop":         {"https://scoop.sh/#/apps?q={name}", ""},
	"snap":          {"https://snapcraft.io/{name}", ""},
	"ubuntu":        {"https://packages.ubuntu.com/{name}", ""},
	"winget":        {"https://github.com/microsoft/winget-pkgs/tree/master/manifests/{name}", "/"},
	"wolfi":         {"https://github.com/wolfi-dev/os/blob/main/{name}.yaml", ""},

	// Extensions and plugins.
	"chrome":                    {"https://chromewebstore.google.com/detail/{name}", ""},
	"edge":                      {"https://microsoftedge.microsoft.com/addons/detail/{name}", ""},
	"firefox":                   {"https://addons.mozilla.org/firefox/addon/{name}", ""},
	"jetbrains":                 {"https://plugins.jetbrains.com/plugin/index?xmlId={name}", ""},
	"marketplace.cursorapi.com": {"https://marketplace.cursorapi.com/items?itemName={id}", ""},
	"open-vsx.org":              {"https://open-vsx.org/extension/{name}", "/"},
	"vscode":                    {"https://marketplace.visualstudio.com/items?itemName={id}", ""},
	"wordpress":                 {"https://wordpress.org/plugins/{name}", ""},

	// AI, source and infrastructure.
	"clawhub":     {"https://clawhub.ai/skills?q={name}", ""},
	"clawhub/":    {"https://clawhub.ai/{name}", ""},
	"comfyui":     {"https://registry.comfy.org/nodes/{name}", ""},
	"dify":        {"https://marketplace.dify.ai/plugin/{name}", ""},
	"github":      {"https://github.com/{name}", "/tree/"}, // a tag or a commit
	"huggingface": {"https://huggingface.co/{name}", "/tree/"},
	"ollama":      {"https://ollama.com/{name}", ""},
	"terraform":   {"https://registry.terraform.io/providers/{name}", "/"},
}

// registryURL is the page about a package on its own registry: the release's
// where the store has one for each, else the package's. It is "" for a store
// registryPages does not hold, and for a coordinate whose qualifiers name a
// registry we do not know.
func registryURL(base, version string) string {
	rest, ok := strings.CutPrefix(purlDisplayString(base), "pkg:")
	if !ok || strings.Contains(rest, "#") {
		return ""
	}
	rest, quals, qualified := strings.Cut(rest, "?")
	typ, name, ok := strings.Cut(rest, "/")
	if !ok || name == "" {
		return ""
	}
	key := pkgparse.Source(base)
	if qualified {
		q, err := url.ParseQuery(quals)
		if err != nil {
			return ""
		}
		repo := q.Get("repository_url")
		switch typ {
		case "oci":
			return imageURL(repo)
		case "vscode-extension":
			u, err := url.Parse(repo)
			if err != nil {
				return ""
			}
			key = u.Host
		default:
			return ""
		}
	}

	switch typ {
	case "deb", "rpm", "apk", "alpm":
		// The distro is the key already.
		_, name, _ = strings.Cut(name, "/")
	case "brew":
		name = strings.TrimPrefix(name, "homebrew/cask/")
		if strings.Contains(name, "/") {
			return "" // someone's own tap, which Homebrew has no page for
		}
	case "jsr":
		// purlDisplayString spells only npm's scopes with their @.
		name = strings.Replace(name, "%40", "@", 1)
	case "winget":
		// Git.Git is filed under g/Git/Git.
		name = strings.ToLower(name[:1]) + "/" + strings.ReplaceAll(name, ".", "/")
	default:
	}
	if name == "" {
		return ""
	}

	p, ok := registryPages[key+"/"]
	if !ok || !strings.Contains(name, "/") {
		p, ok = registryPages[key]
	}
	if !ok {
		return ""
	}
	page := strings.NewReplacer("{name}", name, "{id}", strings.ReplaceAll(name, "/", ".")).Replace(p.page)
	if version == "" || p.pin == "" {
		return page
	}
	// A version reaches here as its store writes it or as a PURL spells it.
	// Escaped for a query, it is safe in a path too.
	return page + p.pin + url.QueryEscape(pkgparse.DecodeVersion(version))
}

// imageURL is the page about a container image, given its repository
// ("docker.io/library/nginx"), or "" for a registry without one.
func imageURL(repo string) string {
	host, path, ok := strings.Cut(repo, "/")
	if !ok || path == "" {
		return ""
	}
	u := url.URL{Scheme: "https", Host: host}
	switch host {
	case "docker.io":
		u.Host, u.Path = "hub.docker.com", "/r/"+path
		if official, ok := strings.CutPrefix(path, "library/"); ok {
			u.Path = "/_/" + official
		}
	case "ghcr.io":
		u.Path = "/" + path
	case "quay.io":
		u.Path = "/repository/" + path
	default:
		return ""
	}
	return u.String()
}
