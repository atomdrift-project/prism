package main

import (
	"mime"
	"net/url"
	"path"
	"strings"
	"unicode"
)

const (
	// maxBareName is the longest name that can say too little on its own
	// ("main", "latest", "install").
	maxBareName = 12
	// maxURLName bounds a name built from a URL's path.
	maxURLName = 120
)

// urlFilename is a better name for a file that arrived under nothing but the
// last element of its URL: a source archive by its repository and ref, a file
// behind a signed link by the name the link gives it, and any other bare word
// ("main", "latest") by the rest of its path. A name that came from anywhere
// else, or already says enough, is returned as it is.
func urlFilename(arrived, rawURL string) string {
	u, err := url.Parse(rawURL)
	if err != nil || u.Hostname() == "" || arrived != path.Base(u.Path) {
		return arrived
	}
	elems := strings.Split(strings.Trim(u.Path, "/"), "/")
	if name := sourceArchiveName(u.Hostname(), elems); name != "" {
		return name
	}
	// GitHub and the object stores serve a file under an opaque key and put its
	// name in the header the link asks for.
	if _, params, err := mime.ParseMediaType(u.Query().Get("response-content-disposition")); err == nil {
		if name := path.Base(params["filename"]); name != "." && name != "/" {
			return name
		}
	}
	if !bareName(arrived) {
		return arrived
	}
	if len(elems) == 1 {
		elems = []string{u.Hostname(), arrived}
	}
	if name := strings.Join(elems, "-"); len(name) <= maxURLName {
		return name
	}
	return arrived
}

// sourceArchiveName names a GitHub source archive as forager does,
// owner-repo-ref.ext, or returns "" when the URL is not one:
//
//	codeload.github.com/{owner}/{repo}/{tar.gz|zip}/{ref}
//	github.com/{owner}/{repo}/archive/{ref}.{tar.gz|zip}
//
// where ref may be spelled in full, as refs/heads/main.
func sourceArchiveName(host string, elems []string) string {
	if len(elems) < 4 {
		return ""
	}
	owner, repo, kind, ref := elems[0], elems[1], elems[2], strings.Join(elems[3:], "/")
	ext := ""
	switch {
	case host == "codeload.github.com" && (kind == "tar.gz" || kind == "zip"):
		ext = "." + kind
	case host == "github.com" && kind == "archive":
		for _, e := range []string{".tar.gz", ".zip"} {
			if r, ok := strings.CutSuffix(ref, e); ok {
				ref, ext = r, e
			}
		}
	default:
	}
	if ext == "" {
		return ""
	}
	ref = strings.TrimPrefix(strings.TrimPrefix(ref, "refs/heads/"), "refs/tags/")
	return owner + "-" + repo + "-" + strings.ReplaceAll(ref, "/", "-") + ext
}

// bareName reports whether s is a short run of letters and digits, with no
// extension or separator to tell one file from another.
func bareName(s string) bool {
	if s == "" || len(s) > maxBareName {
		return false
	}
	for _, r := range s {
		if (r < '0' || r > '9') && (r < 'a' || r > 'z') && (r < 'A' || r > 'Z') {
			return false
		}
	}
	return true
}

// versionedFilename is name with the release's version ahead of its extension,
// unless name already holds it however punctuated. A commit goes by its first
// seven digits, as git shortens it, and a distribution's epoch ("1:") is left
// out, as its own file names leave it. A wheel is left alone: its name always
// holds a version, if not spelled the same ("25.2" for 25.02), and pip reads it.
func versionedFilename(name, version string) string {
	if strings.HasSuffix(name, ".whl") {
		return name
	}
	if epoch, rest, ok := strings.Cut(version, ":"); ok && strings.Trim(epoch, "0123456789") == "" {
		version = rest
	}
	if len(version) == 40 && isHashName(version) {
		version = version[:7]
	}
	// Build metadata is often dropped from a file name, or escaped in it.
	release, _, _ := strings.Cut(version, "+")
	want := lettersAndDigits(strings.TrimPrefix(release, "v"))
	if name == "" || want == "" || strings.Contains(lettersAndDigits(name), want) {
		return name
	}
	ext := path.Ext(name)
	if len(ext) < 2 || len(ext) > 10 || strings.Trim(ext[1:], "0123456789") == "" || lettersAndDigits(ext) != strings.ToLower(ext[1:]) {
		ext = ""
	}
	stem := strings.TrimSuffix(name, ext)
	if s, ok := strings.CutSuffix(stem, ".tar"); ok {
		stem, ext = s, ".tar"+ext
	}
	if stem == "" {
		return name
	}
	return stem + "-" + strings.ReplaceAll(version, "/", "-") + ext
}

// lettersAndDigits is s in lower case with everything else taken out.
func lettersAndDigits(s string) string {
	return strings.Map(func(r rune) rune {
		if unicode.IsLetter(r) || unicode.IsDigit(r) {
			return unicode.ToLower(r)
		}
		return -1
	}, s)
}
