package main

import (
	"bytes"
	"embed"
	"fmt"
	"html/template"
	"io/fs"
	"net/http"
	"path"
	"strings"
	"unicode/utf8"

	"go.yaml.in/yaml/v3"
)

//go:embed takedowns
var takedownFS embed.FS

// takedowns is takedowns/takedowns.yaml and the notices it names, read at
// startup. They are embedded, so a malformed entry is a build defect that
// TestTakedowns catches before it ships.
var takedowns = mustLoadTakedowns(takedownFS)

// noticeTemplate renders /notices/{id}.
var noticeTemplate *template.Template

// takedown is one entry in takedowns.yaml: a notice, kept beside it as text,
// and the files it withdraws, named by SHA-256 or by package URL. A
// version-less PURL covers every version, including ones collected later.
type takedown struct {
	Notice string   `yaml:"notice"`
	PURLs  []string `yaml:"purls"`
	Files  []string `yaml:"files"`
}

// notice is a takedown as its page shows it. ID is the notice's filename
// without ".txt".
type notice struct {
	ID        string
	Text      string
	Withdrawn []withdrawal
}

// withdrawal is one PURL or file a notice withdraws, linked to its page.
type withdrawal struct {
	Name, Href, Scope string
}

// takedownIndex maps each withdrawn SHA-256 and PURL to its notice's id.
type takedownIndex struct {
	notices map[string]notice
	files   map[string]string
	purls   map[string]string
}

// notice is the id of the notice that withdraws the file with this SHA-256,
// package URL (version-less) and version; empty when none does.
func (ix takedownIndex) notice(sha, purlBase, version string) string {
	if id, ok := ix.files[sha]; ok {
		return id
	}
	if purlBase == "" {
		return ""
	}
	if id, ok := ix.purls[purlBase]; ok {
		return id
	}
	if version != "" {
		return ix.purls[purlBase+"@"+version]
	}
	return ""
}

// takedownURL is where notice id is served; empty for no notice.
func takedownURL(id string) string {
	if id == "" {
		return ""
	}
	return "/notices/" + id
}

func mustLoadTakedowns(fsys fs.FS) takedownIndex {
	ix, err := loadTakedowns(fsys)
	if err != nil {
		panic(err)
	}
	return ix
}

// loadTakedowns reads takedowns/takedowns.yaml, rejecting an entry whose
// notice is missing, empty or listed twice, one that withdraws nothing, a
// malformed hash or PURL, a file or PURL two notices both claim, and a notice
// in the folder that no entry lists.
func loadTakedowns(fsys fs.FS) (takedownIndex, error) {
	ix := takedownIndex{notices: map[string]notice{}, files: map[string]string{}, purls: map[string]string{}}
	b, err := fs.ReadFile(fsys, "takedowns/takedowns.yaml")
	if err != nil {
		return ix, err
	}
	var list []takedown
	dec := yaml.NewDecoder(bytes.NewReader(b))
	dec.KnownFields(true)
	if err := dec.Decode(&list); err != nil {
		return ix, fmt.Errorf("takedowns.yaml: %w", err)
	}
	for _, t := range list {
		// The id is a URL path segment: letters, digits, '-', '_' and '.'.
		id, ok := strings.CutSuffix(t.Notice, ".txt")
		if !ok || id == "" || id[0] == '.' || strings.IndexFunc(id, func(r rune) bool {
			return (r < 'a' || r > 'z') && (r < 'A' || r > 'Z') && (r < '0' || r > '9') && r != '-' && r != '_' && r != '.'
		}) >= 0 {
			return ix, fmt.Errorf("takedowns.yaml: %q is not a notice filename", t.Notice)
		}
		if _, dup := ix.notices[id]; dup {
			return ix, fmt.Errorf("takedowns.yaml: %s is listed twice", t.Notice)
		}
		text, err := fs.ReadFile(fsys, "takedowns/"+t.Notice)
		if err != nil {
			return ix, err
		}
		if len(bytes.TrimSpace(text)) == 0 || !utf8.Valid(text) {
			return ix, fmt.Errorf("%s: empty or not UTF-8", t.Notice)
		}
		if len(t.Files)+len(t.PURLs) == 0 {
			return ix, fmt.Errorf("%s: withdraws nothing", t.Notice)
		}
		n := notice{ID: id, Text: string(text)}
		for _, purl := range t.PURLs {
			if !strings.HasPrefix(purl, "pkg:") || strings.ContainsAny(purl, "?# ") {
				return ix, fmt.Errorf("%s: %q is not a package URL without qualifiers", t.Notice, purl)
			}
			if prev, dup := ix.purls[purl]; dup {
				return ix, fmt.Errorf("%s: %s is already withdrawn by %s", t.Notice, purl, prev)
			}
			ix.purls[purl] = id
			scope := "every version"
			if strings.Contains(path.Base(purl), "@") {
				scope = "one version"
			}
			n.Withdrawn = append(n.Withdrawn, withdrawal{Name: purl, Href: purlIndexURL(purl), Scope: scope})
		}
		for _, sha := range t.Files {
			if !validSHA256(sha) || sha != strings.ToLower(sha) {
				return ix, fmt.Errorf("%s: %q is not a lowercase SHA-256", t.Notice, sha)
			}
			if prev, dup := ix.files[sha]; dup {
				return ix, fmt.Errorf("%s: %s is already withdrawn by %s", t.Notice, sha, prev)
			}
			ix.files[sha] = id
			n.Withdrawn = append(n.Withdrawn, withdrawal{Name: sha, Href: "/" + sha, Scope: "file"})
		}
		ix.notices[id] = n
	}
	names, err := fs.Glob(fsys, "takedowns/*.txt")
	if err != nil {
		return ix, err
	}
	for _, name := range names {
		if _, ok := ix.notices[strings.TrimSuffix(path.Base(name), ".txt")]; !ok {
			return ix, fmt.Errorf("%s is not listed in takedowns.yaml", path.Base(name))
		}
	}
	return ix, nil
}

// handleNotice serves /notices/{id}: a takedown notice as received, and what
// it withdraws.
func handleNotice(w http.ResponseWriter, r *http.Request) {
	n, ok := takedowns.notices[r.PathValue("id")]
	if !ok {
		renderError(w, r, http.StatusNotFound, errorData{Title: "Not found", Message: "No such notice."})
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Link", fontPreloadLink)
	data := struct {
		Nonce, StyleNonce string
		Notice            notice
		Chrome            chrome
	}{Nonce: nonceFor(r), StyleNonce: styleNonceFor(r), Notice: n, Chrome: newChrome(r, "")}
	if err := noticeTemplate.Execute(w, data); err != nil {
		logger.Error("template execution failed", "template", "notice", "notice", n.ID, "error", err)
	}
}
