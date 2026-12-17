package xdefend

// The package has no network code: no non-test file imports a networking package, and none uses net/http's client
// side (net/http itself is imported only for the server-side middleware types). A test, so a change that adds one fails.

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

var forbiddenImports = map[string]bool{
	"net": true, "net/rpc": true, "net/smtp": true, "net/http/httputil": true, "net/http/cookiejar": true,
	"net/http/httptrace": true, "net/mail": true, "net/textproto": true, "crypto/tls": true, "os/exec": true,
	"syscall": true, "unsafe": true, "plugin": true,
}

var forbiddenHTTP = map[string]bool{
	"Get": true, "Head": true, "Post": true, "PostForm": true, "Client": true, "DefaultClient": true,
	"Transport": true, "DefaultTransport": true, "NewRequest": true, "NewRequestWithContext": true,
	"ProxyFromEnvironment": true, "ProxyURL": true, "RoundTripper": true, "ReadResponse": true,
}

func TestNoNetworkCode(t *testing.T) {
	files, err := filepath.Glob("*.go")
	if err != nil || len(files) == 0 {
		t.Fatalf("no Go files: %v", err)
	}
	checked := 0
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		src, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		fs := token.NewFileSet()
		file, err := parser.ParseFile(fs, f, src, parser.ImportsOnly|parser.ParseComments)
		if err != nil {
			t.Fatal(err)
		}
		httpName := ""
		for _, im := range file.Imports {
			p, _ := strconv.Unquote(im.Path.Value)
			if forbiddenImports[p] {
				t.Errorf("%s imports %s: the package must hold no network code", f, p)
			}
			if p == "net/http" {
				httpName = "http"
				if im.Name != nil {
					httpName = im.Name.Name
				}
			}
		}
		full, err := parser.ParseFile(token.NewFileSet(), f, src, 0)
		if err != nil {
			t.Fatal(err)
		}
		ast.Inspect(full, func(n ast.Node) bool {
			sel, ok := n.(*ast.SelectorExpr)
			if !ok {
				return true
			}
			if id, ok := sel.X.(*ast.Ident); ok && httpName != "" && id.Name == httpName && forbiddenHTTP[sel.Sel.Name] {
				t.Errorf("%s uses %s.%s: client-side net/http is network code", f, httpName, sel.Sel.Name)
			}
			if sel.Sel.Name == "Dial" || sel.Sel.Name == "DialContext" || sel.Sel.Name == "Listen" || sel.Sel.Name == "ListenAndServe" {
				t.Errorf("%s calls %s", f, sel.Sel.Name)
			}
			return true
		})
		checked++
	}
	if checked < 5 {
		t.Fatalf("checked only %d files", checked)
	}
}
