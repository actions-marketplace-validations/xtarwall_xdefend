package xdefend

// The body policy's helpers against answers recorded from python/xdefend/adapters.py (Python 3.14): the places where
// Go's standard library reads bytes differently from Python's (sniffing, encodings, quoted-printable, multipart
// headers). conformance/http-cases.json holds the whole-request answers.

import "testing"

func TestBodyHelpersMatchPython(t *testing.T) {
	for in, want := range map[string]string{"": "text", "   ": "text", "\xef\xbb\xbf{": "json", "\xff\xfe{\x00": "json",
		"\x00\x00\x00{": "json", "\x89PNG\r\n\x1a\n": "", "hello\x01": "", "hello\x0c world": "text", "caf\xc3": "text",
		"\x80\x81": "", "\xe9\xe9 abc": "", "\xff\xfe\x00\xdc a": ""} {
		if got := sniff([]byte(in)); got != want {
			t.Errorf("sniff(%q) = %q, want %q", in, got, want)
		}
	}
	for in, want := range map[string]string{"\xff\xfe\x00\x00{\x00\x00\x00": "utf-32", "\xff\xfe{\x00": "utf-16",
		"\x00{\x00}": "utf-16-be", "{\x00\x00\x00": "utf-32-le", "a\x00b\x00": "utf-16-le", "\x00a": "utf-16-be", "ab": "utf-8"} {
		if got := detectEncoding([]byte(in)); got != want {
			t.Errorf("detectEncoding(%q) = %q, want %q", in, got, want)
		}
	}
	for in, want := range map[string]string{"a=3Db": "a=b", "a=\r\nb": "ab", "a=\rxx\nb": "ab", "a==b": "a=b", "a=zz": "a=zz",
		"a=": "a", "=41=4a=4A": "AJJ"} {
		if got := string(qpDecode([]byte(in))); got != want {
			t.Errorf("qpDecode(%q) = %q, want %q", in, got, want)
		}
	}
	type disp struct {
		name     string
		file, ok bool
	}
	for in, want := range map[string]disp{`form-data; name="a"`: {"a", false, true},
		`form-data; name="a"; filename="x.png"`: {"a", true, true}, `form-data; name="a"; filename=""`: {"a", false, true},
		`form-data; name="a"; filename="a/.."`: {"a", false, true}, `form-data; name="a\"; filename=\"x"`: {},
		`form-data; name="a"; name="b"`: {}, `Form-Data ; name="a" `: {"a", false, true}, `form-data; filename="x"`: {},
		`form-data;name="a";filename*=utf-8''%E2%82%AC.txt`: {"a", true, true}, `form-data; name="a"; filename="&amp;"`: {"a", true, true},
		`form-data; name="a"; filename="x"; filename*=utf-8''`: {"a", false, true}, `form-data; name="a" x`: {},
		`form-data; name="a"; filename*=x.txt`: {}, `form-data; name="a"; filename*=iso-8859-15''x.txt`: {},
		`form-data; name="a"; filename*=utf-8''%ZZ.txt`: {}, `form-data; name="a"; filename*=UTF-8'en'a%20b.txt`: {"a", true, true},
		`form-data; name="a"; filename*=utf-8''%FF.txt`: {}, `form-data; name="a"; filename*=us-ascii''%C3%A9`: {}} {
		n, f, ok := disposition(in)
		if (disp{n, f, ok}) != want {
			t.Errorf("disposition(%q) = %v, want %v", in, disp{n, f, ok}, want)
		}
	}
	type dec struct {
		label, in string
		complete  bool
		want      string
		ok        bool
	}
	for _, c := range []dec{{"windows-1252", "\x80x", true, "€x", true}, {"1252", "\x9d", true, "", false},
		{"cp1252", "\x9d", false, "�", true}, {"latin1", "\xe9", true, "é", true}, {"utf-16", "a\x00b\x00", true, "ab", true},
		{"utf-16", "a\x00b\x00", false, "", false}, {"utf-16", "\xff\xfea\x00b", false, "a", true}, {"utf-16-le", "a\x00b", true, "", false},
		{"utf-32", "\x00\x00\x00a", false, "", false}, {"UTF_32BE", "\x00\x00\x00a", true, "a", true},
		{"utf-32-le", "a\x00\x00\x00\x00\x00\x11\x00", true, "", false}, {"shift_jis", "abc", true, "", false}, {"u8", "\xe9", true, "�", true}} {
		if got, ok := decodeText(c.label, []byte(c.in), c.complete); got != c.want || ok != c.ok {
			t.Errorf("decodeText(%q, %q, %v) = %q %v, want %q %v", c.label, c.in, c.complete, got, ok, c.want, c.ok)
		}
	}
	if got := declaredCharsets("a;charset=u8; charset=utf-16; charset=utf-32; charset=windows-1252; charset=latin1"); len(got) != 1 || got[0] != tooManyCharsets {
		t.Errorf("five charsets: %q", got)
	}
	if got := declaredCharsets("a; charset=latin1; charset=iso-8859-1; CHARSET = x"); len(got) != 2 {
		t.Errorf("one codec, two labels: %q", got)
	}
	for in, want := range map[string]bool{"a=1&b=2": true, "a=": true, "=1": false, "a=1&": false, "a b=1": false, "a=1=2": true,
		"a=1 ": false, "a=\x1c": false, "abc": false} {
		if formish(in) != want {
			t.Errorf("formish(%q) != %v", in, want)
		}
	}
}
