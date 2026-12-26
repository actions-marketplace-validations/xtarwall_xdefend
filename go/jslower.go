package xdefend

import (
	"strings"
	"unicode"
)

// jsLower is JavaScript's String.prototype.toLowerCase (language-insensitive full case mapping) for the canonical
// paths a slam compares. Go's strings.ToLower has no special casing; JS applies two rules it lacks:
//   - U+0130 (İ, capital I with dot above) lowercases to "i" + U+0307 (combining dot above), not to "i";
//   - Final_Sigma: U+03A3 (Σ) lowercases to U+03C2 (ς) when a cased letter comes before it and none after it
//     (case-ignorable characters skipped on both sides), and to U+03C3 (σ) otherwise.
//
// Every other code point maps as unicode.ToLower (the same simple mapping JS uses). Invalid UTF-8 becomes U+FFFD,
// as strings.ToLower does. Letters added in a Unicode version newer than the Go toolchain's tables follow Go's tables
// (JS itself follows its runtime's ICU version there, so JS on Node 20 and Node 24 differ on those code points too).
// O(n): each run of case-ignorable characters is scanned at most twice.
func jsLower(s string) string {
	if !strings.ContainsRune(s, 'İ') && !strings.ContainsRune(s, 'Σ') {
		return strings.ToLower(s) // the common case, ASCII fast path included
	}
	rs := []rune(s)
	var b strings.Builder
	b.Grow(len(s) + 2)
	for i, c := range rs {
		switch c {
		case 'İ':
			b.WriteString("i̇")
		case 'Σ':
			if finalSigma(rs, i) {
				b.WriteRune('ς')
			} else {
				b.WriteRune('σ')
			}
		default:
			b.WriteRune(unicode.ToLower(c))
		}
	}
	return b.String()
}

// finalSigma: Unicode's Final_Sigma condition for rs[i] (as ICU and CPython test it: case-ignorable characters are
// skipped first, then the next character decides).
func finalSigma(rs []rune, i int) bool {
	j := i - 1
	for j >= 0 && caseIgnorable(rs[j]) {
		j--
	}
	if j < 0 || !cased(rs[j]) {
		return false
	}
	k := i + 1
	for k < len(rs) && caseIgnorable(rs[k]) {
		k++
	}
	return k >= len(rs) || !cased(rs[k])
}

// cased is Unicode's Cased property: Lowercase, Uppercase or Lt.
func cased(c rune) bool {
	return unicode.IsLower(c) || unicode.IsUpper(c) || unicode.IsTitle(c) ||
		unicode.Is(unicode.Other_Lowercase, c) || unicode.Is(unicode.Other_Uppercase, c)
}

// caseIgnorable is Unicode's Case_Ignorable property: Word_Break MidLetter, MidNumLet or Single_Quote, or General
// Category Mn, Me, Cf, Lm or Sk.
func caseIgnorable(c rune) bool {
	switch c {
	case '\'', '.', ':', '·', '·', '՟', '״', '‘', '’', '․', '‧', '︓',
		'﹒', '﹕', '＇', '．', '：':
		return true
	}
	return unicode.In(c, unicode.Mn, unicode.Me, unicode.Cf, unicode.Lm, unicode.Sk)
}
