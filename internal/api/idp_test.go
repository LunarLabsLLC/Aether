package api

import (
	"slices"
	"strings"
	"testing"
)

func TestProviderAllowsEmail(t *testing.T) {
	cases := []struct {
		domains []string
		email   string
		want    bool
	}{
		{nil, "ana@example.com", true},
		{[]string{}, "ana@example.com", true},
		{nil, "", true},
		{[]string{"example.com"}, "ana@example.com", true},
		{[]string{"example.com"}, "Ana@EXAMPLE.com", true},
		{[]string{"example.org", "example.com"}, "ana@example.com", true},
		{[]string{"example.com"}, "ana@example.org", false},
		{[]string{"example.com"}, "ana@mail.example.com", false},
		{[]string{"mail.example.com"}, "ana@example.com", false},
		{[]string{"example.com"}, "ana@notexample.com", false},
		{[]string{"example.com"}, "ana@example.com.example.org", false},
		{[]string{"example.com"}, "ana@example.com@example.org", false},
		{[]string{"example.com"}, "ana@example.com.", false},
		{[]string{"xn--bcher-kva.example"}, "ana@xn--bcher-kva.example", true},
		{[]string{"xn--bcher-kva.example"}, "ana@bücher.example", false},
		{[]string{"example.com"}, "example.com", false},
		{[]string{"example.com"}, "@example.com", false},
		{[]string{"example.com"}, "", false},
	}
	for _, c := range cases {
		p := &providerRow{AllowedDomains: c.domains}
		if got := p.allowsEmail(c.email); got != c.want {
			t.Errorf("allowsEmail(%q) with %v = %v, want %v", c.email, c.domains, got, c.want)
		}
	}
}

func TestNormalizeAllowedDomains(t *testing.T) {
	got, problem := normalizeAllowedDomains([]string{" Example.COM ", "example.com.", "mail.example.com", "xn--bcher-kva.example"})
	if want := []string{"example.com", "mail.example.com", "xn--bcher-kva.example"}; problem != "" || !slices.Equal(got, want) {
		t.Fatalf("normalized to %v, %q; want %v", got, problem, want)
	}
	if got, problem := normalizeAllowedDomains(nil); got != nil || problem != "" {
		t.Fatalf("an omitted list became %v, %q", got, problem)
	}
	if got, problem := normalizeAllowedDomains([]string{}); got == nil || len(got) != 0 || problem != "" {
		t.Fatalf("an empty list became %v, %q", got, problem)
	}
	for _, bad := range []string{"", "example", "*.example.com", "@example.com", "ana@example.com", "bücher.example", "exa mple.com", strings.Repeat("a.", 130) + "com"} {
		if _, problem := normalizeAllowedDomains([]string{"example.com", bad}); problem == "" {
			t.Errorf("accepted %q", bad)
		}
	}
}
