//go:build integration

package integration

import (
	"context"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"
)

type scopedProvider struct {
	ID             string   `json:"id"`
	AllowedDomains []string `json:"allowedDomains"`
}

func addOrganization(t *testing.T, w *world, localPart string) (string, string) {
	t.Helper()
	suffix := randomSuffix()
	var org, dom idOnly
	w.admin.must("POST", "/organizations", map[string]string{"name": "Other " + suffix, "slug": "other-" + suffix}, &org, 201)
	domain := "other" + suffix + ".test"
	w.admin.must("POST", "/organizations/"+org.ID+"/domains", map[string]string{"name": domain}, &dom, 201)
	w.admin.must("POST", "/organizations/"+org.ID+"/mailboxes", map[string]any{"domainId": dom.ID, "localPart": localPart, "displayName": "Original", "password": "other-integration-pw"}, nil, 201)
	return org.ID, domain
}

func oidcRejection(t *testing.T, f *fakeIssuer, slug string) string {
	t.Helper()
	browser, callback, _ := oidcAuthorize(t, f, slug)
	resp, err := browser.http.Get(callback)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	location, err := url.Parse(resp.Header.Get("Location"))
	if err != nil {
		t.Fatal(err)
	}
	return location.Query().Get("error")
}

type accountState struct {
	Name     string
	Status   string
	Admin    bool
	Orgs     int
	Links    int
	LastSeen string
}

func accountOf(t *testing.T, db *pgx.Conn, email string) accountState {
	t.Helper()
	var a accountState
	err := db.QueryRow(context.Background(), `SELECT display_name, status, is_platform_admin,
			(SELECT count(*) FROM organization_members WHERE user_id = u.id),
			(SELECT count(*) FROM user_identities WHERE user_id = u.id),
			coalesce((SELECT max(last_login_at)::text FROM user_identities WHERE user_id = u.id), '')
		FROM users u WHERE email = $1`, email).Scan(&a.Name, &a.Status, &a.Admin, &a.Orgs, &a.Links, &a.LastSeen)
	if err != nil {
		t.Fatalf("account %s: %v", email, err)
	}
	return a
}

func rowExists(t *testing.T, db *pgx.Conn, query, arg string) bool {
	t.Helper()
	var found bool
	if err := db.QueryRow(context.Background(), `SELECT EXISTS (`+query+`)`, arg).Scan(&found); err != nil {
		t.Fatal(err)
	}
	return found
}

func TestProviderAllowedDomainsOnSignIn(t *testing.T) {
	w := setupWorld(t)
	db := testDB(t)
	f := startFakeIssuer(t)
	_, otherDomain := addOrganization(t, w, "olga")
	alice, olga := "alice@"+w.domain, "olga@"+otherDomain
	slug := "halo-" + randomSuffix()
	body := map[string]any{
		"slug": slug, "name": "Halo", "kind": "halo", "issuer": f.issuer, "clientId": f.clientID, "clientSecret": f.secret, "autoProvision": true,
		"adminGroup": "platform", "groupMappings": []map[string]string{{"group": "staff", "orgId": w.orgID, "role": "admin"}},
		"allowedDomains": []string{" " + strings.ToUpper(w.domain) + ".", w.domain},
	}
	var provider scopedProvider
	w.admin.must("POST", "/admin/identity-providers", body, &provider, 201)
	t.Cleanup(func() { w.admin.do("DELETE", "/admin/identity-providers/"+provider.ID, nil, nil) })
	path := "/admin/identity-providers/" + provider.ID
	if !slices.Equal(provider.AllowedDomains, []string{w.domain}) {
		t.Fatalf("stored domains %v, want %s", provider.AllowedDomains, w.domain)
	}
	body["allowedDomains"] = []string{"not a domain"}
	if code := errorCode(t, w.admin, "PUT", path, body, 422); code != "invalid_allowed_domains" {
		t.Fatalf("invalid domain answered %q", code)
	}
	delete(body, "allowedDomains")
	w.admin.must("PUT", path, body, &provider, 200)
	if !slices.Equal(provider.AllowedDomains, []string{w.domain}) {
		t.Fatalf("an update without allowedDomains left %v", provider.AllowedDomains)
	}

	f.groups = []string{"platform", "staff"}
	before := accountOf(t, db, olga)
	newcomer := "nina@" + otherDomain
	for _, email := range []string{olga, newcomer, "sam@mail." + w.domain} {
		f.subject, f.email = "halo-"+randomSuffix(), email
		if code := oidcRejection(t, f, slug); code != "domain_not_allowed" {
			t.Fatalf("sign-in as %s answered %q, want domain_not_allowed", email, code)
		}
		if email != olga && rowExists(t, db, `SELECT 1 FROM users WHERE email = $1`, email) {
			t.Fatalf("a refused sign-in created %s", email)
		}
	}
	if after := accountOf(t, db, olga); after != before {
		t.Fatalf("a refused sign-in changed the account: %+v, was %+v", after, before)
	}
	if rowExists(t, db, `SELECT 1 FROM user_identities WHERE provider_id = $1`, provider.ID) {
		t.Fatal("a refused sign-in left a link")
	}
	var reason string
	if err := db.QueryRow(context.Background(), `SELECT metadata->>'reason' FROM audit_events WHERE action = 'auth.oidc.rejected' AND target_id = $1`, slug+":"+f.subject).Scan(&reason); err != nil || reason != "domain_not_allowed" {
		t.Fatalf("audit reason %q, %v", reason, err)
	}

	f.groups = nil
	f.subject, f.email = "halo-"+randomSuffix(), "nora"+randomSuffix()+"@"+w.domain
	oidcLogin(t, f, slug)
	if !rowExists(t, db, `SELECT 1 FROM mailboxes WHERE address = $1`, f.email) {
		t.Fatal("a listed domain was not provisioned")
	}

	f.subject, f.email = "halo-"+randomSuffix(), alice
	oidcLogin(t, f, slug)
	f.email = newcomer
	oidcLogin(t, f, slug)
	if rowExists(t, db, `SELECT 1 FROM mailboxes WHERE address = $1`, newcomer) {
		t.Fatal("a claimed address outside the list got a mailbox")
	}

	origin := strings.TrimSuffix(w.admin.base, "/api/v1")
	bearer := "Bearer " + f.mint(f.subject, f.clientID)
	if status, _ := jmapRaw(t, origin+"/.well-known/jmap", http.MethodGet, bearer, nil); status != http.StatusOK {
		t.Fatalf("access token for a listed domain: %d", status)
	}
	body["allowedDomains"] = []string{otherDomain}
	w.admin.must("PUT", path, body, nil, 200)
	if _, err := db.Exec(context.Background(), `UPDATE users SET display_name = 'Kept' WHERE email = $1`, alice); err != nil {
		t.Fatal(err)
	}
	before = accountOf(t, db, alice)
	f.groups = []string{"platform", "staff"}
	for _, claimed := range []string{alice, newcomer} {
		f.email = claimed
		if code := oidcRejection(t, f, slug); code != "domain_not_allowed" {
			t.Fatalf("linked account outside the list, claiming %s, answered %q", claimed, code)
		}
	}
	if after := accountOf(t, db, alice); after != before {
		t.Fatalf("a refused sign-in changed the linked account: %+v, was %+v", after, before)
	}
	if status, _ := jmapRaw(t, origin+"/.well-known/jmap", http.MethodGet, bearer, nil); status != http.StatusUnauthorized {
		t.Fatalf("JMAP access token outside the list: %d", status)
	}
	if err := imapAuthenticate(t, xoauth2{alice, bearer[len("Bearer "):]}); err == nil {
		t.Fatal("IMAP accepted an access token outside the list")
	}

	f.groups = nil
	body["allowedDomains"] = []string{}
	w.admin.must("PUT", path, body, &provider, 200)
	if provider.AllowedDomains == nil || len(provider.AllowedDomains) != 0 {
		t.Fatalf("cleared list is %v", provider.AllowedDomains)
	}
	f.email = alice
	oidcLogin(t, f, slug)
	linkToProvider(t, f, slug, olga)
}

func TestProviderAllowedDomainsOverSCIMAndWebhooks(t *testing.T) {
	w := setupWorld(t)
	db := testDB(t)
	f := startFakeIssuer(t)
	_, otherDomain := addOrganization(t, w, "olga")
	slug, secret := "halo-"+randomSuffix(), "whsec-"+randomSuffix()
	body := map[string]any{"slug": slug, "name": "Halo", "kind": "halo", "issuer": f.issuer, "clientId": f.clientID, "clientSecret": f.secret, "webhookSecret": secret}
	var provider scopedProvider
	w.admin.must("POST", "/admin/identity-providers", body, &provider, 201)
	t.Cleanup(func() { w.admin.do("DELETE", "/admin/identity-providers/"+provider.ID, nil, nil) })
	if provider.AllowedDomains == nil || len(provider.AllowedDomains) != 0 {
		t.Fatalf("default domains %v, want an empty list", provider.AllowedDomains)
	}
	var enabled struct {
		Token string `json:"token"`
	}
	w.admin.must("POST", "/admin/identity-providers/"+provider.ID+"/scim-token", nil, &enabled, 200)
	halo := newClient(t)
	halo.bearer = enabled.Token
	users := "/scim/" + slug + "/Users"

	outside, outsideSubject := "otto@"+otherDomain, "halo-"+randomSuffix()
	var outsider, insider scimUser
	halo.must("POST", users, scimUserBody(outside, outsideSubject, true), &outsider, 201)
	group := func(members ...string) map[string]any {
		list := []map[string]string{}
		for _, m := range members {
			list = append(list, map[string]string{"value": m})
		}
		return map[string]any{"schemas": []string{"urn:ietf:params:scim:schemas:core:2.0:Group"}, "displayName": "Team " + randomSuffix(), "members": list}
	}
	var team idOnly
	halo.must("POST", "/scim/"+slug+"/Groups", group(outsider.ID), &team, 201)

	body["allowedDomains"] = []string{w.domain}
	w.admin.must("PUT", "/admin/identity-providers/"+provider.ID, body, nil, 200)

	halo.must("POST", users, scimUserBody("ines@"+w.domain, "halo-"+randomSuffix(), true), &insider, 201)
	halo.must("PATCH", users+"/"+insider.ID, scimActive(true), nil, 200)
	for _, email := range []string{"olga@" + otherDomain, "nina@" + otherDomain} {
		var e struct {
			ScimType string `json:"scimType"`
		}
		if got := halo.do("POST", users, scimUserBody(email, "halo-"+randomSuffix(), true), &e); got != 400 {
			t.Fatalf("SCIM create of %s returned %d %+v, want 400", email, got, e)
		}
	}
	if rowExists(t, db, `SELECT 1 FROM users WHERE email = $1`, "nina@"+otherDomain) {
		t.Fatal("a refused SCIM create left an account")
	}

	before := accountOf(t, db, outside)
	renamed := scimUserBody(outside, "halo-"+randomSuffix(), false)
	renamed["displayName"] = "Renamed"
	for _, call := range []struct {
		method string
		body   any
	}{{"GET", nil}, {"PUT", renamed}, {"PATCH", scimActive(false)}, {"DELETE", nil}} {
		if got := halo.do(call.method, users+"/"+outsider.ID, call.body, nil); got != 400 {
			t.Fatalf("%s on an account outside the list returned %d, want 400", call.method, got)
		}
	}
	hook := env(t, "AETHER_TEST_API", "http://api:8080") + "/api/v1/hooks/identity-providers/" + slug
	if got := signedEvent(t, hook, secret, "user.suspend", outsideSubject); got != 204 {
		t.Fatalf("suspend webhook returned %d", got)
	}
	if after := accountOf(t, db, outside); after != before {
		t.Fatalf("the provider changed an account outside its list: %+v, was %+v", after, before)
	}
	if got := scimSubjects(t, db, provider.ID, outsider.ID); !slices.Equal(got, []string{outsideSubject}) {
		t.Fatalf("subjects after a refused PUT: %v", got)
	}

	var list struct {
		Resources []scimUser `json:"Resources"`
	}
	halo.must("GET", users, nil, &list, 200)
	if len(list.Resources) != 1 || list.Resources[0].ID != insider.ID {
		t.Fatalf("list returned %+v, want only the account on the listed domain", list.Resources)
	}
	if resp, body := halo.get("/scim/" + slug + "/Groups/" + team.ID); resp.StatusCode != 200 || strings.Contains(string(body), outsider.ID) {
		t.Fatalf("group read returned %d %s, want no member outside the list", resp.StatusCode, body)
	}
	if got := halo.do("POST", "/scim/"+slug+"/Groups", group(outsider.ID), nil); got != 400 {
		t.Fatalf("group with a member outside the list returned %d, want 400", got)
	}
	halo.must("POST", "/scim/"+slug+"/Groups", group(insider.ID), nil, 201)
}
