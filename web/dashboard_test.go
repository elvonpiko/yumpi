package web

import (
	"strings"
	"testing"
)

func TestConnectPinsTheCountryAndCity(t *testing.T) {
	page, err := FS.ReadFile("index.html")
	if err != nil {
		t.Fatal(err)
	}
	script, err := FS.ReadFile("app.js")
	if err != nil {
		t.Fatal(err)
	}
	html, js := string(page), string(script)
	if strings.Contains(html, "Use this location") || strings.Contains(js, "loc-form") {
		t.Fatal("the separate location button is back")
	}
	for _, id := range []string{`id="country"`, `id="city"`, `id="vpn-btn"`} {
		if !strings.Contains(html, id) {
			t.Fatalf("settings is missing %s", id)
		}
	}
	if !strings.Contains(js, `} else if ($("country").value) {`) || !strings.Contains(js, "await useLocation();") {
		t.Fatal("connect does not pin the country and city")
	}
	if !strings.Contains(js, `action: "location"`) {
		t.Fatal("the chosen place is not sent")
	}
}
