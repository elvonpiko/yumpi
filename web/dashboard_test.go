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
	if strings.Contains(html, `id="pause-sw"`) || strings.Contains(js, "/api/pause") {
		t.Fatal("pause is a setting again")
	}
	if !strings.Contains(html, "Set one to Direct") {
		t.Fatal("the dashboard does not say how a device reaches the internet while Mullvad is down")
	}
	if !strings.Contains(js, `new EventSource("/api/events")`) || !strings.Contains(html, `id="toasts"`) {
		t.Fatal("the dashboard does not follow the tunnel live")
	}
	if strings.Contains(js, "setTimeout(() => refresh()") {
		t.Fatal("connect still waits on a timer instead of the live stream")
	}
}
