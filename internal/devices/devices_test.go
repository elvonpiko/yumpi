package devices

import (
	"net/netip"
	"testing"
	"time"

	"yumpi/internal/config"
	"yumpi/internal/state"
)

func TestAssembleLeasesStationsAndBypass(t *testing.T) {
	wifi := config.Network{
		Iface: "wlan0", Gateway: netip.MustParseAddr("10.23.46.1"), Prefix: netip.MustParsePrefix("10.23.46.0/24"),
		DHCPStart: netip.MustParseAddr("10.23.46.50"), DHCPEnd: netip.MustParseAddr("10.23.46.200"),
	}
	lan := config.Network{
		Iface: "eth0", Gateway: netip.MustParseAddr("10.23.45.2"), Prefix: netip.MustParsePrefix("10.23.45.0/24"),
		DHCPStart: netip.MustParseAddr("10.23.45.100"), DHCPEnd: netip.MustParseAddr("10.23.45.200"),
	}
	now := time.Unix(1_700_000_000, 0)
	leases := "1700003600 aa:bb:cc:dd:ee:01 10.23.46.50 Phone *\n1700080000 98:28:a6:48:a4:0f 10.23.45.145 DESKTOP *\n1700080000 aa:bb:cc:dd:ee:09 10.23.46.80 Left *\n"
	stations := "Station aa:bb:cc:dd:ee:01 (on wlan0)\n"
	neigh := "10.23.45.145 dev eth0 lladdr 98:28:a6:48:a4:0f REACHABLE\n10.23.45.1 dev eth0 lladdr 82:9a:a7:54:51:30 REACHABLE\n10.23.45.201 dev eth0 lladdr 11:22:33:44:55:66 STALE\n"
	st := state.State{BypassIPs: []string{"10.23.45.145"}, BlockedMACs: []string{"aa:bb:cc:dd:ee:01"}}
	snap := Assemble(now, wifi, lan, []netip.Addr{wifi.Gateway, lan.Gateway}, netip.MustParseAddr("10.23.45.1"), leases, stations, neigh, st)
	if snap.LeasesUsed != 3 || snap.Online != 2 || snap.Expiring != 1 || len(snap.Devices) != 2 {
		t.Fatalf("counts leases=%d online=%d expiring=%d devices=%d", snap.LeasesUsed, snap.Online, snap.Expiring, len(snap.Devices))
	}
	var phone, desk *Device
	for i := range snap.Devices {
		d := &snap.Devices[i]
		switch d.IP {
		case "10.23.46.50":
			phone = d
		case "10.23.45.145":
			desk = d
		case "10.23.45.201":
			t.Fatal("a wired neighbor without a lease is not a YumPi client")
		case "10.23.46.80":
			t.Fatal("a Wi-Fi lease without a connection should stay off the list")
		case "10.23.45.1":
			t.Fatal("upstream router should be hidden")
		}
	}
	if phone == nil || !phone.Online || !phone.VPN || !phone.Blocked || phone.Source != "wifi" {
		t.Fatalf("phone %+v", phone)
	}
	if desk == nil || desk.VPN || desk.Name != "DESKTOP" || !desk.Online {
		t.Fatalf("desk %+v", desk)
	}
}

func TestWiFiListFollowsTheStationNotTheNeighborCache(t *testing.T) {
	wifi, lan := sampleNets()
	now := time.Unix(1_700_000_000, 0)
	leases := "" +
		"1700080000 aa:bb:cc:dd:ee:01 10.23.46.50 Phone *\n" +
		"1700080000 aa:bb:cc:dd:ee:02 10.23.46.51 Left *\n" +
		"1700080000 aa:bb:cc:dd:ee:03 10.23.46.52 Gone *\n" +
		"1700080000 98:28:a6:48:a4:0f 10.23.45.145 Desk *\n"
	stations := "Station aa:bb:cc:dd:ee:01 (on wlan0)\n"
	neigh := "" +
		"10.23.46.50 dev wlan0 lladdr aa:bb:cc:dd:ee:01 STALE\n" +
		"10.23.46.51 dev wlan0 lladdr aa:bb:cc:dd:ee:02 STALE\n" +
		"10.23.46.52 dev wlan0 lladdr aa:bb:cc:dd:ee:03 REACHABLE\n" +
		"10.23.45.145 dev eth0 lladdr 98:28:a6:48:a4:0f STALE\n"
	snap := Assemble(now, wifi, lan, []netip.Addr{wifi.Gateway, lan.Gateway}, netip.MustParseAddr("10.23.45.1"), leases, stations, neigh, state.State{})
	got := map[string]Device{}
	for _, d := range snap.Devices {
		got[d.IP] = d
	}
	if phone, ok := got["10.23.46.50"]; !ok || !phone.Online {
		t.Fatal("an associated phone was dropped")
	}
	if _, ok := got["10.23.46.51"]; ok {
		t.Fatal("a departed phone stayed because its neighbor entry is stale")
	}
	if _, ok := got["10.23.46.52"]; ok {
		t.Fatal("a neighbor entry kept a client the access point has already dropped")
	}
	if desk, ok := got["10.23.45.145"]; !ok || !desk.Online {
		t.Fatal("a quiet wired host was dropped")
	}
}

func TestReservedWiFiClientLeavesWhenItDisassociates(t *testing.T) {
	wifi, lan := sampleNets()
	now := time.Unix(1_700_000_000, 0)
	st := state.State{Reservations: []state.Reservation{{MAC: "aa:bb:cc:dd:ee:09", IP: "10.23.46.90", Name: "pi-zero"}}}
	neigh := "10.23.46.90 dev wlan0 lladdr aa:bb:cc:dd:ee:09 STALE\n"
	gone := Assemble(now, wifi, lan, nil, netip.Addr{}, "", "", neigh, st)
	if len(gone.Devices) != 1 || gone.Devices[0].Online || gone.Online != 0 {
		t.Fatalf("departed reservation %+v online %d", gone.Devices, gone.Online)
	}
	back := Assemble(now, wifi, lan, nil, netip.Addr{}, "", "Station aa:bb:cc:dd:ee:09 (on wlan0)\n", neigh, st)
	if len(back.Devices) != 1 || !back.Devices[0].Online || back.Devices[0].Name != "pi-zero" {
		t.Fatalf("%+v", back.Devices)
	}
}

func sampleNets() (config.Network, config.Network) {
	wifi := config.Network{
		Iface: "wlan0", Gateway: netip.MustParseAddr("10.23.46.1"), Prefix: netip.MustParsePrefix("10.23.46.0/24"),
		DHCPStart: netip.MustParseAddr("10.23.46.50"), DHCPEnd: netip.MustParseAddr("10.23.46.200"),
	}
	lan := config.Network{
		Iface: "eth0", Gateway: netip.MustParseAddr("10.23.45.2"), Prefix: netip.MustParsePrefix("10.23.45.0/24"),
		DHCPStart: netip.MustParseAddr("10.23.45.100"), DHCPEnd: netip.MustParseAddr("10.23.45.200"),
	}
	return wifi, lan
}
