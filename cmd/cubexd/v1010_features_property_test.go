package main

import (
	"fmt"
	"math/rand"
	"strings"
	"testing"

	"github.com/zyeyefyass/CubeX/internal/device"
)

func TestPropertyHouseholdLegacyIoTMatch(t *testing.T) {
	rng := rand.New(rand.NewSource(20261215))
	digits := func(n int) string {
		var b strings.Builder
		for i := 0; i < n; i++ {
			b.WriteByte(byte('0' + rng.Intn(10)))
		}
		return b.String()
	}
	// Camera/speaker/gateway/appliance keywords folded from the removed IoT guard must
	// still classify as IoT, while TV-box names keep the legacy non-IoT behavior.
	iotKeywords := []string{"cam", "ipc", "speaker", "sound", "sonos", "tmall", "gateway", "hub", "zigbee", "tuya", "vacuum", "clean", "plug"}
	for i := 0; i < 300; i++ {
		kw := iotKeywords[rng.Intn(len(iotKeywords))]
		name := digits(rng.Intn(4)) + kw + digits(rng.Intn(4))
		if !householdLegacyIoTMatch(name, digits(rng.Intn(4)), "00:00:00:00:00:00") {
			t.Fatalf("expected legacy IoT match for %q", name)
		}
	}
	for _, kw := range []string{"tv", "box", "roku", "appletv"} {
		name := digits(2) + kw + digits(2)
		if householdLegacyIoTMatch(name, "", "00:00:00:00:00:00") {
			t.Fatalf("expected TV-box name %q to keep legacy non-IoT behavior", name)
		}
	}
	ouis := []string{"64:90:C1", "7C:49:EB", "D8:0D:17", "50:EC:50"}
	for i := 0; i < 200; i++ {
		oui := ouis[rng.Intn(len(ouis))]
		mac := oui + fmt.Sprintf(":%02X:%02X:%02X", rng.Intn(256), rng.Intn(256), rng.Intn(256))
		if !householdLegacyIoTMatch(digits(rng.Intn(4)), digits(rng.Intn(4)), strings.ToLower(mac)) {
			t.Fatalf("expected legacy OUI match for %q", mac)
		}
	}
	// End-to-end classifier check on keywords that only the legacy fallback covered.
	for _, kw := range []string{"sonos", "zigbee", "vacuum", "gateway"} {
		s := &Server{}
		dev := device.Device{Name: kw, HostName: "dev" + digits(4), MAC: "00:00:00:00:00:00"}
		if got := s.classifyHouseholdDevice(dev); got != "iot" {
			t.Fatalf("expected %q to classify as iot, got %q", kw, got)
		}
	}
}
