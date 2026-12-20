package relayknock

import (
	"strings"
	"testing"
)

func TestDefaultRelayRejectsPlaintext(t *testing.T) {
	for _, host := range []string{"relay.layerv.ai", "RELAY.qurl.link.layerv.xyz."} {
		_, _, _, err := relayDo(t.Context(), nil, "http://"+host, "test", nil)
		if err == nil || !strings.Contains(err.Error(), "managed endpoint requires HTTPS") {
			t.Fatalf("%s: %v", host, err)
		}
	}
}
