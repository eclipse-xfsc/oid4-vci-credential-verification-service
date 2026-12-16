package holder

import (
	"context"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/eclipse-xfsc/oid4-vci-credential-verification-service/internal/model"
	shared "github.com/eclipse-xfsc/oid4-vci-credential-verification-service/internal/services/common"
)

// Captured invocation URI only. Its remote session may expire; never fetch it in unit tests.
const paradymInvocation = "openid4vp://?request_uri=https%3A%2F%2Fparadym.id%2Finvitation%2F4f33da3c-39a0-4475-a20d-5bbcc68c5be1%2Fauthorization-requests%2F6d0b5a06-98ef-4a10-9159-f005a9018faf%2FeyJyIjoxfQ&client_id=decentralized_identifier%3Adid%3Aweb%3Ametadata.paradym.id%3A611f60e6-c610-4088-8ef3-fe772962ee76"

func TestParadymInvocation(t *testing.T) {
	const wantID = "decentralized_identifier:did:web:metadata.paradym.id:611f60e6-c610-4088-8ef3-fe772962ee76"
	const wantURI = "https://paradym.id/invitation/4f33da3c-39a0-4475-a20d-5bbcc68c5be1/authorization-requests/6d0b5a06-98ef-4a10-9159-f005a9018faf/eyJyIjoxfQ"
	for _, raw := range []string{paradymInvocation, "openid4vp://?" + url.Values{"client_id": {wantID}, "request_uri": {wantURI}}.Encode()} {
		id, uri, err := parseRemoteOID4VPURL(raw)
		if err != nil {
			t.Fatal(err)
		}
		if id != wantID || uri != wantURI {
			t.Fatalf("invocation changed: %q %q", id, uri)
		}
		u, err := shared.ValidateOutboundURL(uri, &model.Config{}, true)
		if err != nil {
			t.Fatal(err)
		}
		if u.Hostname() != "paradym.id" {
			t.Fatalf("unexpected request host: %s", u.Hostname())
		}
	}
	for _, suffix := range []string{"&client_id=other", "&request_uri=https%3A%2F%2Fexample.org", "&request=abc"} {
		if _, _, err := parseRemoteOID4VPURL(paradymInvocation + suffix); err == nil {
			t.Fatalf("accepted ambiguous invocation: %s", suffix)
		}
	}
}

// Opt-in external interop: supply a fresh Paradym authorization URL, not the captured URI.
// Fetches and verifies the actual signed JWT using the production DID resolver.
// Does not send a VP or complete the presentation. Fetching may change remote session state.
func TestParadymLiveAuthorizationLink(t *testing.T) {
	raw := os.Getenv("OID4VP_PARADYM_TEST_LINK")
	if raw == "" {
		t.Skip("set OID4VP_PARADYM_TEST_LINK to a fresh Paradym authorization URL")
	}
	id, uri, err := parseRemoteOID4VPURL(raw)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(id, "decentralized_identifier:did:web:metadata.paradym.id:") {
		t.Fatal("expected Paradym DID client identifier")
	}
	cfg := &model.Config{}
	u, err := shared.ValidateOutboundURL(uri, cfg, true)
	if err != nil {
		t.Fatal(err)
	}
	if u.Hostname() != "paradym.id" {
		t.Fatal("expected Paradym request host")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	object, err := fetchRequestObject(u, ctx, id, shared.ExternalHTTPClient(cfg))
	if err != nil {
		t.Fatal(err)
	}
	if err := object.AuthorizationRequest.Validate(); err != nil {
		t.Fatal(err)
	}
	if object.ClientID != id || object.ResponseType != "vp_token" || object.Nonce == "" {
		t.Fatal("unexpected Paradym authorization request")
	}
	t.Logf("accepted Paradym request object: response_mode=%s", object.ResponseMode)
}
