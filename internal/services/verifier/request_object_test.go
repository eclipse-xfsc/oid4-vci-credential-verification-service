package verifier

import (
	"encoding/json"
	"testing"

	"github.com/eclipse-xfsc/oid4-vci-vp-library/model/presentation"
)

func TestRequestObjectClientMetadataListsEachRequestedFormatOnce(t *testing.T) {
	query := presentation.DCQLQuery{Credentials: []presentation.CredentialQuery{
		{ID: "role", Format: "dc+sd-jwt"},
		{ID: "role-2", Format: "dc+sd-jwt"},
		{ID: "degree", Format: "ldp_vc"},
	}}

	metadata := requestObjectClientMetadata(query)
	if metadata == nil {
		t.Fatal("expected client_metadata")
	}
	if len(metadata.VPFormatsSupported) != 2 {
		t.Fatalf("expected two formats, got %v", metadata.VPFormatsSupported)
	}
	if _, ok := metadata.VPFormatsSupported["ldp_vc"]; !ok {
		t.Fatalf("ldp_vc missing from vp_formats_supported: %v", metadata.VPFormatsSupported)
	}
}

func TestRequestObjectClientMetadataDeclaresKeyBindingAlgorithmForSDJWT(t *testing.T) {
	query := presentation.DCQLQuery{Credentials: []presentation.CredentialQuery{{ID: "role", Format: "dc+sd-jwt"}}}

	metadata := requestObjectClientMetadata(query)

	sdJWT, ok := metadata.VPFormatsSupported["dc+sd-jwt"]
	if !ok {
		t.Fatalf("dc+sd-jwt missing from vp_formats_supported: %v", metadata.VPFormatsSupported)
	}
	if len(sdJWT.KBJWTAlgValues) != 1 || sdJWT.KBJWTAlgValues[0] != "ES256" {
		t.Fatalf("expected kb-jwt_alg_values [ES256], got %v", sdJWT.KBJWTAlgValues)
	}

	b, err := json.Marshal(metadata)
	if err != nil {
		t.Fatal(err)
	}
	if want := `{"vp_formats_supported":{"dc+sd-jwt":{"kb-jwt_alg_values":["ES256"]}}}`; string(b) != want {
		t.Fatalf("client_metadata JSON: got %s, want %s", b, want)
	}
}

func TestRequestObjectClientMetadataWithoutCredentialsIsOmitted(t *testing.T) {
	if metadata := requestObjectClientMetadata(presentation.DCQLQuery{}); metadata != nil {
		t.Fatalf("expected no client_metadata, got %+v", metadata)
	}
}

func TestRequestObjectPayloadUsesStaticDiscoveryAudience(t *testing.T) {
	authRequest := presentation.AuthorizationRequest{
		ClientID:     "decentralized_identifier:did:web:verifier.example.org",
		ResponseType: "vp_token",
		ResponseMode: "direct_post",
		ResponseURI:  "https://verifier.example.org/response",
		Nonce:        "nonce-1",
		State:        "state-1",
	}

	payload, err := requestObjectPayload(authRequest)
	if err != nil {
		t.Fatal(err)
	}

	var claims map[string]any
	if err := json.Unmarshal(payload, &claims); err != nil {
		t.Fatal(err)
	}
	if claims["aud"] != "https://self-issued.me/v2" {
		t.Fatalf("unexpected aud: %v", claims["aud"])
	}
	for key, want := range map[string]string{
		"client_id":     authRequest.ClientID,
		"response_type": authRequest.ResponseType,
		"response_mode": authRequest.ResponseMode,
		"response_uri":  authRequest.ResponseURI,
		"nonce":         authRequest.Nonce,
		"state":         authRequest.State,
	} {
		if claims[key] != want {
			t.Fatalf("%s: got %v, want %s", key, claims[key], want)
		}
	}
}
