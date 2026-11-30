package verifier

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/eclipse-xfsc/oid4-vci-credential-verification-service/internal/model"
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

func TestRequestObjectClientMetadataListsOnlyVerifiableFormats(t *testing.T) {
	query := presentation.DCQLQuery{Credentials: []presentation.CredentialQuery{
		{ID: "role", Format: "dc+sd-jwt"},
		{ID: "jwt", Format: "jwt_vc_json"},
	}}

	metadata := requestObjectClientMetadata(query)
	if metadata == nil {
		t.Fatal("expected client_metadata")
	}
	if _, ok := metadata.VPFormatsSupported["jwt_vc_json"]; ok {
		t.Fatalf("jwt_vc_json is not verified but is announced: %v", metadata.VPFormatsSupported)
	}
	if len(metadata.VPFormatsSupported) != 1 {
		t.Fatalf("expected only dc+sd-jwt, got %v", metadata.VPFormatsSupported)
	}

	onlyUnverifiable := presentation.DCQLQuery{Credentials: []presentation.CredentialQuery{{ID: "jwt", Format: "jwt_vc_json"}}}
	if metadata := requestObjectClientMetadata(onlyUnverifiable); metadata != nil {
		t.Fatalf("expected no client_metadata, got %+v", metadata)
	}
}

func TestRequestObjectOfAStoredAuthorizationCarriesAudienceAndClientMetadata(t *testing.T) {
	row := &model.VerificationEntry{
		ProfileOrigin: "https://verifier.example.org",
		ClientId:      "decentralized_identifier:did:web:verifier.example.org",
		Nonce:         "nonce-1",
		DCQLQuery: presentation.DCQLQuery{Credentials: []presentation.CredentialQuery{
			{ID: "role", Format: "dc+sd-jwt", Meta: map[string]any{"vct_values": []any{"https://issuer.example.org/role"}}},
		}},
	}
	now := time.Unix(1700000000, 0)

	_, payload, err := requestObjectClaims(row, "state-1", now)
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
	if want := "https://verifier.example.org/api/verifier/presentation/proof/state-1"; claims["response_uri"] != want {
		t.Fatalf("response_uri: got %v, want %s", claims["response_uri"], want)
	}
	for key, want := range map[string]string{
		"client_id":     row.ClientId,
		"nonce":         row.Nonce,
		"state":         "state-1",
		"response_type": "vp_token",
		"response_mode": "direct_post",
	} {
		if claims[key] != want {
			t.Fatalf("%s: got %v, want %s", key, claims[key], want)
		}
	}
	if claims["exp"] != float64(now.Add(15*time.Minute).Unix()) {
		t.Fatalf("exp: got %v", claims["exp"])
	}
	clientMetadata, ok := claims["client_metadata"].(map[string]any)
	if !ok {
		t.Fatalf("client_metadata missing: %v", claims)
	}
	formats, ok := clientMetadata["vp_formats_supported"].(map[string]any)
	if !ok || formats["dc+sd-jwt"] == nil {
		t.Fatalf("vp_formats_supported missing dc+sd-jwt: %v", clientMetadata)
	}
	if _, ok := claims["dcql_query"]; !ok {
		t.Fatalf("dcql_query missing: %v", claims)
	}
}
