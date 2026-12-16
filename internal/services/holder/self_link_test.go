package holder

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/eclipse-xfsc/oid4-vci-credential-verification-service/internal/model"
	shared "github.com/eclipse-xfsc/oid4-vci-credential-verification-service/internal/services/common"
)

// Uses a fresh authorizationUrl returned by the real verifier; no mocked signer or DID resolver.
func TestOwnAuthorizationLink(t *testing.T) {
	raw := os.Getenv("OID4VP_TEST_LINK")
	if raw == "" {
		t.Skip("set OID4VP_TEST_LINK to a fresh verifier authorizationUrl")
	}
	clientID, uri, err := parseRemoteOID4VPURL(raw)
	if err != nil {
		t.Fatal(err)
	}
	cfg := &model.Config{}
	u, err := shared.ValidateOutboundURL(uri, cfg, true)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	object, err := fetchRequestObject(u, ctx, clientID, shared.ExternalHTTPClient(cfg))
	if err != nil {
		t.Fatal(err)
	}
	if err := object.AuthorizationRequest.Validate(); err != nil {
		t.Fatal(err)
	}
	if object.ClientID != clientID || object.ResponseMode != "direct_post" || object.ResponseType != "vp_token" || object.Nonce == "" || object.State == "" {
		t.Fatal("unexpected authorization request")
	}
}

func TestRequestObjectHTTPRejectsInvalidType(t *testing.T) {
	for _, tc := range []struct{ name, media, typ, want string }{
		{"legacy media", "application/jwt", shared.RequestObjectType, "Content-Type"},
		{"missing typ", shared.RequestObjectMediaType, "", "typ"},
		{"generic JWT", shared.RequestObjectMediaType, "JWT", "typ"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			header := map[string]string{"alg": "ES256", "kid": "did:web:example.com#key"}
			if tc.typ != "" {
				header["typ"] = tc.typ
			}
			h, _ := json.Marshal(header)
			body := base64.RawURLEncoding.EncodeToString(h) + ".e30.AAAA"
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Header.Get("Accept") != shared.RequestObjectMediaType {
					t.Error("incorrect Accept header")
				}
				w.Header().Set("Content-Type", tc.media)
				_, _ = w.Write([]byte(body))
			}))
			defer server.Close()
			link := "openid4vp://?" + url.Values{"client_id": {"decentralized_identifier:did:web:example.com"}, "request_uri": {server.URL}}.Encode()
			id, uri, err := parseRemoteOID4VPURL(link)
			if err != nil {
				t.Fatal(err)
			}
			u, err := url.Parse(uri)
			if err != nil {
				t.Fatal(err)
			}
			_, err = fetchRequestObject(u, context.Background(), id, server.Client())
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("expected %s rejection, got %v", tc.want, err)
			}
		})
	}
}
