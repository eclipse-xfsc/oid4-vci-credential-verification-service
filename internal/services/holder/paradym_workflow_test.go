package holder

import (
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/eclipse-xfsc/microservice-core-go/pkg/logr"
	app "github.com/eclipse-xfsc/oid4-vci-credential-verification-service/internal/common"
	"github.com/eclipse-xfsc/oid4-vci-credential-verification-service/internal/model"
	shared "github.com/eclipse-xfsc/oid4-vci-credential-verification-service/internal/services/common"
	"github.com/eclipse-xfsc/oid4-vci-vp-library/model/presentation"
	"github.com/lestrrat-go/jwx/v2/jwa"
	"github.com/lestrrat-go/jwx/v2/jwe"
)

const paradymQueryID = "cmvti86iu09geektg5s95xllw"

// Offline transport roundtrip: the production DID resolver uses a local Universal
// Resolver stub for a Paradym-style did:web. The VP is synthetic; this does not test
// credential issuance, consent, storage or SD-JWT holder-binding verification.
func TestParadymWorkflowRoundtrip(t *testing.T) {
	for _, tc := range []struct {
		name, mode, typ, want    string
		badSignature, missingKey bool
	}{
		{name: "DirectPostJWT", mode: "direct_post.jwt", typ: shared.RequestObjectType},
		{name: "DirectPost", mode: "direct_post", typ: shared.RequestObjectType},
		{name: "InvalidType", mode: "direct_post.jwt", typ: "JWT", want: "typ"},
		{name: "InvalidSignature", mode: "direct_post.jwt", typ: shared.RequestObjectType, badSignature: true, want: "signature verification failed"},
		{name: "MissingEncryptionKey", mode: "direct_post.jwt", typ: shared.RequestObjectType, missingKey: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			raw, err := os.ReadFile("testdata/paradym-request.json")
			if err != nil {
				t.Fatal(err)
			}
			var claims map[string]any
			if err := json.Unmarshal(raw, &claims); err != nil {
				t.Fatal(err)
			}
			public, private, err := ed25519.GenerateKey(rand.Reader)
			if err != nil {
				t.Fatal(err)
			}
			fingerprint := "z" + paradymBase58(append([]byte{0xed, 0x01}, public...))
			did := "did:web:metadata.example.test:paradym:" + fingerprint
			kid := did + "#" + fingerprint
			resolver := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method != http.MethodGet || r.URL.Path != "/1.0/identifiers/"+did {
					t.Errorf("unexpected DID resolution: %s %s", r.Method, r.URL.Path)
					http.NotFound(w, r)
					return
				}
				w.Header().Set("Content-Type", "application/json")
				if err := json.NewEncoder(w).Encode(map[string]any{
					"didResolutionMetadata": map[string]any{},
					"didDocumentMetadata":   map[string]any{},
					"didDocument": map[string]any{
						"@context": []string{"https://www.w3.org/ns/did/v1", "https://w3id.org/security/suites/jws-2020/v1"},
						"id":       did,
						"verificationMethod": []map[string]any{{
							"id": kid, "controller": did, "type": "JsonWebKey2020",
							"publicKeyJwk": map[string]string{"kty": "OKP", "crv": "Ed25519", "x": base64.RawURLEncoding.EncodeToString(public)},
						}},
						"authentication": []string{kid}, "assertionMethod": []string{kid},
					},
				}); err != nil {
					t.Error(err)
				}
			}))
			t.Cleanup(resolver.Close)
			// did-core v2.2.0 appends /1.0/identifiers/ itself.
			t.Setenv("DID_RESOLVER", resolver.URL)
			id := "decentralized_identifier:" + did
			encKey, err := ecdh.P256().GenerateKey(rand.Reader)
			if err != nil {
				t.Fatal(err)
			}
			point := encKey.PublicKey().Bytes()
			metadata := claims["client_metadata"].(map[string]any)
			key := metadata["jwks"].(map[string]any)["keys"].([]any)[0].(map[string]any)
			key["x"] = base64.RawURLEncoding.EncodeToString(point[1:33])
			key["y"] = base64.RawURLEncoding.EncodeToString(point[33:])
			if tc.missingKey {
				delete(metadata, "jwks")
			}
			if tc.mode == "direct_post" {
				delete(metadata, "jwks")
				delete(metadata, "encrypted_response_enc_values_supported")
			}
			now := time.Now().Unix()
			claims["iat"], claims["exp"] = now, now+900
			claims["client_id"], claims["response_mode"] = id, tc.mode
			// A buffered channel avoids cross-goroutine state mutation in the HTTP handler.
			received := make(chan url.Values, 2)
			responseServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method != http.MethodPost || r.URL.Path != "/authorize" || r.URL.Query().Get("session") != "test" || r.Header.Get("Content-Type") != "application/x-www-form-urlencoded" {
					t.Error("unexpected authorization response HTTP envelope")
					w.WriteHeader(400)
					return
				}
				if err := r.ParseForm(); err != nil {
					t.Error(err)
					w.WriteHeader(400)
					return
				}
				received <- r.PostForm
				w.WriteHeader(http.StatusOK)
			}))
			defer responseServer.Close()
			claims["response_uri"] = responseServer.URL + "/authorize?session=test"
			encode := func(v any) string {
				b, err := json.Marshal(v)
				if err != nil {
					t.Fatal(err)
				}
				return base64.RawURLEncoding.EncodeToString(b)
			}
			input := encode(map[string]string{"typ": tc.typ, "alg": "EdDSA", "kid": kid}) + "." + encode(claims)
			signature := ed25519.Sign(private, []byte(input))
			if tc.badSignature {
				valid := input + "." + base64.RawURLEncoding.EncodeToString(signature)
				if _, err := verifyExternalRequestJWT(t.Context(), valid, id); err != nil {
					t.Fatalf("valid signature must pass before testing tampering: %v", err)
				}
				signature[0] ^= 1
			}
			compact := input + "." + base64.RawURLEncoding.EncodeToString(signature)
			requestServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method != http.MethodGet || r.Header.Get("Accept") != shared.RequestObjectMediaType {
					t.Error("unexpected request object fetch")
					w.WriteHeader(400)
					return
				}
				w.Header().Set("Content-Type", shared.RequestObjectMediaType)
				_, _ = io.WriteString(w, compact)
			}))
			defer requestServer.Close()
			link := "openid4vp://?" + url.Values{"request_uri": {requestServer.URL + "/invitation/test/authorization-requests/test/eyJyIjoxfQ"}, "client_id": {id}}.Encode()
			outerID, uri, err := parseRemoteOID4VPURL(link)
			if err != nil {
				t.Fatal(err)
			}
			u, err := url.Parse(uri)
			if err != nil {
				t.Fatal(err)
			}
			object, err := fetchRequestObject(u, t.Context(), outerID, requestServer.Client())
			if tc.want != "" {
				if err == nil || !strings.Contains(err.Error(), tc.want) {
					t.Fatalf("expected %s rejection, got %v", tc.want, err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if object.ClientID != id || object.ResponseMode != tc.mode || object.ResponseType != "vp_token" || object.Nonce != "test-nonce" || object.State != "test-state" || object.DCQLQuery == nil {
				t.Fatal("request claims lost")
			}
			// Missing metadata may be rejected at request validation or at response encryption.
			if err := object.AuthorizationRequest.Validate(); err != nil {
				if tc.missingKey {
					if !strings.Contains(strings.ToLower(err.Error()), "jwks") && !strings.Contains(strings.ToLower(err.Error()), "metadata") && !strings.Contains(strings.ToLower(err.Error()), "encrypt") {
						t.Fatal(err)
					}
					return
				}
				t.Fatal(err)
			}
			if tc.mode == "direct_post.jwt" && !tc.missingKey {
				if object.ClientMetadata == nil || object.ClientMetadata.JWKS == nil || len(object.ClientMetadata.JWKS.Keys) != 1 {
					t.Fatal("encryption metadata lost")
				}
				if strings.Join(object.ClientMetadata.EncryptedResponseEncValuesSupported, ",") != "A128GCM,A256GCM,A128CBC-HS256" {
					t.Fatal("advertised encryption algorithms lost")
				}
			}
			row := &model.VerificationEntry{ClientId: object.ClientID, ResponseUri: object.ResponseURI, ResponseMode: object.ResponseMode, Nonce: object.Nonce, AuthorizationState: object.State, DCQLQuery: *object.DCQLQuery, ClientMetadata: object.ClientMetadata}
			vp := presentation.VPToken{paradymQueryID: {json.RawMessage(`"synthetic-sd-jwt-presentation"`)}}
			env := app.GetEnvironment()
			previous := env.GetConfig()
			env.SetConfig(&model.Config{IsDev: true})
			defer env.SetConfig(previous)
			logger, err := logr.New("info", false, io.Discard)
			if err != nil {
				t.Fatal(err)
			}
			err = postResponse(t.Context(), vp, row, *logger)
			if tc.missingKey {
				if err == nil || !strings.Contains(err.Error(), "jwks") {
					t.Fatalf("expected missing encryption key rejection, got %v", err)
				}
				select {
				case <-received:
					t.Fatal("unexpected POST")
				default:
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			var form url.Values
			select {
			case form = <-received:
			default:
				t.Fatal("no authorization response received")
			}
			var got presentation.AuthorizationResponse
			if tc.mode == "direct_post.jwt" {
				if len(form) != 1 || len(form["response"]) != 1 {
					t.Fatal("expected only encrypted response parameter")
				}
				parts := strings.Split(form.Get("response"), ".")
				if len(parts) != 5 || parts[1] != "" {
					t.Fatal("expected compact ECDH-ES JWE")
				}
				header, err := base64.RawURLEncoding.DecodeString(parts[0])
				if err != nil {
					t.Fatal(err)
				}
				var h map[string]any
				if err := json.Unmarshal(header, &h); err != nil {
					t.Fatal(err)
				}
				if h["alg"] != "ECDH-ES" || h["enc"] != "A128GCM" || h["kid"] != "test-encryption-key" {
					t.Fatalf("unexpected JWE header: %v", h)
				}
				// Independently decrypt with jwx rather than the production concatKDF.
				x, y := elliptic.Unmarshal(elliptic.P256(), point)
				ecdsaKey := &ecdsa.PrivateKey{PublicKey: ecdsa.PublicKey{Curve: elliptic.P256(), X: x, Y: y}}
				ecdsaKey.D = new(big.Int).SetBytes(encKey.Bytes())
				plain, err := jwe.Decrypt([]byte(form.Get("response")), jwe.WithKey(jwa.ECDH_ES, ecdsaKey))
				if err != nil {
					t.Fatal(err)
				}
				if err := json.Unmarshal(plain, &got); err != nil {
					t.Fatal(err)
				}
			} else {
				if len(form) != 2 || form.Has("response") || len(form["vp_token"]) != 1 || len(form["state"]) != 1 {
					t.Fatal("expected direct_post form")
				}
				if err := json.Unmarshal([]byte(form.Get("vp_token")), &got.VPToken); err != nil {
					t.Fatal(err)
				}
				got.State = form.Get("state")
			}
			if got.State != row.AuthorizationState || len(got.VPToken) != 1 || len(got.VPToken[paradymQueryID]) != 1 || string(got.VPToken[paradymQueryID][0]) != string(vp[paradymQueryID][0]) {
				t.Fatal("authorization response differs from submitted presentation")
			}
		})
	}
}

// Encode the Ed25519 multicodec public key (nonzero prefix, no leading zeros).
func paradymBase58(raw []byte) string {
	const alphabet = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
	n := new(big.Int).SetBytes(raw)
	radix, rem := big.NewInt(58), new(big.Int)
	var digits []byte
	for n.Sign() > 0 {
		n.QuoRem(n, radix, rem)
		digits = append(digits, alphabet[rem.Int64()])
	}
	for i, j := 0, len(digits)-1; i < j; i, j = i+1, j-1 {
		digits[i], digits[j] = digits[j], digits[i]
	}
	return string(digits)
}
