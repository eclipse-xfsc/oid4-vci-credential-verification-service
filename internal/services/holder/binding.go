package holder

import (
	"crypto"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	messaging "github.com/eclipse-xfsc/nats-message-library"
	"github.com/golang-jwt/jwt/v5"
	"github.com/lestrrat-go/jwx/v2/jwk"
	"strings"
)

func resolveSDJWTBinding(payload ProofModel, id, compact string) (messaging.HolderBinding, jwk.Key, error) {
	b, ok := payload.HolderBindings[id]
	if !ok {
		return b, nil, fmt.Errorf("credential %s: missing holder binding (unbound SD-JWT signing not supported)", id)
	}
	if b.Namespace == "" || b.Group == "" || b.KeyId == "" || b.Namespace != payload.SignNamespace || b.Group != payload.SignGroup {
		return b, nil, errors.New("holder binding outside authorized profile scope")
	}
	parts := strings.Split(strings.Split(compact, "~")[0], ".")
	if len(parts) != 3 {
		return b, nil, errors.New("invalid issuer JWT")
	}
	raw, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return b, nil, err
	}
	var claims struct {
		Cnf map[string]json.RawMessage `json:"cnf"`
	}
	if err = json.Unmarshal(raw, &claims); err != nil {
		return b, nil, err
	}
	if len(claims.Cnf) != 1 || claims.Cnf["jwk"] == nil {
		return b, nil, errors.New("unsupported confirmation method")
	}
	var publicFields map[string]json.RawMessage
	if err := json.Unmarshal(claims.Cnf["jwk"], &publicFields); err != nil {
		return b, nil, err
	}
	for _, name := range []string{"d", "p", "q", "dp", "dq", "qi", "oth", "k"} {
		if _, exists := publicFields[name]; exists {
			return b, nil, errors.New("private confirmation key forbidden")
		}
	}
	key, err := jwk.ParseKey(claims.Cnf["jwk"])
	if err != nil {
		return b, nil, err
	}
	if string(key.KeyType()) == "oct" {
		return b, nil, errors.New("asymmetric confirmation key required")
	}
	thumb, err := key.Thumbprint(crypto.SHA256)
	if err != nil {
		return b, nil, err
	}
	if b.JWKThumbprint != "" && b.JWKThumbprint != base64.RawURLEncoding.EncodeToString(thumb) {
		return b, nil, errors.New("holder binding thumbprint mismatch")
	}
	return b, key, nil
}

// Verify the actual signer output against the issuer's confirmation key before transmission.
func verifyBindingProof(signed, original string, key jwk.Key, audience, nonce string) error {
	if audience == "" || nonce == "" {
		return errors.New("missing transaction binding")
	}
	i := strings.LastIndex(signed, "~")
	if i < 0 || i == len(signed)-1 {
		return errors.New("missing key binding JWT")
	}
	if strings.Split(signed, "~")[0] != strings.Split(original, "~")[0] {
		return errors.New("signer changed issuer JWT")
	}
	var public any
	if err := key.Raw(&public); err != nil {
		return err
	}
	token, err := jwt.Parse(signed[i+1:], func(t *jwt.Token) (any, error) { return public, nil }, jwt.WithValidMethods([]string{"ES256", "ES384", "ES512", "RS256", "RS384", "RS512", "PS256", "PS384", "PS512", "EdDSA"}), jwt.WithAudience(audience), jwt.WithIssuedAt())
	if err != nil {
		return fmt.Errorf("invalid key binding signature: %w", err)
	}
	claims, ok := token.Claims.(jwt.MapClaims)
	if !ok || token.Header["typ"] != "kb+jwt" || claims["nonce"] != nonce || claims["iat"] == nil {
		return errors.New("invalid key binding claims")
	}
	// SD-JWT uses the issuer's _sd_alg, defaulting to SHA-256. Other algorithms fail closed here.
	parts := strings.Split(strings.Split(original, "~")[0], ".")
	raw, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return err
	}
	var issuer map[string]any
	if err = json.Unmarshal(raw, &issuer); err != nil {
		return err
	}
	if alg, ok := issuer["_sd_alg"]; ok && alg != "sha-256" {
		return errors.New("unsupported SD-JWT hash algorithm")
	}
	hash := sha256.Sum256([]byte(signed[:i+1]))
	if claims["sd_hash"] != base64.RawURLEncoding.EncodeToString(hash[:]) {
		return errors.New("key binding hash mismatch")
	}
	return nil
}

func rejectLDPBinding(data any) error {
	raw, err := json.Marshal(data)
	if err != nil {
		return err
	}
	var claims map[string]json.RawMessage
	if err = json.Unmarshal(raw, &claims); err != nil {
		return err
	}
	if claims["cnf"] != nil {
		return errors.New("explicit W3C credential binding not supported by VP signer")
	}
	return nil
}
