package common

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"strings"
)

const RequestObjectType = "oauth-authz-req+jwt"
const RequestObjectMediaType = "application/" + RequestObjectType
const RequestObjectAudience = "https://self-issued.me/v2"

// RequestObjectHeader checks the actual compact JWS protected header, not the signer input.
// This is a structural check only; the holder must still verify the signature.
func RequestObjectHeader(compact string) (map[string]interface{}, error) {
	parts := strings.Split(compact, ".")
	if len(parts) != 3 || parts[0] == "" || parts[1] == "" || parts[2] == "" {
		return nil, fmt.Errorf("request object must be compact signed JWS")
	}
	raw, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return nil, err
	}
	var header map[string]interface{}
	if err := json.Unmarshal(raw, &header); err != nil {
		return nil, err
	}
	if header["typ"] != RequestObjectType {
		return nil, fmt.Errorf("invalid request object typ: expected %s", RequestObjectType)
	}
	alg, _ := header["alg"].(string)
	switch alg {
	case "EdDSA", "ES256", "RS256", "PS256":
	default:
		return nil, fmt.Errorf("unsupported JWS algorithm")
	}
	return header, nil
}

// ValidateRequestObjectAudience implements the static-discovery profile.
func ValidateRequestObjectAudience(claims map[string]interface{}) error {
	switch aud := claims["aud"].(type) {
	case string:
		if aud == RequestObjectAudience {
			return nil
		}
	case []interface{}:
		if len(aud) == 1 && aud[0] == RequestObjectAudience {
			return nil
		}
	}
	return fmt.Errorf("invalid request object audience: expected %s", RequestObjectAudience)
}
