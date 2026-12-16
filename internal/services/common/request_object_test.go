package common

import (
	"encoding/base64"
	"testing"
)

func TestRequestObjectHeader(t *testing.T) {
	for _, tc := range []struct {
		header string
		valid  bool
	}{
		{`{"typ":"oauth-authz-req+jwt","alg":"ES256"}`, true},
		{`{"typ":"JWT","alg":"ES256"}`, false},
		{`{"alg":"ES256"}`, false},
		{`{"typ":"oauth-authz-req+jwt","alg":"none"}`, false},
	} {
		token := base64.RawURLEncoding.EncodeToString([]byte(tc.header)) + ".e30.AAAA"
		_, err := RequestObjectHeader(token)
		if (err == nil) != tc.valid {
			t.Errorf("header %s: %v", tc.header, err)
		}
	}
}

func TestRequestObjectAudience(t *testing.T) {
	for _, tc := range []struct {
		aud   interface{}
		valid bool
	}{
		{RequestObjectAudience, true}, {[]interface{}{RequestObjectAudience}, true}, {nil, false}, {"https://other.example", false},
	} {
		if err := ValidateRequestObjectAudience(map[string]interface{}{"aud": tc.aud}); (err == nil) != tc.valid {
			t.Errorf("audience %v: %v", tc.aud, err)
		}
	}
}
