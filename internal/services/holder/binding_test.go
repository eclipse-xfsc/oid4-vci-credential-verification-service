package holder

import (
	"encoding/base64"
	messaging "github.com/eclipse-xfsc/nats-message-library"
	"testing"
)

func TestBindingScope(t *testing.T) {
	p := ProofModel{SignNamespace: "tenant", SignGroup: "account", HolderBindings: map[string]messaging.HolderBinding{"a": {Namespace: "other", Group: "account", KeyId: "key"}}}
	if _, _, err := resolveSDJWTBinding(p, "a", "invalid"); err == nil {
		t.Fatal("foreign namespace accepted")
	}
	if _, _, err := resolveSDJWTBinding(p, "missing", "invalid"); err == nil {
		t.Fatal("missing binding accepted")
	}
	p.HolderBindings["a"] = messaging.HolderBinding{Namespace: "tenant", Group: "account", KeyId: "key"}
	compact := "e30." + base64.RawURLEncoding.EncodeToString([]byte(`{"cnf":{"kid":"key"}}`)) + ".sig"
	if _, _, err := resolveSDJWTBinding(p, "a", compact); err == nil {
		t.Fatal("unsupported confirmation accepted")
	}
}
