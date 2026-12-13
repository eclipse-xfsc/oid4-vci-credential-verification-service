package holder

import (
	"testing"

	"github.com/eclipse-xfsc/oid4-vci-credential-verification-service/internal/common"
	"github.com/eclipse-xfsc/oid4-vci-credential-verification-service/internal/model"
	"github.com/stretchr/testify/require"
)

func TestParsePercentEncodedUrl(t *testing.T) {
	env := common.GetEnvironment()
	previous := env.GetConfig()
	env.SetConfig(&model.Config{})
	t.Cleanup(func() { env.SetConfig(previous) })

	//testUrl := "https://credential-verification-service.default.svc.cluster.local:8080%2Fv1%2Ftenants%2Ftenant_space%2Finternal%2Fpresentation%2Fproof/MEQCICWa10hPZFWuZiYobn_Bi4ENjjmLwLsfIKLCnZ-hekaOAiArXyJaGP1_axCKZai7iya8Pto1fzU94la6kYxFnroeXg/request-object/request.jwt"
	testUrl := "https://auth-cloud-wallet.xfsc.dev/realms/react-keycloak/protocol/openid-connect/auth?client_id=react-keycloak&redirect_uri=https%3A%2F%2Fcloud-wallet.xfsc.dev%2Fen%2Fwallet%2Fcredentials&response_type=code&scope=openid+profile&state=06f6feafb58d4b99b4fcf9df93376cf2&code_challenge=SrQuvTgvsgcHhr5A7KdDuRnsH9JZ9Rjk9kfdUWco_Hc&code_challenge_method=S256&response_mode=query"
	u1, err := parsePercentEncodedUrl(testUrl, false)
	require.NoError(t, err)
	require.NotNil(t, u1)
	require.Equal(t, "auth-cloud-wallet.xfsc.dev", u1.Hostname())
	testUrl = "https://credential-verification-service.default.svc.cluster.local:8080/v1/tenants/tenant_space/presentation/authorize?client_id=https%3A%2F%2Fcredential-verification-service.default.svc.cluster.local%3A8080%2Fpresentation%2FMEQCICWa10hPZFWuZiYobn_Bi4ENjjmLwLsfIKLCnZ-hekaOAiArXyJaGP1_axCKZai7iya8Pto1fzU94la6kYxFnroeXg\\u0026request_uri=https%3A%2F%2Fcredential-verification-service.default.svc.cluster.local%3A8080%252Fv1%252Ftenants%252Ftenant_space%252Finternal%252Fpresentation%252Fproof%2FMEQCICWa10hPZFWuZiYobn_Bi4ENjjmLwLsfIKLCnZ-hekaOAiArXyJaGP1_axCKZai7iya8Pto1fzU94la6kYxFnroeXg%2Frequest-object%2Frequest.jwt"
	u2, err := parsePercentEncodedUrl(testUrl, false)
	require.NoError(t, err)
	require.NotNil(t, u2)
	require.Equal(t, "credential-verification-service.default.svc.cluster.local:8080", u2.Host)
}
