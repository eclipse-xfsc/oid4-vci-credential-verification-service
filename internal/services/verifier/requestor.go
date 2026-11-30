package verifier

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"time"

	"github.com/eclipse-xfsc/oid4-vci-vp-library/model/presentation"

	logr "github.com/eclipse-xfsc/microservice-core-go/pkg/logr"

	"github.com/cloudevents/sdk-go/v2/event"
	cloudeventprovider "github.com/eclipse-xfsc/cloud-event-provider"
	msg "github.com/eclipse-xfsc/crypto-provider-service/v2/pkg/messaging"
	msglib "github.com/eclipse-xfsc/nats-message-library"
	commonMessageTypes "github.com/eclipse-xfsc/nats-message-library/common"
	"github.com/eclipse-xfsc/oid4-vci-credential-verification-service/internal/model"
	"github.com/eclipse-xfsc/oid4-vci-credential-verification-service/internal/services/common"
	"github.com/eclipse-xfsc/oid4-vci-credential-verification-service/pkg/messaging"
	"github.com/google/uuid"
)

type PresentationRequestor struct {
	client                   *cloudeventprovider.CloudEventProviderClient
	notifyClient             *cloudeventprovider.CloudEventProviderClient
	storageClient            *cloudeventprovider.CloudEventProviderClient
	signerClient             *cloudeventprovider.CloudEventProviderClient
	logger                   logr.Logger
	presentationRequestTopic string
	storagePubTopic          string
	config                   *model.Config
}

const CredentialApiGroup = "/presentation"
const InternalApiGroup = "/internal"
const DirectGroup = "/proof"

func (requestor *PresentationRequestor) Initialize(config *model.Config, logger logr.Logger) error {
	requestor.logger = logger
	requestor.config = config

	if config.PresentationRequest == "" {
		return errors.New("Invalid Subject for Nats.")
	}

	requestor.presentationRequestTopic = config.PresentationRequest
	requestor.storagePubTopic = config.StorageRequest

	if requestor.storagePubTopic == "" {
		requestor.storagePubTopic = msglib.StorageTopic
	}

	client, err := cloudeventprovider.New(cloudeventprovider.Config{Protocol: cloudeventprovider.ProtocolTypeNats, Settings: cloudeventprovider.NatsConfig{
		Url:          config.Nats.Url,
		QueueGroup:   config.Nats.QueueGroup,
		TimeoutInSec: time.Minute,
	}}, cloudeventprovider.Rep, config.PresentationRequest)

	if err != nil {
		logger.Error(err, "Error during message creation")
		return err
	}

	requestor.client = client

	client2, err := cloudeventprovider.New(cloudeventprovider.Config{Protocol: config.Protocol, Settings: cloudeventprovider.NatsConfig{
		Url:          config.Nats.Url,
		QueueGroup:   config.Nats.QueueGroup,
		TimeoutInSec: time.Minute,
	}}, cloudeventprovider.Pub, config.ProofNotify)

	if err != nil {
		logger.Error(err, "Error during message creation")
		return err
	}

	requestor.notifyClient = client2

	client3, err := cloudeventprovider.New(cloudeventprovider.Config{Protocol: config.Protocol, Settings: cloudeventprovider.NatsConfig{
		Url:          config.Nats.Url,
		QueueGroup:   config.Nats.QueueGroup,
		TimeoutInSec: time.Minute,
	}}, cloudeventprovider.Pub, requestor.storagePubTopic)

	if err != nil {
		logger.Error(err, "Error during message creation")
		return err
	}

	requestor.storageClient = client3

	client4, err := cloudeventprovider.New(cloudeventprovider.Config{Protocol: config.Protocol, Settings: cloudeventprovider.NatsConfig{
		Url:          config.Nats.Url,
		QueueGroup:   config.Nats.QueueGroup,
		TimeoutInSec: time.Minute,
	}}, cloudeventprovider.Req, config.SignerService.SignerTopic)

	if err != nil {
		logger.Error(err, "Error during message creation")
		return err
	}

	requestor.signerClient = client4

	return err
}

func (requestor *PresentationRequestor) GetRequestObjectAndSetObjectFetched(ctx context.Context, schema, host, path string, id string, tenantId, groupId, did, key string) ([]byte, error) {

	// The request-object endpoint is called by external wallets, which do not
	// send XFSC-specific x-groupId headers. Derive the group exclusively from
	// the cryptographically verified state token.
	state, err := common.DecodeVerificationState(id)
	if err != nil {
		return nil, fmt.Errorf("invalid request object state: %w", err)
	}

	requestor.logger.Info("OID4VP request object requested", "tenantId", tenantId, "groupId", state.GroupId, "requestId", state.RequestId)
	row, err := common.GetEntryFromDb(ctx, tenantId, id)

	if err == nil {
		if row.GroupId != state.GroupId || row.RequestId != state.RequestId {
			return nil, errors.New("request object state does not match stored authorization")
		}
		if row.ProfileKeyNamespace == "" || row.ProfileKeyGroup == "" || row.ProfileKeyID == "" {
			return nil, errors.New("missing signer snapshot in authorization state")
		}

		authRequest, pb, err := requestObjectClaims(row, id, time.Now())
		if err != nil {
			return nil, err
		}
		requestor.logger.Info("OID4VP authorization request prepared", "tenantId", tenantId, "groupId", state.GroupId, "requestId", state.RequestId, "responseMode", authRequest.ResponseMode, "responseType", authRequest.ResponseType)

		req := createRequestObjectTokenRequest(row, pb)

		js, err := json.Marshal(req)

		if err != nil {
			return nil, err
		}

		ev, err := cloudeventprovider.NewEvent("request", "signer.signToken", js)

		if err != nil {
			return nil, err
		}

		common.LogRouting("signer.create_token.send", req.TenantId, req.GroupId, row.RequestId, req.Namespace, req.Group, req.Key, false)
		requestor.logger.Info("OID4VP signer correlation", "requestId", row.RequestId, "signerRequestId", req.RequestId)
		res, err := requestor.signerClient.RequestCtx(ctx, ev)
		common.LogRouting("signer.create_token.transport_result", req.TenantId, req.GroupId, row.RequestId, req.Namespace, req.Group, req.Key, err != nil)

		if err != nil {
			return nil, err
		}

		var rep msg.CreateTokenReply

		err = json.Unmarshal(res.DataEncoded, &rep)
		common.LogRouting("signer.create_token.decode_result", req.TenantId, req.GroupId, row.RequestId, req.Namespace, req.Group, req.Key, err != nil)

		if err != nil {
			return nil, err
		}

		requestor.logger.Info("OID4VP signer reply routing", "tenantId", req.TenantId, "groupId", req.GroupId,
			"requestId", row.RequestId, "signerRequestId", req.RequestId,
			"replyTenantId", rep.TenantId, "replyGroupId", rep.GroupId, "replyRequestId", rep.RequestId,
			"namespace", req.Namespace, "keyGroup", req.Group,
			"replyRoutingMismatch", (rep.TenantId != "" && rep.TenantId != req.TenantId) || (rep.GroupId != "" && rep.GroupId != req.GroupId) || (rep.RequestId != "" && rep.RequestId != req.RequestId))
		if rep.Error != nil || len(rep.Token) == 0 {
			common.LogRouting("signer.create_token.rejected", req.TenantId, req.GroupId, row.RequestId, req.Namespace, req.Group, req.Key, true)
			return nil, errors.New("signer rejected request or returned empty token")
		}
		common.LogRouting("signer.create_token.success", req.TenantId, req.GroupId, row.RequestId, req.Namespace, req.Group, req.Key, false)
		requestor.logger.Info("OID4VP signer replied", "tenantId", tenantId, "requestId", state.RequestId, "tokenBytes", len(rep.Token))

		err = common.UpdateDbStatus(ctx, tenantId, string(model.PresentationRequestObjectFetched), id)

		if err != nil {
			return nil, err
		}

		return rep.Token, nil
	}
	return nil, err
}

func (requestor *PresentationRequestor) reply(ctx context.Context, event event.Event) (*event.Event, error) {
	if event.Type() == messaging.PresentationResultGetType {
		var query messaging.PresentationResultGetRequest
		if err := json.Unmarshal(event.Data(), &query); err != nil {
			return requestor.presentationResultReply(messaging.PresentationResultGetReply{Error: "invalid request JSON"})
		}
		if query.TenantID == "" || query.GroupID == "" || query.PresentationID == "" {
			return requestor.presentationResultReply(messaging.PresentationResultGetReply{Error: "tenant_id, group_id and presentation_id required"})
		}
		row, err := common.GetEntryFromDb(ctx, query.TenantID, query.PresentationID)
		if err != nil {
			return requestor.presentationResultReply(messaging.PresentationResultGetReply{PresentationID: query.PresentationID, Error: "transaction not found"})
		}
		if row.GroupId != query.GroupID {
			return requestor.presentationResultReply(messaging.PresentationResultGetReply{PresentationID: query.PresentationID, Error: "group access denied"})
		}
		reply := messaging.PresentationResultGetReply{PresentationID: query.PresentationID, RequestID: row.RequestId, GroupID: row.GroupId, Status: row.State}
		if row.State == string(model.PresentationReceived) && len(row.Presentation) > 0 {
			reply.Presentation = row.Presentation
		} else {
			reply.Error = "verified presentation not yet available"
		}
		return requestor.presentationResultReply(reply)
	}

	if strings.Compare(event.Type(), messaging.PresentationAuthorizationType) == 0 {

		var authorizationRequest messaging.PresentationAuthorizationCreationRequest

		reply := messaging.PresentationAuthorizationCreationReply{
			BaseReply: commonMessageTypes.Reply{
				TenantId:  authorizationRequest.TenantId,
				GroupId:   authorizationRequest.GroupId,
				RequestId: authorizationRequest.RequestId,
			},
		}

		err := json.Unmarshal(event.Data(), &authorizationRequest)

		if err != nil {
			return nil, errors.New("problem during marshaling")
		}

		if authorizationRequest.PermissionSet == "" {
			return requestor.AuthorizationReplyError(reply, errors.New("permission_set required"), "invalid authorization")
		}

		state, err := common.EncodeVerificationState(authorizationRequest.GroupId, authorizationRequest.RequestId)
		if err != nil {
			return requestor.AuthorizationReplyError(reply, err, "error during state creation")
		}

		reply.PresentationId = state // compatibility: this field now carries the opaque verification state
		profile, profileErr := common.GetPresentationProfile(ctx, authorizationRequest.TenantId, authorizationRequest.GroupId, "verifier", "machine")
		if profileErr != nil {
			return requestor.AuthorizationReplyError(reply, profileErr, "profile lookup failed")
		}
		clientID := "decentralized_identifier:" + profile.DID
		reply.RequestUri, err = requestor.buildUri(profile.Origin, clientID, state)

		requestOptions := common.PresentationRequestOptions{
			TenantId:  authorizationRequest.TenantId,
			RequestId: authorizationRequest.RequestId,
			GroupId:   authorizationRequest.GroupId,
			Ttl:       authorizationRequest.Ttl,
			ClientId:  clientID,
		}

		if err != nil {
			return requestor.AuthorizationReplyError(reply, err, "error during build uri")
		}

		_, err = requestor.CreateFromPolicy(ctx, authorizationRequest.TenantId, authorizationRequest.GroupId, "machine", authorizationRequest.PermissionSet, requestOptions)

		if err != nil {
			return requestor.AuthorizationReplyError(reply, err, "error during db adding")
		}

		b, err := json.Marshal(reply)

		if err != nil {
			return requestor.AuthorizationReplyError(reply, err, "error in json marshalling")
		}

		e, err := cloudeventprovider.NewEvent(requestor.presentationRequestTopic, messaging.PresentationAuthorizationType, b)

		return &e, err
	}

	reply := messaging.PresentationAuthorizationCreationReply{}

	return requestor.AuthorizationReplyError(reply, errors.ErrUnsupported, "error in json marshalling")
}

// CreateFromPolicy is shared by internal HTTP and NATS entrypoints.
func (requestor *PresentationRequestor) CreateFromPolicy(ctx context.Context, tenant, group, interaction, permissionSet string, options common.PresentationRequestOptions) (*PresentationPolicy, error) {
	policy, profile, err := ResolvePresentationPolicy(ctx, tenant, group, interaction, permissionSet)
	if err != nil {
		return nil, err
	}
	if options.TenantId != tenant || options.GroupId != group {
		return nil, errors.New("authorization options do not match tenant/group context")
	}
	common.LogRouting("authorization.profile_resolved", tenant, group, options.RequestId, profile.KeyNamespace, profile.KeyGroup, profile.KeyID, false)
	options.ClientId = "decentralized_identifier:" + profile.DID
	options.ProfileOrigin = profile.Origin
	options.ProfileInteraction = interaction
	options.ProfileKeyNamespace = profile.KeyNamespace
	options.ProfileKeyGroup = profile.KeyGroup
	options.ProfileKeyID = profile.KeyID
	if options.Ttl == 0 {
		options.Ttl = profile.RequestObjectTTLSeconds
	}
	if err = requestor.CreatePresentationRequest(policy.DCQLQuery, options, ctx); err != nil {
		return nil, err
	}
	return policy, nil
}

func (requestor *PresentationRequestor) CreatePresentationRequest(query presentation.DCQLQuery, options common.PresentationRequestOptions, ctx context.Context) error {
	if err := query.Validate(); err != nil {
		return err
	}
	if _, err := presentation.ParseClientIdentifier(options.ClientId); err != nil {
		return fmt.Errorf("invalid client_id: %w", err)
	}
	return common.AddDCQLQueryToDb(query, options, ctx)
}

func (requestor *PresentationRequestor) AuthorizationReplyError(reply messaging.PresentationAuthorizationCreationReply, err error, message string) (*event.Event, error) {

	reply.BaseReply = commonMessageTypes.Reply{
		Error: &commonMessageTypes.Error{
			Status: 500,
			Msg:    fmt.Sprintf("%s: %s", message, err.Error()),
		},
	}

	b, err := json.Marshal(reply)

	if err != nil {
		requestor.logger.Error(err, message, err)
	}

	e, err := cloudeventprovider.NewEvent(requestor.presentationRequestTopic, messaging.PresentationAuthorizationErrorType, b)

	return &e, err
}

func (requestor *PresentationRequestor) Listen() {
	for {
		if err := requestor.client.Reply(requestor.reply); err != nil {
			requestor.logger.Error(err, "Subscription failed.")
		}
	}
}

func (requestor *PresentationRequestor) Close() {
	requestor.client.Close()
}

func (requestor *PresentationRequestor) Alive() bool {
	return requestor.client.Alive()
}

func (requestor *PresentationRequestor) buildUri(origin, clientID, id string) (string, error) {
	base, err := url.Parse(origin)
	if err != nil || base.Scheme != "https" || base.Host == "" {
		return "", errors.New("invalid profile origin")
	}
	requestURI := origin + common.VerifierRequestObjectPath + "/" + url.PathEscape(id) + "/request-object/request.jwt"
	q := url.Values{"client_id": {clientID}, "request_uri": {requestURI}}
	return "openid4vp://?" + q.Encode(), nil
}

func (requestor *PresentationRequestor) publishStatus(tenantId, groupId string, requestId string, presentationId string, status string) {

	msg := messaging.ProofNotifyEvent{
		Reply: commonMessageTypes.Reply{
			TenantId:  tenantId,
			GroupId:   groupId,
			RequestId: requestId,
		},
		PresentationId: presentationId,
		Status:         status,
	}
	b, err := json.Marshal(msg)

	if err != nil {
		requestor.logger.Error(err, "error in json marshalling", err)
		return
	}

	e, err := cloudeventprovider.NewEvent(requestor.presentationRequestTopic, messaging.ProofNotifyType, b)

	if err != nil {
		requestor.logger.Error(err, "error in json marshalling", err)
		return
	}

	err = requestor.notifyClient.Pub(e)

	if err != nil {
		requestor.logger.Error(err, "error in json marshalling", err)
		return
	}
}

func (requestor *PresentationRequestor) presentationResultReply(reply messaging.PresentationResultGetReply) (*event.Event, error) {
	data, err := json.Marshal(reply)
	if err != nil {
		return nil, err
	}
	e, err := cloudeventprovider.NewEvent(requestor.presentationRequestTopic, messaging.PresentationResultReplyType, data)
	if err != nil {
		return nil, err
	}
	return &e, nil
}

// requestObjectClaims returns the Authorization Request of the stored
// authorization row, identified by its state, and the claims of the Request
// Object that carries it, ready to be signed.
func requestObjectClaims(row *model.VerificationEntry, state string, now time.Time) (presentation.AuthorizationRequest, []byte, error) {
	clientUrl, err := url.Parse(row.ProfileOrigin + common.VerifierRequestObjectPath + "/" + url.PathEscape(state))
	if err != nil {
		return presentation.AuthorizationRequest{}, nil, err
	}

	authRequest := presentation.AuthorizationRequest{
		ClientID:       row.ClientId,
		ResponseURI:    clientUrl.String(),
		ResponseType:   "vp_token",
		Nonce:          row.Nonce,
		State:          state,
		ResponseMode:   "direct_post",
		DCQLQuery:      &row.DCQLQuery,
		ClientMetadata: requestObjectClientMetadata(row.DCQLQuery),
		Expiration:     now.Add(15 * time.Minute).Unix(),
	}
	if err := authRequest.Validate(); err != nil {
		return presentation.AuthorizationRequest{}, nil, fmt.Errorf("invalid OID4VP authorization request: %w", err)
	}

	pb, err := requestObjectPayload(authRequest)
	if err != nil {
		return presentation.AuthorizationRequest{}, nil, err
	}

	return authRequest, pb, nil
}

// staticDiscoveryAudience is the aud of a Request Object when the Verifier
// does not know the Wallet that receives it (OpenID4VP 1.0, Section 5.8).
const staticDiscoveryAudience = "https://self-issued.me/v2"

// requestObjectPayload returns the claims of the Request Object: the
// Authorization Request parameters plus the aud claim of Section 5.8.
func requestObjectPayload(authRequest presentation.AuthorizationRequest) ([]byte, error) {
	pb, err := json.Marshal(authRequest)
	if err != nil {
		return nil, err
	}

	var claims map[string]any
	if err := json.Unmarshal(pb, &claims); err != nil {
		return nil, err
	}
	claims["aud"] = staticDiscoveryAudience

	return json.Marshal(claims)
}

// formatRequirements lists what the verification chain accepts per format.
// The SD-JWT service verifies Key Binding JWTs signed with ES256 only.
var formatRequirements = map[string]presentation.FormatMetadata{
	"dc+sd-jwt": {KBJWTAlgValues: []string{"ES256"}},
}

// requestObjectClientMetadata returns the client_metadata of the Request
// Object: vp_formats_supported for each format the DCQL query requests and the
// verifier can verify (presentationVerifyFormat). With the
// decentralized_identifier prefix, all Verifier metadata other than the public
// key comes from client_metadata (OpenID4VP 1.0, Sections 5.1 and 5.9.3).
func requestObjectClientMetadata(query presentation.DCQLQuery) *presentation.VerifierMetadata {
	formats := make(map[string]presentation.FormatMetadata, len(query.Credentials))
	for _, credential := range query.Credentials {
		if _, err := presentationVerifyFormat(credential.Format); err != nil {
			continue
		}
		format := string(credential.Format)
		formats[format] = formatRequirements[format]
	}
	if len(formats) == 0 {
		return nil
	}

	return &presentation.VerifierMetadata{VPFormatsSupported: formats}
}

func createRequestObjectTokenRequest(
	row *model.VerificationEntry,
	pb []byte,
) msg.CreateTokenRequest {
	did := strings.TrimPrefix(
		row.ClientId,
		"decentralized_identifier:",
	)

	kid := did + "#" + row.ProfileKeyID

	header, _ := json.Marshal(map[string]string{
		"typ": "oauth-authz-req+jwt",
		"kid": kid,
	})

	return msg.CreateTokenRequest{
		Request: commonMessageTypes.Request{
			TenantId:  row.TenantId,
			GroupId:   row.GroupId,
			RequestId: uuid.NewString(),
		},
		Namespace: row.ProfileKeyNamespace,
		Group:     row.ProfileKeyGroup,
		Key:       row.ProfileKeyID,
		Payload:   pb,
		Header:    header,
	}
}
