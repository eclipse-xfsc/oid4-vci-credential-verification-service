package holder

import (
	"context"
	"errors"
	"fmt"

	commonTypes "github.com/eclipse-xfsc/oid4-vci-credential-verification-service/internal/common"
	"github.com/eclipse-xfsc/oid4-vci-credential-verification-service/internal/model"
	shared "github.com/eclipse-xfsc/oid4-vci-credential-verification-service/internal/services/common"
)

// FulfillSelected is shared by manual HTTP approval and automated NATS processing.
func FulfillSelected(ctx context.Context, cfg *model.Config, row *model.VerificationEntry, selection PresentationSelection) error {
	if row == nil {
		return errors.New("missing presentation request")
	}
	interaction := "human"
	if row.ConsentMode == model.ConsentAuto {
		interaction = "machine"
	} else if row.ConsentMode != model.ConsentManual {
		return errors.New("unsupported consent mode")
	}
	profile, err := shared.GetPresentationProfile(ctx, row.TenantId, row.GroupId, "holder", interaction)
	if err != nil {
		return err
	}
	acquired, err := shared.TransitionPresentation(ctx, row, model.StatusPending, model.StatusProcessing)
	if err != nil {
		return err
	}
	if !acquired {
		return errors.New("request is not pending")
	}
	transmitted := false
	defer func() {
		if !transmitted {
			_, _ = shared.TransitionPresentation(ctx, row, model.StatusProcessing, model.StatusFailed)
		}
	}()
	storage, err := resolveStorage(ctx, cfg, row)
	if err != nil {
		return err
	}
	selectedResult, err := FilterSelectedCredentials(storage.Groups, selection)
	if err != nil {
		return err
	}
	proof := ProofModel{Payload: selectedResult, SignNamespace: profile.KeyNamespace, SignGroup: profile.KeyGroup, SignKey: profile.KeyID, HolderDid: profile.DID, HolderBindings: storage.HolderBindings}
	logger := commonTypes.GetEnvironment().GetLogger()
	token, err := signerServiceSignPresentations(proof, row, logger, cfg)
	if err != nil {
		return err
	}
	if err = token.ValidateAgainst(&row.DCQLQuery); err != nil {
		return fmt.Errorf("DCQL selection invalid: %w", err)
	}
	if err = postResponse(ctx, token, row, logger); err != nil {
		return err
	}
	transmitted = true
	_, err = shared.TransitionPresentation(ctx, row, model.StatusProcessing, model.StatusCompleted)
	return err
}
