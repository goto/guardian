package appeal

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"reflect"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/go-playground/validator/v10"
	"github.com/mitchellh/mapstructure"
	"golang.org/x/sync/errgroup"

	"github.com/goto/guardian/core/comment"
	"github.com/goto/guardian/core/event"
	"github.com/goto/guardian/core/grant"
	"github.com/goto/guardian/core/policy"
	"github.com/goto/guardian/domain"
	"github.com/goto/guardian/pkg/evaluator"
	"github.com/goto/guardian/pkg/http"
	"github.com/goto/guardian/pkg/log"
	"github.com/goto/guardian/plugins/notifiers"
	"github.com/goto/guardian/utils"
)

const (
	AuditKeyBulkInsert     = "appeal.bulkInsert"
	AuditKeyUpdate         = "appeal.update"
	AuditKeyCancel         = "appeal.cancel"
	AuditKeyApprove        = "appeal.approve"
	AuditKeyReject         = "appeal.reject"
	AuditKeyRevoke         = "appeal.revoke"
	AuditKeyExtend         = "appeal.extend"
	AuditKeyAddApprover    = "appeal.addApprover"
	AuditKeyDeleteApprover = "appeal.deleteApprover"

	RevokeReasonForExtension = "Automatically revoked for grant extension"
	RevokeReasonForOverride  = "Automatically revoked for grant override"
)

var TimeNow = time.Now

//go:generate mockery --name=repository --exported --with-expecter
type repository interface {
	BulkUpsert(context.Context, []*domain.Appeal) error
	Find(context.Context, *domain.ListAppealsFilter) ([]*domain.Appeal, error)
	GetByID(ctx context.Context, id string) (*domain.Appeal, error)
	UpdateByID(context.Context, *domain.Appeal) error
	Update(context.Context, *domain.Appeal) error
	UpdateWithLock(ctx context.Context, appealID string, prevGrant *domain.Grant, fn func(*domain.Appeal) error) (*domain.Appeal, error)
	UpdateLabels(context.Context, *domain.Appeal) error
	GetAppealsTotalCount(context.Context, *domain.ListAppealsFilter) (int64, error)
	GenerateSummary(context.Context, *domain.ListAppealsFilter) (*domain.SummaryResult, error)
}

//go:generate mockery --name=iamManager --exported --with-expecter
type iamManager interface {
	domain.IAMManager
}

//go:generate mockery --name=notifier --exported --with-expecter
type notifier interface {
	notifiers.Client
}

//go:generate mockery --name=policyService --exported --with-expecter
type policyService interface {
	Find(context.Context, domain.ListPoliciesFilter) ([]*domain.Policy, error)
	GetOne(context.Context, string, uint) (*domain.Policy, error)
}

//go:generate mockery --name=approvalService --exported --with-expecter
type approvalService interface {
	AddApprover(ctx context.Context, approvalID, email string) error
	DeleteApprover(ctx context.Context, approvalID, email string) error
	BulkInsert(ctx context.Context, approvals []*domain.Approval) error
	UpdateApproval(ctx context.Context, approval *domain.Approval) error
}

//go:generate mockery --name=providerService --exported --with-expecter
type providerService interface {
	Find(context.Context, domain.ListProvidersFilter) ([]*domain.Provider, error)
	GrantAccess(context.Context, domain.Grant) error
	RevokeAccess(context.Context, domain.Grant) error
	ValidateAppeal(context.Context, *domain.Appeal, *domain.Provider, *domain.Policy) error
	GetPermissions(context.Context, *domain.ProviderConfig, string, string) ([]interface{}, error)
	IsExclusiveRoleAssignment(context.Context, string, string) bool
	GetDependencyGrants(context.Context, domain.Grant) ([]*domain.Grant, error)
}

//go:generate mockery --name=resourceService --exported --with-expecter
type resourceService interface {
	Find(context.Context, domain.ListResourcesFilter) ([]*domain.Resource, error)
	Get(context.Context, *domain.ResourceIdentifier) (*domain.Resource, error)
}

//go:generate mockery --name=grantService --exported --with-expecter
type grantService interface {
	List(context.Context, domain.ListGrantsFilter) ([]domain.Grant, error)
	Prepare(context.Context, domain.Appeal) (*domain.Grant, error)
	Revoke(ctx context.Context, id, actor, reason string, opts ...grant.Option) (*domain.Grant, error)
	Create(ctx context.Context, grant *domain.Grant) error
}

//go:generate mockery --name=auditLogger --exported --with-expecter
type auditLogger interface {
	Log(ctx context.Context, action string, data interface{}) error
}

//go:generate mockery --name=labelingService --exported --with-expecter
type labelingService interface {
	ApplyLabels(ctx context.Context, appeal *domain.Appeal, resource *domain.Resource, policy *domain.Policy) (map[string]*domain.LabelMetadata, error)
	ValidateUserLabels(ctx context.Context, labels map[string]string, config *domain.UserLabelConfig) error
	MergeLabels(policyLabels, userLabels map[string]*domain.LabelMetadata, allowOverride bool) map[string]*domain.LabelMetadata
}

type CreateAppealOption func(*createAppealOptions)

type createAppealOptions struct {
	IsAdditionalAppeal bool
	DryRun             bool
}

func CreateWithAdditionalAppeal() CreateAppealOption {
	return func(opts *createAppealOptions) {
		opts.IsAdditionalAppeal = true
	}
}

func CreateWithDryRun() CreateAppealOption {
	return func(opts *createAppealOptions) {
		opts.DryRun = true
	}
}

type ServiceDeps struct {
	Repository      repository
	ApprovalService approvalService
	ResourceService resourceService
	ProviderService providerService
	PolicyService   policyService
	GrantService    grantService
	CommentService  *comment.Service
	EventService    *event.Service
	IAMManager      iamManager
	LabelingService labelingService

	Notifier    notifier
	Validator   *validator.Validate
	Logger      log.Logger
	AuditLogger auditLogger
}

// Service handling the business logics
type Service struct {
	repo            repository
	approvalService approvalService
	resourceService resourceService
	providerService providerService
	policyService   policyService
	grantService    grantService
	commentService  *comment.Service
	eventService    *event.Service
	iam             domain.IAMManager
	labelingService labelingService

	notifier    notifier
	validator   *validator.Validate
	logger      log.Logger
	auditLogger auditLogger

	postHookTimeout time.Duration
	TimeNow         func() time.Time
}

// NewService returns service struct
func NewService(deps ServiceDeps) *Service {
	return &Service{
		deps.Repository,
		deps.ApprovalService,
		deps.ResourceService,
		deps.ProviderService,
		deps.PolicyService,
		deps.GrantService,
		deps.CommentService,
		deps.EventService,
		deps.IAMManager,
		deps.LabelingService,

		deps.Notifier,
		deps.Validator,
		deps.Logger,
		deps.AuditLogger,
		DefaultPostHookTimeout,
		time.Now,
	}
}

// GetByID returns one record by id
func (s *Service) GetByID(ctx context.Context, id string) (*domain.Appeal, error) {
	if id == "" {
		return nil, ErrAppealIDEmptyParam
	}

	if !utils.IsValidUUID(id) {
		return nil, InvalidError{AppealID: id}
	}

	return s.repo.GetByID(ctx, id)
}

// Find appeals by filters
func (s *Service) Find(ctx context.Context, filters *domain.ListAppealsFilter) ([]*domain.Appeal, error) {
	return s.repo.Find(ctx, filters)
}

// Create record
func (s *Service) Create(ctx context.Context, appeals []*domain.Appeal, opts ...CreateAppealOption) error {
	createAppealOpts := &createAppealOptions{}
	for _, opt := range opts {
		opt(createAppealOpts)
	}
	isAdditionalAppealCreation := createAppealOpts.IsAdditionalAppeal

	resourceIDs := []string{}
	accountIDs := []string{}
	// Load the full policies table only when at least one appeal cannot resolve its
	// policy directly. Appeals that already carry an explicit (PolicyID, PolicyVersion)
	// -- e.g. dex package-approval fan-out -- resolve via policyService.GetOne (cached),
	// so a fully-explicit additional-appeal batch skips the expensive full-table load.
	// Normal creation and empty batches keep the existing behavior (load the map).
	needPoliciesMap := true
	if isAdditionalAppealCreation && len(appeals) > 0 {
		needPoliciesMap = false
	}
	for _, a := range appeals {
		resourceIDs = append(resourceIDs, a.ResourceID)
		accountIDs = append(accountIDs, a.AccountID)
		if a.PolicyID == "" || a.PolicyVersion == 0 {
			needPoliciesMap = true
		}
	}

	eg, egctx := errgroup.WithContext(ctx)
	var (
		resources      map[string]*domain.Resource
		providers      map[string]map[string]*domain.Provider
		policies       map[string]map[uint]*domain.Policy
		pendingAppeals map[string]map[string]map[string]*domain.Appeal
	)

	eg.Go(func() error {
		resourcesData, err := s.getResourcesMap(egctx, resourceIDs)
		if err != nil {
			return fmt.Errorf("error getting resource map: %w", err)
		}
		resources = resourcesData
		return nil
	})

	eg.Go(func() error {
		providersData, err := s.getProvidersMap(egctx)
		if err != nil {
			return fmt.Errorf("error getting providers map: %w", err)
		}
		providers = providersData
		return nil
	})

	if needPoliciesMap {
		eg.Go(func() error {
			policiesData, err := s.getPoliciesMap(egctx)
			if err != nil {
				return fmt.Errorf("error getting policies map: %w", err)
			}
			policies = policiesData
			return nil
		})
	}

	eg.Go(func() error {
		pendingAppealsData, err := s.getAppealsMap(egctx, &domain.ListAppealsFilter{
			Statuses:   []string{domain.AppealStatusPending},
			AccountIDs: accountIDs,
		})
		if err != nil {
			return fmt.Errorf("listing pending appeals: %w", err)
		}
		pendingAppeals = pendingAppealsData
		return nil
	})

	if err := eg.Wait(); err != nil {
		return err
	}

	notifications := []domain.Notification{}

	for _, appeal := range appeals {
		appeal.SetDefaults()

		if !createAppealOpts.DryRun { // ignore multiple identical appeal creation check on dry-run
			if err := validateAppeal(appeal, pendingAppeals); err != nil {
				return err
			}
		}

		if err := addResource(appeal, resources); err != nil {
			return fmt.Errorf("couldn't find resource with id %q: %w", appeal.ResourceID, err)
		}

		provider, err := getProvider(appeal, providers)
		if err != nil {
			return err
		}

		var policy *domain.Policy
		if isAdditionalAppealCreation && appeal.PolicyID != "" && appeal.PolicyVersion != 0 {
			// Explicit (id, version) resolves directly via GetOne (cached, immutable),
			// so we avoid loading the entire policies table for fan-out batches.
			policy, err = s.policyService.GetOne(ctx, appeal.PolicyID, appeal.PolicyVersion)
			if err != nil {
				return fmt.Errorf("getting policy %q version %d: %w", appeal.PolicyID, appeal.PolicyVersion, err)
			}
		} else {
			policy, err = s.getPolicy(ctx, appeal, provider, policies)
			if err != nil {
				return err
			}
		}

		if !createAppealOpts.DryRun { // ignore grant extension eligibility check on dry-run
			activeGrant, err := s.findActiveGrant(ctx, appeal)
			if err != nil && err != ErrGrantNotFound {
				return err
			}

			if activeGrant != nil {
				if err := s.checkExtensionEligibility(appeal, provider, policy, activeGrant); err != nil {
					return err
				}
			}
		}

		if err := s.providerService.ValidateAppeal(ctx, appeal, provider, policy); err != nil {
			return fmt.Errorf("provider validation: %w", err)
		}

		strPermissions, err := s.getPermissions(ctx, provider.Config, appeal.Resource.Type, appeal.Role)

		if err != nil {
			return fmt.Errorf("getting permissions list: %w", err)
		}
		appeal.Permissions = strPermissions
		if err := validateAppealOptionsConfig(appeal, policy, false, createAppealOpts.DryRun); err != nil {
			return err
		}

		if err := validateAppealOnBehalf(appeal, policy); err != nil {
			return err
		}

		if err := s.addCreatorDetails(ctx, appeal, policy); err != nil {
			return fmt.Errorf("getting creator details: %w", err)
		}

		if err := s.populateAppealMetadata(ctx, appeal, policy); err != nil {
			return fmt.Errorf("getting appeal metadata: %w", err)
		}

		steps, err := s.GetCustomSteps(ctx, appeal, policy)
		if err != nil {
			return fmt.Errorf("getting custom steps : %w", err)
		}
		if steps != nil {
			policy.Steps = append(policy.Steps, steps...)
		}

		appeal.Revision = 0
		if err := appeal.ApplyPolicy(policy); err != nil {
			return err
		}

		if err := s.applyLabeling(ctx, appeal, policy); err != nil {
			return fmt.Errorf("applying labels: %w", err)
		}

		if createAppealOpts.DryRun {
			if err := appeal.DryRunAdvanceApproval(policy); err != nil {
				return fmt.Errorf("initializing dry-run approvals: %w", err)
			}
		} else {
			if err := appeal.AdvanceApproval(policy); err != nil {
				return fmt.Errorf("initializing approvals: %w", err)
			}
		}
		appeal.Policy = nil

		if createAppealOpts.DryRun {
			return nil
		}
	}

	// Separate auto-approved appeals from pending appeals for optimized processing
	// Auto-approved appeals need to be persisted before GrantAccessToProvider is called
	// so that post hooks can retrieve the appeal from the database.
	var autoApprovedAppeals []*domain.Appeal
	for _, appeal := range appeals {
		if appeal.Status == domain.AppealStatusApproved {
			autoApprovedAppeals = append(autoApprovedAppeals, appeal)
		}
	}

	// Persist all appeals to database in one operation
	// This ensures auto-approved appeals exist in DB before post hooks are executed
	if err := s.repo.BulkUpsert(ctx, appeals); err != nil {
		return fmt.Errorf("inserting appeals into db: %w", err)
	}

	// Process auto-approved appeals: grant access and handle requirements
	// At this point, appeals already exist in DB so post hooks can retrieve them
	for _, appeal := range autoApprovedAppeals {
		newGrant, prevGrant, err := s.prepareGrant(ctx, appeal)
		if err != nil {
			return fmt.Errorf("preparing grant: %w", err)
		}
		newGrant.Resource = appeal.Resource
		appeal.Grant = newGrant

		if prevGrant != nil {
			if _, err := s.grantService.Revoke(ctx, prevGrant.ID, domain.SystemActorName, prevGrant.RevokeReason,
				grant.SkipNotifications(),
				grant.SkipRevokeAccessInProvider(),
			); err != nil {
				return fmt.Errorf("revoking previous grant: %w", err)
			}
		}

		if err := s.GrantAccessToProvider(ctx, appeal, opts...); err != nil {
			return fmt.Errorf("granting access: %w", err)
		}

		// Update the appeal with grant information after GrantAccessToProvider
		if err := s.repo.UpdateByID(ctx, appeal); err != nil {
			return fmt.Errorf("updating appeal with grant: %w", err)
		}

		notifications = append(notifications, domain.Notification{
			User: appeal.CreatedBy,
			Labels: map[string]string{
				"appeal_id": appeal.ID,
			},
			Message: domain.NotificationMessage{
				Type: domain.NotificationTypeAppealApproved,
				Variables: domain.WithNotificationDisplayContext(map[string]interface{}{
					"resource_name":         fmt.Sprintf("%s (%s: %s)", appeal.Resource.Name, appeal.Resource.ProviderType, appeal.Resource.URN),
					"resource_id":           appeal.Resource.ID,
					"resource_display_name": appeal.Resource.Name,
					"resource_urn":          appeal.Resource.URN,
					"resource_type":         appeal.Resource.Type,
					"provider_type":         appeal.Resource.ProviderType,
					"role":                  appeal.Role,
					"account_id":            appeal.AccountID,
					"requested_duration":    notificationDuration(appeal),
					"expiration_date":       notificationExpiration(appeal),
					"package_creation":      notificationPackageCreation(appeal),
					"group_id":              appeal.GroupID,
					"group_type":            appeal.GroupType,
					"appeal_id":             appeal.ID,
					"requestor":             appeal.CreatedBy,
				}, appeal.Resource, appeal),
			},
		})

		notifications = addOnBehalfApprovedNotification(appeal, notifications)
	}

	go func() {
		ctx := context.WithoutCancel(ctx)
		if err := s.auditLogger.Log(ctx, AuditKeyBulkInsert, appeals); err != nil {
			s.logger.Error(ctx, "failed to record audit log", "error", err)
		}
	}()

	for _, a := range appeals {
		if a.Status == domain.AppealStatusRejected {
			var reason string
			for _, approval := range a.Approvals {
				if approval.Status == domain.ApprovalStatusRejected {
					reason = approval.Reason
					break
				}
			}

			notifications = append(notifications, domain.Notification{
				User: a.CreatedBy,
				Labels: map[string]string{
					"appeal_id": a.ID,
				},
				Message: domain.NotificationMessage{
					Type: domain.NotificationTypeAppealRejected,
					Variables: domain.WithNotificationDisplayContext(map[string]interface{}{
						"resource_name":         fmt.Sprintf("%s (%s: %s)", a.Resource.Name, a.Resource.ProviderType, a.Resource.URN),
						"resource_id":           a.Resource.ID,
						"resource_display_name": a.Resource.Name,
						"resource_urn":          a.Resource.URN,
						"resource_type":         a.Resource.Type,
						"provider_type":         a.Resource.ProviderType,
						"role":                  a.Role,
						"account_id":            a.AccountID,
						"appeal_id":             a.ID,
						"requestor":             a.CreatedBy,
						"reason":                reason,
					}, a.Resource, a),
				},
			})
		}

		notifications = append(notifications, s.getApprovalNotifications(ctx, a)...)
	}

	notifications = s.filterTechnicalNotifications(ctx, notifications, appeals...)
	if len(notifications) != 0 {
		go func() {
			ctx := context.WithoutCancel(ctx)
			if errs := s.notifier.Notify(ctx, notifications); errs != nil {
				for _, err1 := range errs {
					notifiers.LogDeliveryError(ctx, s.logger, err1)
				}
			}
		}()
	}

	return nil
}

func (s *Service) findActiveGrant(ctx context.Context, a *domain.Appeal) (*domain.Grant, error) {
	grants, err := s.grantService.List(ctx, domain.ListGrantsFilter{
		Statuses:    []string{string(domain.GrantStatusActive)},
		AccountIDs:  []string{a.AccountID},
		ResourceIDs: []string{a.ResourceID},
		Roles:       []string{a.Role},
		OrderBy:     []string{"updated_at:desc"},
	})

	if err != nil {
		return nil, fmt.Errorf("listing active grants: %w", err)
	}

	if len(grants) == 0 {
		return nil, ErrGrantNotFound
	}

	return &grants[0], nil
}

func addOnBehalfApprovedNotification(appeal *domain.Appeal, notifications []domain.Notification) []domain.Notification {
	if appeal.AccountType == domain.DefaultAppealAccountType && appeal.AccountID != appeal.CreatedBy {
		notifications = append(notifications, domain.Notification{
			User: appeal.AccountID,
			Labels: map[string]string{
				"appeal_id": appeal.ID,
			},
			Message: domain.NotificationMessage{
				Type: domain.NotificationTypeOnBehalfAppealApproved,
				Variables: domain.WithNotificationDisplayContext(map[string]interface{}{
					"appeal_id":             appeal.ID,
					"resource_name":         fmt.Sprintf("%s (%s: %s)", appeal.Resource.Name, appeal.Resource.ProviderType, appeal.Resource.URN),
					"resource_id":           appeal.Resource.ID,
					"resource_display_name": appeal.Resource.Name,
					"resource_urn":          appeal.Resource.URN,
					"resource_type":         appeal.Resource.Type,
					"provider_type":         appeal.Resource.ProviderType,
					"role":                  appeal.Role,
					"account_id":            appeal.AccountID,
					"requested_duration":    notificationDuration(appeal),
					"expiration_date":       notificationExpiration(appeal),
					"package_creation":      notificationPackageCreation(appeal),
					"group_id":              appeal.GroupID,
					"group_type":            appeal.GroupType,
					"requestor":             appeal.CreatedBy,
				}, appeal.Resource, appeal),
			},
		})
	}
	return notifications
}

func validateAppealOptionsConfig(appeal *domain.Appeal, policy *domain.Policy, isUpdate bool, dryRun bool) error {
	if !isUpdate && appeal.Options != nil && appeal.Options.ExpirationDate != nil && appeal.Options.Duration != "" {
		return fmt.Errorf("cannot specify both expiration_date and duration, please provide only one")
	}

	if appeal.Options != nil && appeal.Options.ExpirationDate != nil {
		duration := time.Until(*appeal.Options.ExpirationDate)
		if duration <= 0 {
			return fmt.Errorf("expiration date must be in the future, got: %v", *appeal.Options.ExpirationDate)
		}
		return nil
	}

	if appeal.Options == nil || appeal.Options.Duration == "" {
		if policy.AppealConfig == nil || policy.AppealConfig.DurationOptions == nil {
			return nil
		}
		if appeal.Options != nil && appeal.Options.Duration == "" {
			return fmt.Errorf("invalid duration: %w: %q", ErrDurationNotAllowed, appeal.Options.Duration)
		}
		return nil
	}

	if policy.AppealConfig == nil || policy.AppealConfig.DurationOptions == nil {
		return nil
	}

	if dryRun {
		return nil
	}

	for _, durationOption := range policy.AppealConfig.DurationOptions {
		if appeal.Options.Duration == durationOption.Value {
			return nil
		}
	}

	return fmt.Errorf("invalid duration: %w: %q", ErrDurationNotAllowed, appeal.Options.Duration)
}

func validateAppealOnBehalf(a *domain.Appeal, policy *domain.Policy) error {
	if a.AccountType == domain.DefaultAppealAccountType {
		if policy.AppealConfig != nil && policy.AppealConfig.AllowOnBehalf {
			return nil
		}
		if a.AccountID != a.CreatedBy {
			return ErrCannotCreateAppealForOtherUser
		}
	}
	return nil
}

// Relabel reapplies labeling rules to an existing appeal based on updated policy configuration
func (s *Service) Relabel(ctx context.Context, appealID string, policyVersion *uint, dryRun bool) (*domain.Appeal, error) {
	if appealID == "" {
		return nil, ErrAppealIDEmptyParam
	}

	existingAppeal, err := s.GetByID(ctx, appealID)
	if err != nil {
		return nil, fmt.Errorf("error getting existing appeal: %w", err)
	}

	if existingAppeal.Resource == nil {
		resource, err := s.resourceService.Get(ctx, &domain.ResourceIdentifier{ID: existingAppeal.ResourceID})
		if err != nil {
			return nil, fmt.Errorf("error getting resource: %w", err)
		}
		existingAppeal.Resource = resource
	}

	var policy *domain.Policy
	policyVersionToFetch := existingAppeal.PolicyVersion

	if policyVersion != nil {
		policyVersionToFetch = *policyVersion
	}

	policy, err = s.policyService.GetOne(ctx, existingAppeal.PolicyID, policyVersionToFetch)
	if err != nil {
		return nil, fmt.Errorf("error getting policy version %d: %w", policyVersionToFetch, err)
	}

	if err := s.applyLabeling(ctx, existingAppeal, policy); err != nil {
		return nil, fmt.Errorf("error applying labels: %w", err)
	}

	if !dryRun {
		if err := s.repo.UpdateLabels(ctx, existingAppeal); err != nil {
			return nil, fmt.Errorf("error updating appeal: %w", err)
		}

		go func() {
			ctx := context.WithoutCancel(ctx)
			if err := s.auditLogger.Log(ctx, AuditKeyUpdate, map[string]interface{}{
				"appeal_id":      appealID,
				"action":         "relabel",
				"policy_version": policyVersionToFetch,
				"policy_id":      existingAppeal.PolicyID,
			}); err != nil {
				s.logger.Error(ctx, "failed to record audit log", "error", err)
			}
		}()
	}
	return existingAppeal, nil
}

// Patch record
func (s *Service) Patch(ctx context.Context, appeal *domain.Appeal) error {
	existingAppeal, err := s.GetByID(ctx, appeal.ID)
	if err != nil {
		return fmt.Errorf("error getting existing appeal: %w", err)
	}

	if existingAppeal.Status != domain.AppealStatusPending {
		return fmt.Errorf("%w: unable to edit appeal in status: %q", ErrAppealStatusInvalid, existingAppeal.Status)
	}

	isAppealUpdated, err := validatePatchReq(appeal, existingAppeal)
	if err != nil {
		return err
	}

	if !isAppealUpdated {
		return ErrNoChanges
	}

	eg, egctx := errgroup.WithContext(ctx)
	var (
		providers      map[string]map[string]*domain.Provider
		policies       map[string]map[uint]*domain.Policy
		pendingAppeals map[string]map[string]map[string]*domain.Appeal
	)

	eg.Go(func() error {
		if appeal.Resource == nil {
			resource, err := s.resourceService.Get(egctx, &domain.ResourceIdentifier{ID: appeal.ResourceID})
			if err != nil {
				return fmt.Errorf("error getting resource: %w", err)
			}
			appeal.Resource = resource
		}
		return nil
	})

	eg.Go(func() error {
		providersData, err := s.getProvidersMap(egctx)
		if err != nil {
			return fmt.Errorf("error getting providers map: %w", err)
		}
		providers = providersData
		return nil
	})

	eg.Go(func() error {
		policiesData, err := s.getPoliciesMap(egctx)
		if err != nil {
			return fmt.Errorf("error getting policies map: %w", err)
		}
		policies = policiesData
		return nil
	})

	eg.Go(func() error {
		pendingAppealsData, err := s.getAppealsMap(egctx, &domain.ListAppealsFilter{
			Statuses:   []string{domain.AppealStatusPending},
			AccountIDs: []string{appeal.AccountID},
		})
		if err != nil {
			return fmt.Errorf("error while listing pending appeals: %w", err)
		}
		pendingAppeals = pendingAppealsData
		return nil
	})

	if err := eg.Wait(); err != nil {
		return err
	}

	appeal.SetDefaults()

	if appeal.AccountID != existingAppeal.AccountID || appeal.ResourceID != existingAppeal.ResourceID || appeal.Role != existingAppeal.Role {
		if err := validateAppeal(appeal, pendingAppeals); err != nil {
			return err
		}
	}

	provider, err := getProvider(appeal, providers)
	if err != nil {
		return err
	}

	policy, err := s.getPolicy(ctx, appeal, provider, policies)
	if err != nil {
		return err
	}

	activeGrant, err := s.findActiveGrant(ctx, appeal)
	if err != nil && err != ErrGrantNotFound {
		return err
	}

	if activeGrant != nil {
		if err := s.checkExtensionEligibility(appeal, provider, policy, activeGrant); err != nil {
			return err
		}
	}

	if err := validateAppealOptionsConfig(appeal, policy, true, false); err != nil {
		return err
	}

	if err := s.providerService.ValidateAppeal(ctx, appeal, provider, policy); err != nil {
		return fmt.Errorf("provider validation: %w", err)
	}

	strPermissions, err := s.getPermissions(ctx, provider.Config, appeal.Resource.Type, appeal.Role)
	if err != nil {
		return fmt.Errorf("getting permissions list: %w", err)
	}
	appeal.Permissions = strPermissions

	if err := validateAppealOnBehalf(appeal, policy); err != nil {
		return err
	}

	if err := s.populateAppealMetadata(ctx, appeal, policy); err != nil {
		return fmt.Errorf("getting appeal metadata: %w", err)
	}

	steps, err := s.GetCustomSteps(ctx, appeal, policy)
	if err != nil {
		return fmt.Errorf("getting custom steps : %w", err)
	}
	if steps != nil {
		policy.Steps = append(policy.Steps, steps...)
	}

	if err := s.addCreatorDetails(ctx, appeal, policy); err != nil {
		return fmt.Errorf("getting creator details: %w", err)
	}

	// create new approval
	appeal.Revision = existingAppeal.Revision + 1
	if err := appeal.ApplyPolicy(policy); err != nil {
		return err
	}

	if err := s.applyLabeling(ctx, appeal, policy); err != nil {
		return fmt.Errorf("applying labels: %w", err)
	}

	if err := appeal.AdvanceApproval(policy); err != nil {
		return fmt.Errorf("initializing approvals: %w", err)
	}
	appeal.Policy = nil

	notifications := []domain.Notification{}
	if appeal.Status == domain.AppealStatusApproved {
		newGrant, revokedGrant, err := s.prepareGrant(ctx, appeal)
		if err != nil {
			return fmt.Errorf("preparing grant: %w", err)
		}
		newGrant.Resource = appeal.Resource
		appeal.Grant = newGrant
		if revokedGrant != nil {
			if _, err := s.grantService.Revoke(ctx, revokedGrant.ID, domain.SystemActorName, revokedGrant.RevokeReason,
				grant.SkipNotifications(),
				grant.SkipRevokeAccessInProvider(),
			); err != nil {
				return fmt.Errorf("revoking previous grant: %w", err)
			}
		} else {
			if err := s.GrantAccessToProvider(ctx, appeal); err != nil {
				return fmt.Errorf("granting access: %w", err)
			}
		}
	}

	// mark previous approvals as stale
	for _, approval := range existingAppeal.Approvals {
		approval.IsStale = true

		// clear approvers so it won't get inserted to db
		// TODO: change Approvers type to Approver[] instead of string[] to keep each ID
		approval.Approvers = []string{}

		appeal.Approvals = append(appeal.Approvals, approval)
	}

	if err := s.repo.UpdateByID(ctx, appeal); err != nil {
		return fmt.Errorf("error saving appeal to db: %w", err)
	}

	diff, err := appeal.Compare(existingAppeal, appeal.CreatedBy)
	if err != nil {
		return fmt.Errorf("error comparing appeals: %w", err)
	}

	auditLog := map[string]interface{}{
		"appeal_id": appeal.ID,
		"revision":  appeal.Revision,
		"diff":      diff,
	}
	go func() {
		ctx := context.WithoutCancel(ctx)
		if err := s.auditLogger.Log(ctx, AuditKeyUpdate, auditLog); err != nil {
			s.logger.Error(ctx, "failed to record audit log", "error", err)
		}
	}()

	// UpdateByID replaces the appeal with persisted models, including generated
	// approval IDs. Keep those objects when selecting the new revision; the
	// pre-save slice cannot be used for interactive approval notifications.
	currentApprovals := make([]*domain.Approval, 0, len(appeal.Approvals))
	for _, approval := range appeal.Approvals {
		if !approval.IsStale && approval.AppealRevision == appeal.Revision {
			currentApprovals = append(currentApprovals, approval)
		}
	}
	appeal.Approvals = currentApprovals
	if appeal.Status == domain.AppealStatusApproved {
		notifications = append(notifications, domain.Notification{
			User: appeal.CreatedBy,
			Labels: map[string]string{
				"appeal_id": appeal.ID,
			},
			Message: domain.NotificationMessage{
				Type: domain.NotificationTypeAppealApproved,
				Variables: domain.WithNotificationDisplayContext(map[string]interface{}{
					"resource_name":         fmt.Sprintf("%s (%s: %s)", appeal.Resource.Name, appeal.Resource.ProviderType, appeal.Resource.URN),
					"resource_id":           appeal.Resource.ID,
					"resource_display_name": appeal.Resource.Name,
					"resource_urn":          appeal.Resource.URN,
					"resource_type":         appeal.Resource.Type,
					"provider_type":         appeal.Resource.ProviderType,
					"role":                  appeal.Role,
					"account_id":            appeal.AccountID,
					"requested_duration":    notificationDuration(appeal),
					"expiration_date":       notificationExpiration(appeal),
					"package_creation":      notificationPackageCreation(appeal),
					"group_id":              appeal.GroupID,
					"group_type":            appeal.GroupType,
					"appeal_id":             appeal.ID,
					"requestor":             appeal.CreatedBy,
				}, appeal.Resource, appeal),
			},
		})
		notifications = addOnBehalfApprovedNotification(appeal, notifications)
	} else if appeal.Status == domain.AppealStatusRejected {
		var reason string
		for _, approval := range appeal.Approvals {
			if approval.Status == domain.ApprovalStatusRejected {
				reason = approval.Reason
				break
			}
		}
		notifications = append(notifications, domain.Notification{
			User: appeal.CreatedBy,
			Labels: map[string]string{
				"appeal_id": appeal.ID,
			},
			Message: domain.NotificationMessage{
				Type: domain.NotificationTypeAppealRejected,
				Variables: domain.WithNotificationDisplayContext(map[string]interface{}{
					"resource_name":         fmt.Sprintf("%s (%s: %s)", appeal.Resource.Name, appeal.Resource.ProviderType, appeal.Resource.URN),
					"resource_id":           appeal.Resource.ID,
					"resource_display_name": appeal.Resource.Name,
					"resource_urn":          appeal.Resource.URN,
					"resource_type":         appeal.Resource.Type,
					"provider_type":         appeal.Resource.ProviderType,
					"role":                  appeal.Role,
					"account_id":            appeal.AccountID,
					"requested_duration":    notificationDuration(appeal),
					"expiration_date":       notificationExpiration(appeal),
					"package_creation":      notificationPackageCreation(appeal),
					"group_id":              appeal.GroupID,
					"group_type":            appeal.GroupType,
					"appeal_id":             appeal.ID,
					"requestor":             appeal.CreatedBy,
					"reason":                reason,
				}, appeal.Resource, appeal),
			},
		})
	} else {
		notifications = append(notifications, s.getApprovalNotifications(ctx, appeal)...)
	}

	notifications = s.filterTechnicalNotifications(ctx, notifications, appeal)
	if len(notifications) != 0 {
		go func() {
			ctx := context.WithoutCancel(ctx)
			if errs := s.notifier.Notify(ctx, notifications); errs != nil {
				for _, err1 := range errs {
					notifiers.LogDeliveryError(ctx, s.logger, err1)
				}
			}
		}()
	}

	return nil
}

func validatePatchReq(appeal, existingAppeal *domain.Appeal) (bool, error) {
	var isAppealUpdated bool

	updateField := func(newVal, existingVal string) string {
		if newVal == "" || newVal == existingVal {
			return existingVal
		}
		isAppealUpdated = true
		return newVal
	}

	appeal.AccountID = updateField(appeal.AccountID, existingAppeal.AccountID)
	appeal.AccountType = updateField(appeal.AccountType, existingAppeal.AccountType)
	appeal.Description = updateField(appeal.Description, existingAppeal.Description)
	appeal.Role = updateField(appeal.Role, existingAppeal.Role)
	appeal.ResourceID = updateField(appeal.ResourceID, existingAppeal.ResourceID)
	if appeal.ResourceID == existingAppeal.ResourceID {
		appeal.Resource = existingAppeal.Resource
	}

	if appeal.Options == nil || reflect.DeepEqual(appeal.Options, existingAppeal.Options) {
		appeal.Options = existingAppeal.Options
	} else {
		isAppealUpdated = true
	}

	if appeal.Details == nil || reflect.DeepEqual(appeal.Details, existingAppeal.Details) {
		appeal.Details = existingAppeal.Details
	} else {
		for key, value := range appeal.Details {
			if existingValue, found := existingAppeal.Details[key]; !found || !reflect.DeepEqual(existingValue, value) {
				isAppealUpdated = true
			}
		}
	}

	if appeal.Labels == nil || reflect.DeepEqual(appeal.Labels, existingAppeal.Labels) {
		appeal.Labels = existingAppeal.Labels
	} else {
		isAppealUpdated = true
	}

	appeal.CreatedBy = updateField(appeal.CreatedBy, existingAppeal.CreatedBy)
	if appeal.CreatedBy != existingAppeal.CreatedBy {
		return false, fmt.Errorf("not allowed to update creator")
	}

	appeal.Creator = existingAppeal.Creator
	appeal.Status = existingAppeal.Status
	appeal.GroupID = existingAppeal.GroupID
	appeal.GroupType = existingAppeal.GroupType

	return isAppealUpdated, nil
}

// errApprovalNeedsGrantPreparation is returned only by an aborted locked mutation when
// the fresh parallel-step state becomes terminal but the snapshot ran no grant side effects.
var errApprovalNeedsGrantPreparation = errors.New("approval state advanced; grant preparation retry required")

type approvalRetryGuard struct {
	set        bool
	revision   uint
	approvalID string
}

// UpdateApproval Approve an approval step
//
// Flow:
//  1. Pre-checks on an unlocked snapshot — fail fast on obviously invalid requests.
//  2. For approve actions that would fully approve the appeal, run side effects (post hooks,
//     provider GrantAccess) WHILE THE APPEAL IS STILL PENDING. Any failure here leaves the
//     appeal in a retryable state instead of stuck "approved with no grant".
//  3. Atomic commit under row lock: re-validate on fresh data, then flip status, attach the
//     new grant, and revoke the previous grant in a single transaction.
//  4. Notifications + audit (async, unchanged).
func (s *Service) UpdateApproval(ctx context.Context, approvalAction domain.ApprovalAction) (*domain.Appeal, error) {
	guard := &approvalRetryGuard{}
	for attempt := 0; attempt < 3; attempt++ {
		result, err := s.updateApprovalAttempt(ctx, approvalAction, guard)
		if !errors.Is(err, errApprovalNeedsGrantPreparation) {
			return result, err
		}
		if err := ctx.Err(); err != nil {
			return nil, err
		}
	}
	return nil, fmt.Errorf("%w: approval state kept changing; review the current request", ErrApprovalNotEligibleForAction)
}

func (s *Service) updateApprovalAttempt(ctx context.Context, approvalAction domain.ApprovalAction, guard *approvalRetryGuard) (*domain.Appeal, error) {
	if err := approvalAction.Validate(); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidUpdateApprovalParameter, err)
	}

	// Phase 1: fast pre-checks on a non-locked snapshot.
	initialAppeal, err := s.GetByID(ctx, approvalAction.AppealID)
	if err != nil {
		if errors.Is(err, ErrAppealNotFound) {
			return nil, fmt.Errorf("%w: %q", ErrAppealNotFound, approvalAction.AppealID)
		}
		return nil, err
	}
	if err := checkIfAppealStatusStillPending(initialAppeal.Status); err != nil {
		return nil, err
	}
	initialApproval := initialAppeal.GetApproval(approvalAction.ApprovalName)
	if initialApproval == nil {
		return nil, fmt.Errorf("%w: %q", ErrApprovalNotFound, approvalAction.ApprovalName)
	}
	if err := checkApprovalRevision(initialAppeal, initialApproval); err != nil {
		return nil, err
	}
	if !guard.set {
		guard.set = true
		guard.revision = initialAppeal.Revision
		guard.approvalID = initialApproval.ID
	}
	if initialAppeal.Revision != guard.revision || initialApproval.ID != guard.approvalID {
		return nil, fmt.Errorf("%w: request changed; review the current appeal", ErrApprovalNotEligibleForAction)
	}

	// Load the policy for approve actions — it is immutable (versioned) so reading outside the lock is safe.
	var policyObj *domain.Policy
	if approvalAction.Action == domain.AppealActionNameApprove {
		policyObj = initialAppeal.Policy
		if policyObj == nil {
			policyObj, err = s.policyService.GetOne(ctx, initialAppeal.PolicyID, initialAppeal.PolicyVersion)
			if err != nil {
				return nil, err
			}
		}
	}

	// Phase 2 + 3: For approve actions, simulate the mutation on a working copy of the snapshot
	// to predict whether the appeal would become fully approved. If yes, prepare the grant and
	// run side effects (post hooks, provider GrantAccess) BEFORE the locked commit phase. A
	// failure here leaves the appeal pending so the actor can fix the upstream issue and retry
	// cleanly — rather than the previous behavior, which committed "approved" first and left
	// the appeal stuck without a grant when side effects failed.
	//
	// We operate on a working copy so the initialAppeal snapshot remains pristine — the Phase 4
	// callback receives a freshly read appeal in production, and tests that re-derive their
	// fresh fixture from the same source can rely on initialAppeal still being pending here.
	var newGrant, prevGrant *domain.Grant
	var workingAppeal *domain.Appeal
	if approvalAction.Action == domain.AppealActionNameApprove {
		workingAppeal = cloneAppealForMutation(initialAppeal)
		workingAppeal.Policy = policyObj
		if err := applyApprovalMutation(workingAppeal, approvalAction, policyObj); err != nil {
			return nil, err
		}

		if workingAppeal.Status == domain.AppealStatusApproved {
			newGrant, prevGrant, err = s.prepareGrant(ctx, workingAppeal)
			if err != nil {
				return nil, fmt.Errorf("preparing grant: %w", err)
			}
			newGrant.Resource = workingAppeal.Resource
			workingAppeal.Grant = newGrant

			if err := s.GrantAccessToProvider(ctx, workingAppeal); err != nil {
				return nil, fmt.Errorf("granting access: %w", err)
			}
		}
	}

	// Phase 4: locked atomic commit. Re-validate on fresh data and apply the same mutation,
	// then save the appeal (with new grant attached) and revoke the previous grant — all in
	// one transaction. If the re-validation fails (e.g., another approver acted concurrently),
	// the side effects from phase 2 are wasted but the DB stays coherent.
	var notificationBefore *domain.Appeal
	appeal, err := s.repo.UpdateWithLock(ctx, approvalAction.AppealID, prevGrant, func(freshAppeal *domain.Appeal) error {
		if err := checkIfAppealStatusStillPending(freshAppeal.Status); err != nil {
			return err
		}
		freshStep := freshAppeal.GetApproval(approvalAction.ApprovalName)
		if freshStep == nil {
			return fmt.Errorf("%w: %q", ErrApprovalNotFound, approvalAction.ApprovalName)
		}
		if freshAppeal.Revision != guard.revision || freshStep.ID != guard.approvalID {
			return fmt.Errorf("%w: request changed before commit", ErrApprovalNotEligibleForAction)
		}
		if approvalAction.Action == domain.AppealActionNameApprove {
			freshAppeal.Policy = policyObj
		}
		// Compare notifications against the state protected by this commit, not a stale pre-check.
		notificationBefore = cloneAppealForMutation(freshAppeal)
		if err := applyApprovalMutation(freshAppeal, approvalAction, policyObj); err != nil {
			return err
		}
		if freshAppeal.Status == domain.AppealStatusApproved && newGrant == nil {
			// Another parallel step completed after our snapshot. Abort this transaction
			// before writing any appeal/approval state, then prepare access from a fresh read.
			return errApprovalNeedsGrantPreparation
		}
		if freshAppeal.Status == domain.AppealStatusApproved && newGrant != nil {
			// Use the expiration date computed in phase 2 so the persisted appeal options
			// stay consistent with what was granted upstream.
			if workingAppeal != nil && workingAppeal.Options != nil && workingAppeal.Options.ExpirationDate != nil {
				if freshAppeal.Options == nil {
					freshAppeal.Options = &domain.AppealOptions{}
				}
				freshAppeal.Options.ExpirationDate = workingAppeal.Options.ExpirationDate
			}
			freshAppeal.Grant = newGrant
		}
		return nil
	})
	if err != nil {
		// Phase 4 failed after phase 3 side effects may have already landed upstream.
		//
		// Compensate (revoke upstream access) only when the failure looks like a DB save error
		// — never when it's a race-detection error from the callback's re-validation. If two
		// approvers act on the same step concurrently, the loser's compensation would revoke
		// the access the winner just granted, leaving the user without access until manual
		// intervention. ErrDuplicateActiveGrant skips compensation for the same reason as
		// before (the upstream grant wasn't actually changed when the constraint fired).
		if newGrant != nil && shouldRevokeOnCommitFailure(err) {
			if revokeErr := s.providerService.RevokeAccess(ctx, *newGrant); revokeErr != nil {
				s.logger.Error(ctx, "failed to revoke upstream access after commit failure",
					"appeal_id", approvalAction.AppealID, "error", revokeErr)
			}
		}
		return nil, err
	}

	notifications := []domain.Notification{}
	if appeal.Status == domain.AppealStatusApproved {
		notifications = append(notifications, domain.Notification{
			User: appeal.CreatedBy,
			Labels: map[string]string{
				"appeal_id": appeal.ID,
			},
			Message: domain.NotificationMessage{
				Type: domain.NotificationTypeAppealApproved,
				Variables: domain.WithNotificationDisplayContext(map[string]interface{}{
					"resource_name":         fmt.Sprintf("%s (%s: %s)", appeal.Resource.Name, appeal.Resource.ProviderType, appeal.Resource.URN),
					"resource_id":           appeal.Resource.ID,
					"resource_display_name": appeal.Resource.Name,
					"resource_urn":          appeal.Resource.URN,
					"resource_type":         appeal.Resource.Type,
					"provider_type":         appeal.Resource.ProviderType,
					"role":                  appeal.Role,
					"account_id":            appeal.AccountID,
					"requested_duration":    notificationDuration(appeal),
					"expiration_date":       notificationExpiration(appeal),
					"package_creation":      notificationPackageCreation(appeal),
					"group_id":              appeal.GroupID,
					"group_type":            appeal.GroupType,
					"appeal_id":             appeal.ID,
					"requestor":             appeal.CreatedBy,
				}, appeal.Resource, appeal),
			},
		})
		notifications = addOnBehalfApprovedNotification(appeal, notifications)
	} else if appeal.Status == domain.AppealStatusRejected {
		notifications = append(notifications, domain.Notification{
			User: appeal.CreatedBy,
			Labels: map[string]string{
				"appeal_id": appeal.ID,
			},
			Message: domain.NotificationMessage{
				Type: domain.NotificationTypeAppealRejected,
				Variables: domain.WithNotificationDisplayContext(map[string]interface{}{
					"resource_name":         fmt.Sprintf("%s (%s: %s)", appeal.Resource.Name, appeal.Resource.ProviderType, appeal.Resource.URN),
					"resource_id":           appeal.Resource.ID,
					"resource_display_name": appeal.Resource.Name,
					"resource_urn":          appeal.Resource.URN,
					"resource_type":         appeal.Resource.Type,
					"provider_type":         appeal.Resource.ProviderType,
					"role":                  appeal.Role,
					"account_id":            appeal.AccountID,
					"requested_duration":    notificationDuration(appeal),
					"expiration_date":       notificationExpiration(appeal),
					"package_creation":      notificationPackageCreation(appeal),
					"group_id":              appeal.GroupID,
					"group_type":            appeal.GroupType,
					"appeal_id":             appeal.ID,
					"requestor":             appeal.CreatedBy,
					"reason":                approvalAction.Reason,
				}, appeal.Resource, appeal),
			},
		})
	} else {
		notifications = append(notifications, s.getNewApprovalNotifications(ctx, notificationBefore, appeal)...)
	}
	notifications = s.filterTechnicalNotifications(ctx, notifications, appeal)
	if len(notifications) != 0 {
		go func() {
			ctx := context.WithoutCancel(ctx)
			if errs := s.notifier.Notify(ctx, notifications); errs != nil {
				for _, err1 := range errs {
					notifiers.LogDeliveryError(ctx, s.logger, err1)
				}
			}
		}()
	}

	var auditKey string
	if approvalAction.Action == string(domain.ApprovalActionReject) {
		auditKey = AuditKeyReject
	} else if approvalAction.Action == string(domain.ApprovalActionApprove) {
		auditKey = AuditKeyApprove
	}
	if auditKey != "" {
		go func() {
			ctx := context.WithoutCancel(ctx)
			if err := s.auditLogger.Log(ctx, auditKey, approvalAction); err != nil {
				s.logger.Error(ctx, "failed to record audit log", "error", err)
			}
		}()
	}

	return appeal, nil
}

// cloneAppealForMutation returns a working copy of the appeal whose Approvals and Options
// can be mutated without affecting the source. Phase 2/3 of UpdateApproval mutates these
// fields heavily (status flip, approval state advancement, expiration date) while predicting
// whether the action would result in full approval; keeping the source snapshot pristine
// lets later phases re-derive state from it if needed and keeps test fixtures usable as
// "still pending" reference state.
//
// Resource and Policy are shared by reference: they are read-only in this flow.
func cloneAppealForMutation(a *domain.Appeal) *domain.Appeal {
	if a == nil {
		return nil
	}
	clone := *a
	if a.Approvals != nil {
		clone.Approvals = make([]*domain.Approval, len(a.Approvals))
		for i, ap := range a.Approvals {
			if ap == nil {
				continue
			}
			c := *ap
			clone.Approvals[i] = &c
		}
	}
	if a.Options != nil {
		opts := *a.Options
		clone.Options = &opts
	}
	return &clone
}

// shouldRevokeOnCommitFailure reports whether the upstream access granted in phase 3 should
// be revoked when UpdateWithLock returns an error. We only compensate for failures that
// look like DB save errors. If the error is from the callback's re-validation (i.e. another
// approver resolved the appeal first, or the appeal state changed during phase 3), the winner
// has already granted access and our "compensation" would revoke it — leaving the user with
// no access at all. ErrDuplicateActiveGrant also skips compensation: the unique constraint
// fired before the upstream grant was changed in a meaningful way.
func shouldRevokeOnCommitFailure(err error) bool {
	switch {
	case errors.Is(err, domain.ErrDuplicateActiveGrant),
		errors.Is(err, ErrAppealNotEligibleForApproval),
		errors.Is(err, ErrApprovalNotFound),
		errors.Is(err, ErrApprovalNotEligibleForAction),
		errors.Is(err, ErrApprovalStatusUnrecognized),
		errors.Is(err, ErrActionForbidden),
		errors.Is(err, ErrSelfApprovalNotAllowed),
		errors.Is(err, ErrNoPolicyStepFound),
		errors.Is(err, ErrAppealStatusUnrecognized):
		return false
	}
	return true
}

// applyApprovalMutation applies the approve/reject action to an appeal as part of an
// UpdateApproval call. Called twice during a single UpdateApproval: once on the snapshot
// before phase 3 side effects (to predict whether the appeal would become Approved), and
// once inside the locked commit transaction on the freshly read appeal. Both invocations
// must apply identical mutations so the prediction matches the commit.
func applyApprovalMutation(
	appeal *domain.Appeal,
	approvalAction domain.ApprovalAction,
	policyObj *domain.Policy,
) error {
	if err := checkIfAppealStatusStillPending(appeal.Status); err != nil {
		return err
	}

	currentApproval := appeal.GetApproval(approvalAction.ApprovalName)
	if currentApproval == nil {
		return fmt.Errorf("%w: %q", ErrApprovalNotFound, approvalAction.ApprovalName)
	}
	if err := checkApprovalRevision(appeal, currentApproval); err != nil {
		return err
	}

	for _, prevIdx := range appeal.GetSortedStageIndices() {
		if prevIdx >= currentApproval.Index {
			break
		}
		for _, prevApproval := range appeal.GetApprovalsByIndex(prevIdx) {
			if err := checkPreviousApprovalStatus(prevApproval.Status, prevApproval.Name); err != nil {
				return err
			}
		}
	}

	if err := checkApprovalStatus(currentApproval.Status); err != nil {
		return err
	}

	if !currentApproval.IsExistingApprover(approvalAction.Actor) {
		return ErrActionForbidden
	}

	currentApproval.Actor = &approvalAction.Actor
	currentApproval.Reason = approvalAction.Reason
	currentApproval.UpdatedAt = TimeNow()

	switch approvalAction.Action {
	case domain.AppealActionNameApprove:
		isSelfApprovalNotAllowed := false
		policyStep := policyObj.GetStepByName(currentApproval.Name)
		if policyStep == nil {
			isStepValid := false
			if policyObj.HasCustomSteps() {
				for _, ap := range appeal.Approvals {
					if ap.Name == currentApproval.Name {
						isStepValid = true
						isSelfApprovalNotAllowed = ap.DontAllowSelfApproval
					}
				}
			}
			// Also accept steps that were dynamically added via AddApprovalStep — they exist on
			// the appeal but not in the policy definition.
			if !isStepValid {
				for _, ap := range appeal.Approvals {
					if !ap.IsStale && ap.Name == currentApproval.Name {
						isStepValid = true
						isSelfApprovalNotAllowed = ap.DontAllowSelfApproval
						break
					}
				}
			}
			if !isStepValid {
				return fmt.Errorf("%w: %q for appeal %q", ErrNoPolicyStepFound, approvalAction.ApprovalName, appeal.ID)
			}
		} else {
			isSelfApprovalNotAllowed = policyStep.DontAllowSelfApproval
		}

		if isSelfApprovalNotAllowed && strings.EqualFold(approvalAction.Actor, appeal.CreatedBy) {
			return ErrSelfApprovalNotAllowed
		}

		currentApproval.Approve()

		if err := appeal.AdvanceApproval(policyObj); err != nil {
			return err
		}
	case domain.AppealActionNameReject:
		currentApproval.Reject()
		appeal.Reject()

		for _, approval := range appeal.Approvals {
			if approval.IsStale || approval == currentApproval {
				continue
			}
			if approval.Index > currentApproval.Index ||
				(approval.Index == currentApproval.Index && approval.Status == domain.ApprovalStatusPending) {
				approval.Skip()
				approval.UpdatedAt = TimeNow()
			}
		}
	default:
		return ErrActionInvalidValue
	}

	return nil
}

func (s *Service) Update(ctx context.Context, appeal *domain.Appeal) error {
	return s.repo.Update(ctx, appeal)
}

func (s *Service) RevokeAppeal(ctx context.Context, id, actor, reason string) (*domain.Appeal, error) {
	if id == "" {
		return nil, ErrAppealIDEmptyParam
	}

	if !utils.IsValidUUID(id) {
		return nil, InvalidError{AppealID: id}
	}

	a, err := s.GetByID(ctx, id)
	if err != nil {
		return nil, err
	}

	if a.Grant == nil || a.Grant.ID == "" {
		return nil, ErrAppealHasNoGrant
	}

	if _, err := s.grantService.Revoke(ctx, a.Grant.ID, actor, reason); err != nil {
		return nil, fmt.Errorf("revoking grant: %w", err)
	}

	updated, err := s.GetByID(ctx, id)
	if err != nil {
		return nil, err
	}

	go func() {
		ctx := context.WithoutCancel(ctx)
		if err := s.auditLogger.Log(ctx, AuditKeyRevoke, map[string]interface{}{
			"appeal_id": id,
			"grant_id":  a.Grant.ID,
			"actor":     actor,
			"reason":    reason,
		}); err != nil {
			s.logger.Error(ctx, "failed to record audit log", "error", err)
		}
	}()

	return updated, nil
}

func (s *Service) Cancel(ctx context.Context, id string) (*domain.Appeal, error) {
	if id == "" {
		return nil, ErrAppealIDEmptyParam
	}

	if !utils.IsValidUUID(id) {
		return nil, InvalidError{AppealID: id}
	}

	appeal, err := s.GetByID(ctx, id)
	if err != nil {
		return nil, err
	}

	// TODO: check only appeal creator who is allowed to cancel the appeal

	if err := checkIfAppealStatusStillPending(appeal.Status); err != nil {
		return nil, err
	}

	// A console/job cancellation may race a final approval or an appeal edit.
	// Revalidate under the same row lock as approvals instead of saving the stale snapshot.
	revision := appeal.Revision
	appeal, err = s.repo.UpdateWithLock(ctx, id, nil, func(fresh *domain.Appeal) error {
		if fresh.Revision != revision {
			return fmt.Errorf("%w: request changed before cancellation", ErrApprovalNotEligibleForAction)
		}
		if err := checkIfAppealStatusStillPending(fresh.Status); err != nil {
			return err
		}
		fresh.Cancel()
		return nil
	})
	if err != nil {
		return nil, err
	}

	go func() {
		ctx := context.WithoutCancel(ctx)
		if err := s.auditLogger.Log(ctx, AuditKeyCancel, map[string]interface{}{
			"appeal_id": id,
		}); err != nil {
			s.logger.Error(ctx, "failed to record audit log", "error", err)
		}
	}()

	return appeal, nil
}

func (s *Service) AddApprover(ctx context.Context, appealID, approvalID, email string) (*domain.Appeal, error) {
	if err := s.validator.Var(email, "email"); err != nil {
		return nil, fmt.Errorf("%w: %s", ErrApproverEmail, err)
	}

	appeal, approval, err := s.getApproval(ctx, appealID, approvalID)
	if err != nil {
		return nil, err
	}
	if appeal.Status != domain.AppealStatusPending {
		return nil, fmt.Errorf("%w: can't add new approver to appeal with %q status", ErrUnableToAddApprover, appeal.Status)
	}
	if approval.IsStale {
		return nil, fmt.Errorf("%w: can't add new approver to a stale approval", ErrUnableToAddApprover)
	}
	if approval.IsExistingApprover(email) {
		return nil, fmt.Errorf("%w: approver %q already exists", ErrUnableToAddApprover, email)
	}

	switch approval.Status {
	case domain.ApprovalStatusPending:
		break
	case domain.ApprovalStatusBlocked:
		// check if approval type is auto
		// this approach is the quickest way to assume that approval is auto, otherwise need to fetch the policy details and lookup the approval type which takes more time
		if approval.Approvers == nil || len(approval.Approvers) == 0 {
			// approval is automatic (strategy: auto) that is still on blocked
			return nil, fmt.Errorf("%w: can't modify approvers for approval with strategy auto", ErrUnableToAddApprover)
		}
	default:
		return nil, fmt.Errorf("%w: can't add approver to approval with %q status", ErrUnableToAddApprover, approval.Status)
	}

	if err := s.approvalService.AddApprover(ctx, approval.ID, email); err != nil {
		return nil, fmt.Errorf("adding new approver: %w", err)
	}
	approval.Approvers = append(approval.Approvers, email)

	auditData, err := utils.StructToMap(approval)
	if err != nil {
		return nil, fmt.Errorf("converting approval to map: %w", err)
	}
	auditData["affected_approver"] = email
	go func() {
		ctx := context.WithoutCancel(ctx)
		if err := s.auditLogger.Log(ctx, AuditKeyAddApprover, auditData); err != nil {
			s.logger.Error(ctx, "failed to record audit log", "error", err)
		}
	}()

	if approval.Status == domain.ApprovalStatusPending {
		var notifications []domain.Notification
		for _, notification := range s.getApprovalNotifications(ctx, appeal) {
			if strings.EqualFold(notification.User, email) {
				notifications = append(notifications, notification)
			}
		}
		if len(notifications) > 0 {
			go func() {
				ctx := context.WithoutCancel(ctx)
				if errs := s.notifier.Notify(ctx, notifications); errs != nil {
					for _, notifyErr := range errs {
						notifiers.LogDeliveryError(ctx, s.logger, notifyErr)
					}
				}
			}()
		}
	}

	return appeal, nil
}

func (s *Service) DeleteApprover(ctx context.Context, appealID, approvalID, email string) (*domain.Appeal, error) {
	if err := s.validator.Var(email, "email"); err != nil {
		return nil, fmt.Errorf("%w: %s", ErrApproverEmail, err)
	}

	appeal, approval, err := s.getApproval(ctx, appealID, approvalID)
	if err != nil {
		return nil, err
	}
	if appeal.Status != domain.AppealStatusPending {
		return nil, fmt.Errorf("%w: can't delete approver to appeal with %q status", ErrUnableToDeleteApprover, appeal.Status)
	}
	if approval.IsStale {
		return nil, fmt.Errorf("%w: can't delete approver in a stale approval", ErrUnableToDeleteApprover)
	}

	switch approval.Status {
	case domain.ApprovalStatusPending:
		break
	case domain.ApprovalStatusBlocked:
		// check if approval type is auto
		// this approach is the quickest way to assume that approval is auto, otherwise need to fetch the policy details and lookup the approval type which takes more time
		if approval.Approvers == nil || len(approval.Approvers) == 0 {
			// approval is automatic (strategy: auto) that is still on blocked
			return nil, fmt.Errorf("%w: can't modify approvers for approval with strategy auto", ErrUnableToDeleteApprover)
		}
	default:
		return nil, fmt.Errorf("%w: can't delete approver to approval with %q status", ErrUnableToDeleteApprover, approval.Status)
	}

	if len(approval.Approvers) == 1 {
		return nil, fmt.Errorf("%w: can't delete if there's only one approver", ErrUnableToDeleteApprover)
	}

	if err := s.approvalService.DeleteApprover(ctx, approvalID, email); err != nil {
		return nil, err
	}

	var newApprovers []string
	for _, a := range approval.Approvers {
		if a != email {
			newApprovers = append(newApprovers, a)
		}
	}
	approval.Approvers = newApprovers

	auditData, err := utils.StructToMap(approval)
	if err != nil {
		return nil, fmt.Errorf("converting approval to map: %w", err)
	}
	auditData["affected_approver"] = email
	go func() {
		ctx := context.WithoutCancel(ctx)
		if err := s.auditLogger.Log(ctx, AuditKeyDeleteApprover, auditData); err != nil {
			s.logger.Error(ctx, "failed to record audit log", "error", err)
		}
	}()

	return appeal, nil
}

func (s *Service) AddApprovalStep(ctx context.Context, appealID string, steps []domain.Approval) (*domain.Appeal, error) {
	if appealID == "" {
		return nil, ErrAppealIDEmptyParam
	}

	appeal, err := s.repo.GetByID(ctx, appealID)
	if err != nil {
		return nil, fmt.Errorf("getting appeal details: %w", err)
	}
	if appeal.Status != domain.AppealStatusPending {
		return nil, fmt.Errorf("%w: can't add approval step to appeal with %q status", ErrAppealNotEligibleForApproval, appeal.Status)
	}

	policy, err := s.policyService.GetOne(ctx, appeal.PolicyID, appeal.PolicyVersion)
	if err != nil {
		return nil, fmt.Errorf("getting policy details: %w", err)
	}

	// Build stageToIndex from the policy's stage order — this is the canonical
	// source of truth for which stage belongs at which index.
	stageToIndex := make(map[string]int)
	if policy.HasStages() {
		for i, stage := range policy.Stages {
			stageToIndex[stage] = i
		}
	}

	// For any stages already in existing approvals but not in policy
	// (e.g. dynamically added), fill in from actual DB indexes.
	maxIndex := -1
	for _, a := range appeal.Approvals {
		if a.IsStale {
			continue
		}
		if a.Index > maxIndex {
			maxIndex = a.Index
		}
		if a.Stage != "" {
			if _, ok := stageToIndex[a.Stage]; !ok {
				stageToIndex[a.Stage] = a.Index
			}
		}
	}

	appealHasStages := policy.HasStages() || len(stageToIndex) > 0

	allApprovals := make([]*domain.Approval, 0, len(appeal.Approvals))
	for _, a := range appeal.Approvals {
		allApprovals = append(allApprovals, a)
	}

	// Pass 1: assign indexes to all incoming steps first so that steps sharing
	// the same stage all get the same index before any status check runs.
	for i := range steps {
		step := &steps[i]

		if appealHasStages && step.Stage != "" {
			if idx, ok := stageToIndex[step.Stage]; ok {
				step.Index = idx
			} else if policy.HasStages() {
				return nil, fmt.Errorf("approval step %q has unknown stage %q: stage not found in policy %q version %d", step.Name, step.Stage, appeal.PolicyID, appeal.PolicyVersion)
			} else {
				// policy has no stages, fall back to sequential
				maxIndex++
				step.Index = maxIndex
				stageToIndex[step.Stage] = maxIndex
			}
		} else {
			if step.Index == 0 {
				maxIndex++
				step.Index = maxIndex
			} else if step.Index > maxIndex {
				maxIndex = step.Index
			}
		}
	}

	// Pass 2: validate and determine status now that all indexes are resolved.
	var toInsert []*domain.Approval
	for i := range steps {
		step := &steps[i]

		if step.Name == "" {
			return nil, ErrApprovalStepNameEmpty
		}
		if len(step.Approvers) == 0 {
			return nil, ErrApprovalStepApproversEmpty
		}

		step.Status = domain.ApprovalStatusPending
		for _, a := range allApprovals {
			if a.IsStale {
				continue
			}
			if a.Index < step.Index {
				if a.Status != domain.ApprovalStatusApproved && a.Status != domain.ApprovalStatusSkipped {
					step.Status = domain.ApprovalStatusBlocked
					break
				}
			}
		}

		// If the step is blocked, eagerly evaluate its 'when' condition. A falsy
		// result skips the step immediately rather than waiting for prior steps to resolve.
		if step.Status == domain.ApprovalStatusBlocked {
			stepConfig := policy.GetStepByName(step.Name)
			if stepConfig != nil && stepConfig.When != "" {
				isFalsy, err := evaluateIsFalsyExpressionWithAppeal(appeal, stepConfig.When)
				if err != nil {
					return nil, fmt.Errorf("evaluating 'when' condition for step %q: %w", step.Name, err)
				}
				if isFalsy {
					step.Status = domain.ApprovalStatusSkipped
				}
			}
		}

		step.AppealID = appealID
		step.AppealRevision = appeal.Revision
		toInsert = append(toInsert, step)
	}

	if err := s.approvalService.BulkInsert(ctx, toInsert); err != nil {
		return nil, fmt.Errorf("inserting approval steps: %w", err)
	}

	for _, step := range toInsert {
		appeal.Approvals = append(appeal.Approvals, step)
	}
	return appeal, nil
}

func (s *Service) UpdateApprovalStep(ctx context.Context, appealID, approvalID string, details map[string]interface{}) (*domain.Appeal, error) {
	if appealID == "" {
		return nil, ErrAppealIDEmptyParam
	}
	if approvalID == "" {
		return nil, ErrApprovalIDEmptyParam
	}

	appeal, err := s.repo.GetByID(ctx, appealID)
	if err != nil {
		return nil, fmt.Errorf("getting appeal details: %w", err)
	}
	if appeal.Status != domain.AppealStatusPending {
		return nil, fmt.Errorf("%w: can't update approval step on appeal with %q status", ErrAppealNotEligibleForApproval, appeal.Status)
	}

	approval := appeal.GetApproval(approvalID)
	if approval == nil {
		return nil, ErrApprovalNotFound
	}
	if approval.IsStale {
		return nil, fmt.Errorf("%w: can't update a stale approval step", ErrApprovalNotEligibleForAction)
	}
	if approval.Status != domain.ApprovalStatusPending && approval.Status != domain.ApprovalStatusBlocked {
		return nil, fmt.Errorf("%w: can't update approval step with %q status", ErrApprovalNotEligibleForAction, approval.Status)
	}

	if details != nil {
		approval.Details = details
	}
	if err := s.approvalService.UpdateApproval(ctx, approval); err != nil {
		return nil, fmt.Errorf("updating approval step: %w", err)
	}

	return appeal, nil
}

func (s *Service) getApproval(ctx context.Context, appealID, approvalID string) (*domain.Appeal, *domain.Approval, error) {
	if appealID == "" {
		return nil, nil, ErrAppealIDEmptyParam
	}
	if approvalID == "" {
		return nil, nil, ErrApprovalIDEmptyParam
	}

	appeal, err := s.repo.GetByID(ctx, appealID)
	if err != nil {
		return nil, nil, fmt.Errorf("getting appeal details: %w", err)
	}

	approval := appeal.GetApproval(approvalID)
	if approval == nil {
		return nil, nil, ErrApprovalNotFound
	}

	return appeal, approval, nil
}

// getAppealsMap returns map[account_id]map[resource_id]map[role]*domain.Appeal, error
func (s *Service) getAppealsMap(ctx context.Context, filters *domain.ListAppealsFilter) (map[string]map[string]map[string]*domain.Appeal, error) {
	appeals, err := s.repo.Find(ctx, filters)
	if err != nil {
		return nil, err
	}

	appealsMap := map[string]map[string]map[string]*domain.Appeal{}
	for _, a := range appeals {
		accountID := strings.ToLower(a.AccountID)
		if appealsMap[accountID] == nil {
			appealsMap[accountID] = map[string]map[string]*domain.Appeal{}
		}
		if appealsMap[accountID][a.ResourceID] == nil {
			appealsMap[accountID][a.ResourceID] = map[string]*domain.Appeal{}
		}
		appealsMap[accountID][a.ResourceID][a.Role] = a
	}

	return appealsMap, nil
}

func (s *Service) getResourcesMap(ctx context.Context, ids []string) (map[string]*domain.Resource, error) {
	filters := domain.ListResourcesFilter{IDs: ids}
	resources, err := s.resourceService.Find(ctx, filters)
	if err != nil {
		return nil, err
	}

	result := map[string]*domain.Resource{}
	for _, r := range resources {
		result[r.ID] = r
	}

	return result, nil
}

func (s *Service) getProvidersMap(ctx context.Context) (map[string]map[string]*domain.Provider, error) {
	providers, err := s.providerService.Find(ctx, domain.ListProvidersFilter{})
	if err != nil {
		return nil, err
	}

	providersMap := map[string]map[string]*domain.Provider{}
	for _, p := range providers {
		providerType := p.Type
		providerURN := p.URN
		if providersMap[providerType] == nil {
			providersMap[providerType] = map[string]*domain.Provider{}
		}
		if providersMap[providerType][providerURN] == nil {
			providersMap[providerType][providerURN] = p
		}
	}

	return providersMap, nil
}

func (s *Service) getPoliciesMap(ctx context.Context) (map[string]map[uint]*domain.Policy, error) {
	// The appeal path only ever reads the latest version of a policy (provider
	// configs reference policies as "<id>" or "<id>@latest", i.e. version 0), so we
	// load only the latest version per id instead of the entire policies table.
	// An appeal that pins a specific non-latest version is resolved on demand via
	// getPolicy's GetOne fallback.
	policies, err := s.policyService.Find(ctx, domain.ListPoliciesFilter{LatestOnly: true})
	if err != nil {
		return nil, err
	}

	policiesMap := map[string]map[uint]*domain.Policy{}
	for _, p := range policies {
		id := p.ID
		if policiesMap[id] == nil {
			policiesMap[id] = map[uint]*domain.Policy{}
		}
		policiesMap[id][p.Version] = p
		// set policiesMap[id][0] to latest policy version
		if policiesMap[id][0] == nil || p.Version > policiesMap[id][0].Version {
			policiesMap[id][0] = p
		}
	}

	return policiesMap, nil
}

func (s *Service) getApprovalNotifications(ctx context.Context, appeal *domain.Appeal) []domain.Notification {
	notifications := []domain.Notification{}

	duration := domain.PermanentDurationLabel
	var err error
	if !appeal.IsDurationEmpty() {
		duration, err = utils.GetReadableDuration(appeal.Options.Duration)
		if err != nil {
			s.logger.Error(ctx, "failed to get readable duration", "error", err, "appeal_id", appeal.ID)
		}
	}

	for _, approval := range appeal.Approvals {
		if approval.IsStale || approval.AppealRevision != appeal.Revision || approval.Status != domain.ApprovalStatusPending || !approval.IsManualApproval() {
			continue
		}
		seenApprovers := map[string]bool{}
		for _, approver := range approval.Approvers {
			key := strings.ToLower(strings.TrimSpace(approver))
			if seenApprovers[key] {
				continue
			}
			seenApprovers[key] = true
			notifications = append(notifications, domain.Notification{
				User:     approver,
				Approval: &domain.NotificationApproval{AppealID: appeal.ID, ApprovalID: approval.ID, Revision: uint32(appeal.Revision), PlannedSteps: domain.NotificationApprovalPlan(appeal, approver, nil)},
				Labels: map[string]string{
					"appeal_id": appeal.ID,
				},
				Message: domain.NotificationMessage{
					Type: domain.NotificationTypeApproverNotification,
					Variables: domain.WithNotificationDisplayContext(map[string]interface{}{
						"resource_name":         fmt.Sprintf("%s (%s: %s)", appeal.Resource.Name, appeal.Resource.ProviderType, appeal.Resource.URN),
						"resource_id":           appeal.Resource.ID,
						"resource_display_name": appeal.Resource.Name,
						"resource_urn":          appeal.Resource.URN,
						"role":                  appeal.Role,
						"requestor":             appeal.CreatedBy,
						"appeal_id":             appeal.ID,
						"account_id":            appeal.AccountID,
						"requested_duration":    notificationDuration(appeal),
						"expiration_date":       notificationExpiration(appeal),
						"package_creation":      notificationPackageCreation(appeal),
						"group_id":              appeal.GroupID,
						"group_type":            appeal.GroupType,
						"account_type":          appeal.AccountType,
						"provider_type":         appeal.Resource.ProviderType,
						"resource_type":         appeal.Resource.Type,
						"created_at":            appeal.CreatedAt,
						"approval_step":         approval.Name,
						"actor":                 approver,
						"details":               appeal.Details,
						"duration":              duration,
						"creator":               appeal.Creator,
					}, appeal.Resource, appeal),
				},
			})
		}
	}
	return notifications
}

// getNewApprovalNotifications avoids re-notifying an unchanged pending stage after another
// parallel step resolves. A newly eligible recipient gets all their current pending steps so
// the v2 adapter can build one complete card without including blocked steps.
func (s *Service) getNewApprovalNotifications(ctx context.Context, before, after *domain.Appeal) []domain.Notification {
	type pendingKey struct{ id, name, recipient string }
	previous := map[pendingKey]bool{}
	if before != nil {
		for _, step := range before.Approvals {
			if step.IsStale || step.AppealRevision != before.Revision || step.Status != domain.ApprovalStatusPending {
				continue
			}
			for _, recipient := range step.Approvers {
				previous[pendingKey{step.ID, step.Name, strings.ToLower(strings.TrimSpace(recipient))}] = true
			}
		}
	}
	eligible := map[string]bool{}
	for _, step := range after.Approvals {
		if step.IsStale || step.AppealRevision != after.Revision || step.Status != domain.ApprovalStatusPending {
			continue
		}
		for _, recipient := range step.Approvers {
			normalized := strings.ToLower(strings.TrimSpace(recipient))
			if !previous[pendingKey{step.ID, step.Name, normalized}] {
				eligible[normalized] = true
			}
		}
	}
	if len(eligible) == 0 {
		return nil
	}
	var notifications []domain.Notification
	for _, notification := range s.getApprovalNotifications(ctx, after) {
		if eligible[strings.ToLower(strings.TrimSpace(notification.User))] {
			notifications = append(notifications, notification)
		}
	}
	return notifications
}

func checkIfAppealStatusStillPending(status string) error {
	switch status {
	case domain.AppealStatusPending:
		return nil
	case
		domain.AppealStatusCanceled,
		domain.AppealStatusApproved,
		domain.AppealStatusRejected:
		return fmt.Errorf("%w: %q", ErrAppealNotEligibleForApproval, status)
	default:
		return fmt.Errorf("%w: %q", ErrAppealStatusUnrecognized, status)
	}
}

func checkPreviousApprovalStatus(status, name string) error {
	switch status {
	case
		domain.ApprovalStatusApproved,
		domain.ApprovalStatusSkipped:
		return nil
	case
		domain.ApprovalStatusBlocked,
		domain.ApprovalStatusPending,
		domain.ApprovalStatusRejected:
		return fmt.Errorf("%w: found previous approval %q with status %q", ErrApprovalNotEligibleForAction, name, status)
	default:
		return fmt.Errorf("%w: found previous approval %q with unrecognized status %q", ErrApprovalStatusUnrecognized, name, status)
	}
}

// checkApprovalRevision also protects direct approval-ID actions: GetApproval accepts IDs
// for historical rows, so checking pending status alone would allow an obsolete card to act.
func checkApprovalRevision(appeal *domain.Appeal, approval *domain.Approval) error {
	if approval.IsStale || approval.AppealRevision != appeal.Revision {
		return fmt.Errorf("%w: approval belongs to an obsolete appeal revision", ErrApprovalNotEligibleForAction)
	}
	return nil
}

func checkApprovalStatus(status string) error {
	switch status {
	case domain.ApprovalStatusPending:
		return nil
	case
		domain.ApprovalStatusBlocked,
		domain.ApprovalStatusApproved,
		domain.ApprovalStatusRejected,
		domain.ApprovalStatusSkipped:
		return fmt.Errorf("%w: approval status %q is not actionable", ErrApprovalNotEligibleForAction, status)
	default:
		return fmt.Errorf("%w: %q", ErrApprovalStatusUnrecognized, status)
	}
}

func (s *Service) handleAppealRequirements(ctx context.Context, a *domain.Appeal, p *domain.Policy) error {
	if p.Requirements != nil && len(p.Requirements) > 0 {
		for reqIndex, r := range p.Requirements {
			isAppealMatchesRequirement, err := r.On.IsMatch(a)
			if err != nil {
				return fmt.Errorf("evaluating requirements[%v]: %v", reqIndex, err)
			}
			if !isAppealMatchesRequirement {
				continue
			}

			// Track created additional appeals for post hooks
			createdAppeals := make([]*domain.Appeal, 0, len(r.Appeals))
			var mu sync.Mutex

			g, childCtx := errgroup.WithContext(ctx)
			for _, aa := range r.Appeals {
				aa := aa // https://golang.org/doc/faq#closures_and_goroutines
				g.Go(func() error {
					// TODO: populate resource data from policyService
					resource, err := s.resourceService.Get(childCtx, aa.Resource)
					if err != nil {
						return fmt.Errorf("retrieving resource: %v", err)
					}

					additionalAppeal := &domain.Appeal{
						AccountID:   a.AccountID,
						AccountType: a.AccountType,
						CreatedBy:   a.CreatedBy,
						Role:        aa.Role,
						ResourceID:  resource.ID,
					}
					if aa.Options != nil {
						additionalAppeal.Options = aa.Options
					}
					if aa.Policy != nil {
						additionalAppeal.PolicyID = aa.Policy.ID
						additionalAppeal.PolicyVersion = uint(aa.Policy.Version)
					}

					if err := s.Create(childCtx, []*domain.Appeal{additionalAppeal}, CreateWithAdditionalAppeal()); err != nil {
						if errors.Is(err, ErrAppealDuplicate) {
							s.logger.Warn(ctx, "creating additional appeals, duplicate appeal error log", "error", err)
							// Still track the appeal even if duplicate
							mu.Lock()
							createdAppeals = append(createdAppeals, additionalAppeal)
							mu.Unlock()
							return nil
						}
						return fmt.Errorf("creating additional appeals: %w", err)
					}

					// Track successfully created appeal
					mu.Lock()
					createdAppeals = append(createdAppeals, additionalAppeal)
					mu.Unlock()

					return nil
				})
			}

			// Wait for all additional appeals to be created
			if err := g.Wait(); err != nil {
				return err
			}

			// Execute post hooks after appeals are created
			if r.PostHooks != nil && len(r.PostHooks) > 0 {
				if err := s.executePostAppealHooks(ctx, r.PostHooks, a, createdAppeals, r, p); err != nil {
					return fmt.Errorf("executing post hooks for requirement[%d]: %w", reqIndex, err)
				}
			}
		}
	}
	return nil
}

func (s *Service) GrantAccessToProvider(ctx context.Context, a *domain.Appeal, opts ...CreateAppealOption) error {
	createAppealOpts := &createAppealOptions{}
	for _, opt := range opts {
		opt(createAppealOpts)
	}

	if createAppealOpts.DryRun {
		return nil
	}

	policy := a.Policy
	if policy == nil {
		p, err := s.policyService.GetOne(ctx, a.PolicyID, a.PolicyVersion)
		if err != nil {
			return fmt.Errorf("retrieving policy: %w", err)
		}
		policy = p
	}

	isAdditionalAppealCreation := createAppealOpts.IsAdditionalAppeal
	if !isAdditionalAppealCreation {
		if err := s.handleAppealRequirements(ctx, a, policy); err != nil {
			return fmt.Errorf("handling appeal requirements: %w", err)
		}
	}

	appealCopy := *a
	appealCopy.Grant = nil
	grantWithAppeal := *a.Grant
	grantWithAppeal.Appeal = &appealCopy
	// grant access dependencies (if any)
	dependencyGrants, err := s.providerService.GetDependencyGrants(ctx, grantWithAppeal)
	if err != nil {
		return fmt.Errorf("getting grant dependencies: %w", err)
	}
	for _, dg := range dependencyGrants {
		// resolve permissions from role for the dependency grant's provider
		depProviders, err := s.providerService.Find(ctx, domain.ListProvidersFilter{
			Types: []string{dg.Resource.ProviderType},
		})
		if err != nil {
			return fmt.Errorf("failed to find provider for dependency grant %q/%q: %w", dg.Resource.ProviderType, dg.Resource.ProviderURN, err)
		}
		var depProvider *domain.Provider
		for _, p := range depProviders {
			if p.URN == dg.Resource.ProviderURN {
				depProvider = p
				break
			}
		}
		if depProvider == nil {
			return fmt.Errorf("provider not found for dependency grant: type=%q urn=%q", dg.Resource.ProviderType, dg.Resource.ProviderURN)
		}
		depPermissions, err := s.getPermissions(ctx, depProvider.Config, dg.Resource.Type, dg.Role)
		if err != nil {
			return fmt.Errorf("failed to resolve permissions for dependency grant: %w", err)
		}
		dg.Permissions = depPermissions

		// Find any existing active grant for the same account/resource/permissions
		// regardless of group attributes to handle grant updates
		activeDepGrants, err := s.grantService.List(ctx, domain.ListGrantsFilter{
			Statuses:     []string{string(domain.GrantStatusActive)},
			AccountIDs:   []string{dg.AccountID},
			AccountTypes: []string{dg.AccountType},
			ResourceIDs:  []string{dg.Resource.ID},
			Permissions:  dg.Permissions,
			Size:         1,
		})

		// finding all account_id role resource_id account_type pair with duplicate grant and mark it as revoked in db
		if err != nil {
			return fmt.Errorf("failed to get existing active grant dependency: %w", err)
		}

		if len(activeDepGrants) > 0 {
			existingGrant := &activeDepGrants[0]
			// Check if the existing grant has the exact same attributes (including group)
			if existingGrant.GroupID == dg.GroupID && existingGrant.GroupType == dg.GroupType {
				// Same grant already exists, skip creating a new one
				continue
			}
			// Different group attributes detected, revoke the old grant and create new one
			// Skip revoke in provider since the access will be re-granted with new attributes
			if _, err := s.grantService.Revoke(ctx, existingGrant.ID, domain.SystemActorName, "Replaced with updated group attributes",
				grant.SkipNotifications(),
				grant.SkipRevokeAccessInProvider(),
			); err != nil {
				return fmt.Errorf("failed to revoke previous dependency grant: %w", err)
			}
		}

		dg.Status = domain.GrantStatusActive
		dg.Appeal = &appealCopy
		if err := s.providerService.GrantAccess(ctx, *dg); err != nil {
			return fmt.Errorf("failed to grant an access dependency: %w", err)
		}
		dg.Appeal = nil

		dg.Owner = a.CreatedBy
		if err := s.grantService.Create(ctx, dg); err != nil {
			return fmt.Errorf("failed to store grant of access dependency: %w", err)
		}
	}

	// grant main access
	if err := s.providerService.GrantAccess(ctx, grantWithAppeal); err != nil {
		return fmt.Errorf("granting access: %w", err)
	}

	grantWithAppeal.Appeal = nil
	return nil
}

func (s *Service) checkExtensionEligibility(a *domain.Appeal, p *domain.Provider, policy *domain.Policy, activeGrant *domain.Grant) error {
	allowActiveAccessExtensionIn := ""

	// Default to use provider config if policy config is not set
	if p.Config.Appeal != nil {
		allowActiveAccessExtensionIn = p.Config.Appeal.AllowActiveAccessExtensionIn
	}

	// Use policy config if set
	if policy != nil &&
		policy.AppealConfig != nil &&
		policy.AppealConfig.AllowActiveAccessExtensionIn != "" {
		allowActiveAccessExtensionIn = policy.AppealConfig.AllowActiveAccessExtensionIn
	}

	if allowActiveAccessExtensionIn == "" {
		return newActiveGrantConflict(a, activeGrant, "", 0)
	}

	extensionDurationRule, err := time.ParseDuration(allowActiveAccessExtensionIn)
	if err != nil {
		return fmt.Errorf("%w: %q: %v", ErrAppealInvalidExtensionDuration, allowActiveAccessExtensionIn, err)
	}

	if !activeGrant.IsEligibleForExtension(extensionDurationRule) {
		return newActiveGrantConflict(a, activeGrant, allowActiveAccessExtensionIn, extensionDurationRule)
	}
	return nil
}

func newActiveGrantConflict(a *domain.Appeal, grant *domain.Grant, window string, duration time.Duration) *ActiveGrantConflict {
	conflict := &ActiveGrantConflict{
		ResourceID:    a.ResourceID,
		RenewalWindow: window,
	}
	if a.Resource != nil {
		conflict.ResourceName = a.Resource.Name
		if a.Resource.ProviderType == "maxcompute" || conflict.ResourceName == "" {
			conflict.ResourceName = a.Resource.URN
		}
	}

	// Guardian also checks for grants from other access paths. Only disclose a
	// grant's details when it belongs to the same account type and request scope.
	if grant.AccountType != a.AccountType || grant.GroupID != a.GroupID || grant.GroupType != a.GroupType ||
		(a.AccountType == domain.DefaultAppealAccountType && !strings.EqualFold(a.AccountID, a.CreatedBy)) {
		return conflict
	}
	conflict.AppealID = grant.AppealID
	if grant.ExpirationDate == nil || grant.ExpirationDate.IsZero() {
		conflict.IsPermanent = true
		return conflict
	}
	conflict.ExpiresAt = grant.ExpirationDate
	if window != "" {
		eligibleAt := grant.ExpirationDate.Add(-duration)
		conflict.RenewalEligibleAt = &eligibleAt
	}
	return conflict
}

func (s *Service) getPolicy(ctx context.Context, a *domain.Appeal, p *domain.Provider, policiesMap map[string]map[uint]*domain.Policy) (*domain.Policy, error) {
	var policyConfig domain.PolicyConfig
	var resourceConfig *domain.ResourceConfig
	for _, rc := range p.Config.Resources {
		if rc.Type == a.Resource.Type {
			resourceConfig = rc
			break
		}
	}
	if resourceConfig == nil {
		return nil, fmt.Errorf("%w: couldn't find %q resource type in the provider config", ErrInvalidResourceType, a.Resource.Type)
	}
	policyConfig = *resourceConfig.Policy

	appealMap, err := a.ToMap()
	if err != nil {
		return nil, fmt.Errorf("parsing appeal struct to map: %w", err)
	}

	var dynamicPolicyConfigData string
	for _, pc := range p.Config.Policies {
		if pc.When != "" {
			v, err := evaluator.Expression(pc.When).EvaluateWithVars(map[string]interface{}{
				"appeal": appealMap,
			})
			if err != nil {
				return nil, err
			}

			isFalsy := reflect.ValueOf(v).IsZero()
			if isFalsy {
				continue
			}

			dynamicPolicyConfigData = pc.Policy
			break
		}
	}

	if dynamicPolicyConfigData != "" {
		var dynamicPolicyConfig domain.PolicyConfig
		policyData := strings.Split(dynamicPolicyConfigData, "@")
		dynamicPolicyConfig.ID = policyData[0]
		if len(policyData) > 1 {
			var version int
			if policyData[1] == "latest" {
				version = 0
			} else {
				version, err = strconv.Atoi(policyData[1])
			}
			if err != nil {
				return nil, fmt.Errorf("invalid policy version: %w", err)
			}
			dynamicPolicyConfig.Version = version
		}
		policyConfig = dynamicPolicyConfig
	}

	if pol, ok := policiesMap[policyConfig.ID][uint(policyConfig.Version)]; ok {
		return pol, nil
	}

	// The map only holds the latest version of each policy. A pinned, non-latest
	// version (e.g. a dynamic "<id>@<n>" policy config) is not in the map, so resolve
	// it directly. GetOne runs the same decrypt/enrich steps as Find, so the resolved
	// policy is equivalent to a map hit.
	pol, err := s.policyService.GetOne(ctx, policyConfig.ID, uint(policyConfig.Version))
	if err != nil {
		// Preserve the appeal-layer sentinel on a genuine miss so callers/handlers
		// map the status identically to the previous map-miss path.
		if errors.Is(err, policy.ErrPolicyNotFound) {
			return nil, fmt.Errorf("couldn't find details for policy %q: %w", fmt.Sprintf("%s@%v", policyConfig.ID, policyConfig.Version), ErrPolicyNotFound)
		}
		return nil, fmt.Errorf("resolving policy %q: %w", fmt.Sprintf("%s@%v", policyConfig.ID, policyConfig.Version), err)
	}
	return pol, nil
}

func (s *Service) GetCustomSteps(ctx context.Context, a *domain.Appeal, p *domain.Policy) ([]*domain.Step, error) {
	if !p.HasCustomSteps() {
		return nil, nil
	}
	switch p.CustomSteps.Type {
	case "http":
		var cfg policy.AppealMetadataSourceConfigHTTP
		customStepsConfig := p.CustomSteps
		if err := mapstructure.Decode(customStepsConfig.Config, &cfg); err != nil {
			return nil, fmt.Errorf("error decoding metadata config: %w", err)
		}

		if cfg.When != "" {
			isFalsy, err := evaluateIsFalsyExpressionWithAppeal(a, cfg.When)
			if err != nil {
				return nil, err
			}
			if isFalsy {
				return nil, nil
			}
		}

		if cfg.URL == "" {
			return nil, fmt.Errorf("URL cannot be empty for http type")
		}
		var err error
		cfg.URL, err = evaluateExpressionWithAppeal(a, cfg.URL)
		if err != nil {
			return nil, fmt.Errorf("error while evaluating url %w", err)
		}

		cfg.Body, err = evaluateExpressionWithAppeal(a, cfg.Body)
		if err != nil {
			return nil, fmt.Errorf("error while evaluating body %w", err)
		}
		headers := make(map[string]string)
		for key, value := range cfg.Headers {
			if headers[key], err = evaluateExpressionWithAppeal(a, value); err != nil {
				return nil, fmt.Errorf("error while evaluating headers %w", err)
			}
		}
		cfg.Headers = headers
		clientCreator := &http.HttpClientCreatorStruct{}
		metadataCl, err := http.NewHTTPClient(&cfg.HTTPClientConfig, clientCreator, "AppealCustomSteps")
		if err != nil {
			return nil, fmt.Errorf(" error in http request %w", err)
		}

		res, err := metadataCl.MakeRequest(ctx)
		if err != nil {
			if cfg.AllowFailed {
				return nil, nil
			}
			return nil, fmt.Errorf("error fetching resource: %w", err)
		}
		defer res.Body.Close()

		body, err := io.ReadAll(res.Body)
		if err != nil {
			return nil, fmt.Errorf("error reading response body: %w", err)
		}

		if res.StatusCode < 200 || res.StatusCode > 300 {
			if cfg.AllowFailed {
				return nil, nil
			}
			bodyAsErr := strings.ReplaceAll(strings.ReplaceAll(strings.TrimSpace(string(body)), "\n", ""), `\\`, "")
			return nil, fmt.Errorf("unexpected status code '%s'. body: '%s'", fmt.Sprint(res.StatusCode), bodyAsErr)
		}

		customStepResponse := &domain.CustomStepsResponse{}
		s.logger.Info(ctx, "custom policy steps request and response ", "request", cfg.URL, "customStepResponse", string(body))
		err = json.Unmarshal(body, &customStepResponse)
		if err != nil {
			return nil, fmt.Errorf("error unmarshaling response body: %w", err)
		}

		return customStepResponse.ApprovalSteps, nil
	default:
		return nil, fmt.Errorf("invalid custom steps source type: %q", p.CustomSteps.Type)
	}
}

func (s *Service) populateAppealMetadata(ctx context.Context, a *domain.Appeal, p *domain.Policy) error {
	if !p.HasAppealMetadataSources() {
		return nil
	}

	eg, egctx := errgroup.WithContext(ctx)
	var mu sync.Mutex
	appealMetadata := map[string]interface{}{}
	for key, metadata := range p.AppealConfig.MetadataSources {
		key, metadata := key, metadata
		eg.Go(func() error {
			switch metadata.Type {
			case "http":
				var cfg policy.AppealMetadataSourceConfigHTTP
				if err := mapstructure.Decode(metadata.Config, &cfg); err != nil {
					return fmt.Errorf("error decoding metadata config: %w", err)
				}

				if cfg.When != "" {
					isFalsy, err := evaluateIsFalsyExpressionWithAppeal(a, cfg.When)
					if err != nil {
						return err
					}
					if isFalsy {
						mu.Lock()
						appealMetadata[key] = nil
						mu.Unlock()
						return nil
					}
				}

				if cfg.URL == "" {
					return fmt.Errorf("URL cannot be empty for http type")
				}

				var err error
				cfg.URL, err = evaluateExpressionWithAppeal(a, cfg.URL)
				if err != nil {
					return err
				}

				cfg.Body, err = evaluateExpressionWithAppeal(a, cfg.Body)
				if err != nil {
					return err
				}

				for k, v := range cfg.Headers {
					if cfg.Headers[k], err = evaluateExpressionWithAppeal(a, v); err != nil {
						return err
					}
				}

				clientCreator := &http.HttpClientCreatorStruct{}
				metadataCl, err := http.NewHTTPClient(&cfg.HTTPClientConfig, clientCreator, "AppealMetadata")
				if err != nil {
					return fmt.Errorf("key: %s, %w", key, err)
				}

				res, err := metadataCl.MakeRequest(egctx)
				if err != nil {
					if cfg.AllowFailed {
						return nil
					}
					return fmt.Errorf("error fetching resource: %w", err)
				}
				defer res.Body.Close()

				body, err := io.ReadAll(res.Body)
				if err != nil {
					return fmt.Errorf("error reading response body: %w", err)
				}

				if res.StatusCode < 200 || res.StatusCode > 300 {
					if cfg.AllowFailed {
						return nil
					}
					bodyAsErr := strings.ReplaceAll(strings.ReplaceAll(strings.TrimSpace(string(body)), "\n", ""), `\\`, "")
					return fmt.Errorf("unexpected status code '%s'. body: '%s'", fmt.Sprint(res.StatusCode), bodyAsErr)
				}

				var jsonBody interface{}
				err = json.Unmarshal(body, &jsonBody)
				if err != nil {
					return fmt.Errorf("error unmarshaling response body: %w", err)
				}

				responseMap := map[string]interface{}{
					"status":      res.Status,
					"status_code": res.StatusCode,
					"headers":     res.Header,
					"body":        jsonBody,
				}
				params := map[string]interface{}{
					"response": responseMap,
					"appeal":   a,
				}

				value, err := metadata.EvaluateValue(params)
				if err != nil {
					return fmt.Errorf("error parsing value: %w", err)
				}
				mu.Lock()
				appealMetadata[key] = value
				mu.Unlock()
			case "static":
				params := map[string]interface{}{"appeal": a}
				value, err := metadata.EvaluateValue(params)
				if err != nil {
					return fmt.Errorf("error parsing value: %w", err)
				}
				mu.Lock()
				appealMetadata[key] = value
				mu.Unlock()
			default:
				return fmt.Errorf("invalid metadata source type")
			}

			return nil
		})
	}

	if err := eg.Wait(); err != nil {
		return err
	}

	if a.Details == nil {
		a.Details = map[string]interface{}{}
	}
	a.Details[domain.ReservedDetailsKeyPolicyMetadata] = appealMetadata

	return nil
}

func (s *Service) applyLabeling(ctx context.Context, a *domain.Appeal, p *domain.Policy) error {
	if !p.HasLabelingConfig() {
		return nil
	}

	if s.labelingService == nil {
		return fmt.Errorf("labeling service is required but not configured")
	}

	// Extract user-provided labels from appeal.UserLabels
	userLabels := a.UserLabels
	if userLabels == nil {
		userLabels = make(map[string]string)
	}

	// Validate user labels against policy configuration
	if p.AllowsUserLabels() && len(userLabels) > 0 {
		if err := s.labelingService.ValidateUserLabels(ctx, userLabels, p.AppealConfig.UserLabelConfig); err != nil {
			return fmt.Errorf("validating user labels: %w", err)
		}
	}

	// Apply policy-based labels
	policyLabels, err := s.labelingService.ApplyLabels(ctx, a, a.Resource, p)
	if err != nil {
		return fmt.Errorf("applying policy labels: %w", err)
	}

	// Convert user labels to LabelMetadata format
	userLabelsMetadata := make(map[string]*domain.LabelMetadata)
	for key, value := range userLabels {
		userLabelsMetadata[key] = &domain.LabelMetadata{
			Value:  value,
			Source: domain.LabelSourceUser,
		}
	}

	// Merge policy and user labels
	allowOverride := false
	if p.AllowsUserLabels() {
		allowOverride = p.AppealConfig.UserLabelConfig.AllowOverride
	}
	mergedLabels := s.labelingService.MergeLabels(policyLabels, userLabelsMetadata, allowOverride)

	// Set both Labels (flat map) and LabelsMetadata (rich metadata)
	a.Labels = make(map[string]string)
	a.LabelsMetadata = mergedLabels
	for key, metadata := range mergedLabels {
		if metadata != nil {
			a.Labels[key] = metadata.Value
		}
	}

	return nil
}

func (s *Service) addCreatorDetails(ctx context.Context, a *domain.Appeal, p *domain.Policy) error {
	if p.IAM == nil {
		return nil
	}

	iamConfig, err := s.iam.ParseConfig(p.IAM)
	if err != nil {
		return fmt.Errorf("parsing policy.iam config: %w", err)
	}
	iamClient, err := s.iam.GetClient(iamConfig)
	if err != nil {
		return fmt.Errorf("initializing iam client: %w", err)
	}

	userDetails, err := iamClient.GetUser(a.CreatedBy)
	if err != nil {
		if p.AppealConfig != nil && p.AppealConfig.AllowCreatorDetailsFailure {
			s.logger.Warn(ctx, "unable to get creator details", "error", err)
			return nil
		}
		return fmt.Errorf("unable to get creator details: %w", err)
	}

	userDetailsMap, ok := userDetails.(map[string]interface{})
	if !ok {
		return nil
	}

	if p.IAM.Schema == nil {
		a.Creator = userDetailsMap
		return nil
	}

	creator := map[string]interface{}{}
	for schemaKey, targetKey := range p.IAM.Schema {
		if strings.Contains(targetKey, "$response") {
			params := map[string]interface{}{
				"response": userDetailsMap,
			}
			v, err := evaluator.Expression(targetKey).EvaluateWithVars(params)
			if err != nil {
				return fmt.Errorf("evaluating expression: %w", err)
			}
			creator[schemaKey] = v
		} else {
			creator[schemaKey] = userDetailsMap[targetKey]
		}
	}

	a.Creator = creator
	s.logger.Debug(ctx, "added creator details", "creator", creator)

	return nil
}

func addResource(a *domain.Appeal, resourcesMap map[string]*domain.Resource) error {
	r := resourcesMap[a.ResourceID]
	if r == nil {
		return ErrResourceNotFound
	} else if r.IsDeleted {
		return ErrResourceDeleted
	}

	a.Resource = r
	return nil
}

func getProvider(a *domain.Appeal, providersMap map[string]map[string]*domain.Provider) (*domain.Provider, error) {
	provider, ok := providersMap[a.Resource.ProviderType][a.Resource.ProviderURN]
	if !ok {
		return nil, fmt.Errorf("couldn't find details for provider %q: %w", a.Resource.ProviderType+" - "+a.Resource.ProviderURN, ErrProviderNotFound)
	}
	return provider, nil
}

func validateAppeal(a *domain.Appeal, pendingAppealsMap map[string]map[string]map[string]*domain.Appeal) error {
	accountID := strings.ToLower(a.AccountID)
	if pending := pendingAppealsMap[accountID][a.ResourceID][a.Role]; pending != nil {
		return &PendingAppealConflict{AppealID: pending.ID}
	}

	return nil
}

func (s *Service) getPermissions(ctx context.Context, pc *domain.ProviderConfig, resourceType, role string) ([]string, error) {
	permissions, err := s.providerService.GetPermissions(ctx, pc, resourceType, role)
	if err != nil {
		return nil, err
	}

	if permissions == nil {
		return nil, nil
	}

	strPermissions := []string{}
	for _, p := range permissions {
		strPermissions = append(strPermissions, fmt.Sprintf("%s", p))
	}
	return strPermissions, nil
}

// TODO(feature): add relation between new and revoked grant for traceability
func (s *Service) prepareGrant(ctx context.Context, appeal *domain.Appeal) (newGrant *domain.Grant, deactivatedGrant *domain.Grant, err error) {
	filter := domain.ListGrantsFilter{
		AccountIDs:  []string{appeal.AccountID},
		ResourceIDs: []string{appeal.ResourceID},
		Statuses:    []string{string(domain.GrantStatusActive)},
		Roles:       []string{appeal.Role},
		Permissions: appeal.Permissions,
	}
	revocationReason := RevokeReasonForExtension
	if s.providerService.IsExclusiveRoleAssignment(ctx, appeal.Resource.ProviderType, appeal.Resource.Type) {
		filter.Permissions = nil
		revocationReason = RevokeReasonForOverride
	}

	activeGrants, err := s.grantService.List(ctx, filter)
	if err != nil {
		return nil, nil, fmt.Errorf("unable to retrieve existing active grants: %w", err)
	}

	if len(activeGrants) > 0 {
		deactivatedGrant = &activeGrants[0]
		if err := deactivatedGrant.Revoke(domain.SystemActorName, revocationReason); err != nil {
			return nil, nil, fmt.Errorf("revoking previous grant: %w", err)
		}
	}

	if err := appeal.Approve(); err != nil {
		return nil, nil, fmt.Errorf("activating appeal: %w", err)
	}

	grant, err := s.grantService.Prepare(ctx, *appeal)
	if err != nil {
		return nil, nil, err
	}

	return grant, deactivatedGrant, nil
}

func (s *Service) GetAppealsTotalCount(ctx context.Context, filters *domain.ListAppealsFilter) (int64, error) {
	return s.repo.GetAppealsTotalCount(ctx, filters)
}

func (s *Service) GenerateSummary(ctx context.Context, filters *domain.ListAppealsFilter) (*domain.SummaryResult, error) {
	return s.repo.GenerateSummary(ctx, filters)
}

func evaluateExpressionWithAppeal(a *domain.Appeal, expression string) (string, error) {
	if expression != "" && strings.Contains(expression, "$appeal") {
		appealMap, err := a.ToMap()
		if err != nil {
			return "", fmt.Errorf("error converting appeal to map: %w", err)
		}
		params := map[string]interface{}{"appeal": appealMap}
		evaluated, err := evaluator.Expression(expression).EvaluateWithVars(params)
		if err != nil {
			return "", fmt.Errorf("error evaluating expression %w", err)
		}
		evaluatedStr, ok := evaluated.(string)
		if !ok {
			return "", fmt.Errorf("expression must evaluate to a string")
		}
		return evaluatedStr, nil
	}
	return expression, nil
}

func evaluateIsFalsyExpressionWithAppeal(a *domain.Appeal, expression string) (bool, error) {
	if expression != "" {
		appealMap, err := a.ToMap()
		if err != nil {
			return false, fmt.Errorf("error converting appeal to map: %w", err)
		}
		params := map[string]interface{}{"appeal": appealMap}
		v, err := evaluator.Expression(expression).EvaluateWithVars(params)
		if err != nil {
			return false, fmt.Errorf("error evaluating expression %w", err)
		}
		return reflect.ValueOf(v).IsZero(), nil
	}
	return false, nil
}

// executePostAppealHooks executes all post hooks for a requirement
// Similar pattern to getAppealMetadataSources but doesn't store response
func (s *Service) executePostAppealHooks(
	ctx context.Context,
	hooks []*domain.PostAppealHook,
	originalAppeal *domain.Appeal,
	additionalAppeals []*domain.Appeal,
	requirement *domain.Requirement,
	p *domain.Policy,
) error {
	if len(hooks) == 0 {
		return nil
	}
	// Preserve existing detached hooks, but bound their lifetime independently of HTTP waits.
	hookCtx, cancelHooks := context.WithTimeout(context.WithoutCancel(ctx), s.postHookTimeoutDuration())
	defer cancelHooks()
	eg, egctx := errgroup.WithContext(hookCtx)

	for _, hook := range hooks {
		hook := hook
		eg.Go(func() error {
			switch hook.Type {
			case "http":
				var cfg policy.PostAppealHookConfigHTTP
				if err := mapstructure.Decode(hook.Config, &cfg); err != nil {
					return fmt.Errorf("error decoding hook %q config: %w", hook.Name, err)
				}

				if cfg.URL == "" {
					return fmt.Errorf("URL cannot be empty for http type in hook %q", hook.Name)
				}

				// Build expression evaluation context
				params := s.buildPostHookParams(originalAppeal, additionalAppeals, requirement, p)

				// Evaluate URL expression
				var err error
				cfg.URL, err = evaluateExpressionWithParams(params, cfg.URL)
				if err != nil {
					if cfg.AllowFailed {
						s.logger.Warn(egctx, "error evaluating URL for post hook (continuing due to allow_failed)",
							"hook_name", hook.Name,
							"error", err)
						return nil
					}
					return fmt.Errorf("error evaluating URL for hook %q: %w", hook.Name, err)
				}

				// Evaluate body expression
				if cfg.Body != "" {
					cfg.Body, err = evaluateExpressionWithParams(params, cfg.Body)
					if err != nil {
						if cfg.AllowFailed {
							s.logger.Warn(egctx, "error evaluating body for post hook (continuing due to allow_failed)",
								"hook_name", hook.Name,
								"error", err)
							return nil
						}
						return fmt.Errorf("error evaluating body for hook %q: %w", hook.Name, err)
					}
				}

				// Evaluate headers
				for key, value := range cfg.Headers {
					evaluatedValue, err := evaluateExpressionWithParams(params, value)
					if err != nil {
						if cfg.AllowFailed {
							s.logger.Warn(egctx, "error evaluating header for post hook (continuing due to allow_failed)",
								"hook_name", hook.Name,
								"header", key,
								"error", err)
							return nil
						}
						return fmt.Errorf("error evaluating header %q for hook %q: %w", key, hook.Name, err)
					}
					cfg.Headers[key] = evaluatedValue
				}

				// Bind replay identity to the original appeal revision and hook, not the HTTP attempt.
				if cfg.Headers == nil {
					cfg.Headers = map[string]string{}
				}
				cfg.Headers["X-Guardian-Operation-ID"] = fmt.Sprintf("%x", sha256.Sum256([]byte(fmt.Sprintf("%s:%d:%s", originalAppeal.ID, originalAppeal.Revision, hook.Name))))

				// Create HTTP client (same pattern as metadata sources)
				clientCreator := &http.HttpClientCreatorStruct{}
				httpClient, err := http.NewHTTPClient(&cfg.HTTPClientConfig, clientCreator, "PostAppealHook")
				if err != nil {
					if cfg.AllowFailed {
						s.logger.Warn(egctx, "error creating http client for post hook (continuing due to allow_failed)",
							"hook_name", hook.Name,
							"error", err)
						return nil
					}
					return fmt.Errorf("error creating http client for hook %q: %w", hook.Name, err)
				}

				s.logger.Info(egctx, "executing post appeal hook",
					"hook_name", hook.Name,
					"url", cfg.URL,
					"method", cfg.Method,
					"original_appeal_id", originalAppeal.ID,
					"additional_appeals_count", len(additionalAppeals))

				// Make HTTP request
				res, err := httpClient.MakeRequest(egctx)
				if err != nil {
					if cfg.AllowFailed {
						s.logger.Warn(egctx, "post hook request failed (continuing due to allow_failed)",
							"hook_name", hook.Name,
							"error", err)
						return nil
					}
					return fmt.Errorf("error making request for hook %q: %w", hook.Name, err)
				}

				defer res.Body.Close()
				// Check status code
				if res.StatusCode < 200 || res.StatusCode >= 300 {
					body, _ := io.ReadAll(res.Body)
					res.Body.Close()

					if cfg.AllowFailed {
						s.logger.Warn(egctx, "post hook returned error status (continuing due to allow_failed)",
							"hook_name", hook.Name,
							"status_code", res.StatusCode,
							"response_body", string(body))
						return nil
					}
					return fmt.Errorf("hook %q returned error status %d: %s", hook.Name, res.StatusCode, string(body))
				}

				s.logger.Info(egctx, "post appeal hook executed successfully",
					"hook_name", hook.Name,
					"status_code", res.StatusCode)

				return nil

			default:
				return fmt.Errorf("invalid post hook type: %s", hook.Type)
			}
		})
	}

	if err := eg.Wait(); err != nil {
		return err
	}

	return nil
}

// buildPostHookParams builds expression evaluation parameters for post hooks
func (s *Service) buildPostHookParams(
	originalAppeal *domain.Appeal,
	additionalAppeals []*domain.Appeal,
	requirement *domain.Requirement,
	p *domain.Policy,
) map[string]interface{} {
	originalAppealJSON, _ := json.Marshal(originalAppeal)
	var originalAppealMap map[string]interface{}
	json.Unmarshal(originalAppealJSON, &originalAppealMap)
	// Convert additional appeals to interface{} for expression evaluation
	appealsData := make([]interface{}, len(additionalAppeals))
	for i, appeal := range additionalAppeals {
		appealJSON, _ := json.Marshal(appeal)
		var appealMap map[string]interface{}
		json.Unmarshal(appealJSON, &appealMap)
		appealsData[i] = appealMap
	}

	return map[string]interface{}{
		"appeal":             originalAppealMap,
		"additional_appeals": appealsData,
		"requirement":        requirement,
		"policy":             p,
	}
}

// evaluateExpressionWithParams evaluates an expression with given parameters
// Similar to evaluateExpressionWithAppeal but with custom params
func evaluateExpressionWithParams(params map[string]interface{}, expr string) (string, error) {
	result, err := evaluator.Expression(expr).EvaluateWithVars(params)
	if err != nil {
		return "", err
	}

	// Convert result to string
	switch v := result.(type) {
	case string:
		return v, nil
	case []byte:
		return string(v), nil
	default:
		// Marshal to JSON string for complex types
		jsonBytes, err := json.Marshal(v)
		if err != nil {
			return "", fmt.Errorf("failed to convert result to string: %w", err)
		}
		return string(jsonBytes), nil
	}
}

// Keep missing distinct from explicit permanent access in v2. Legacy duration labels remain unchanged.
func notificationDuration(a *domain.Appeal) string {
	if a.Options == nil {
		return ""
	}
	return a.Options.Duration
}

func notificationPackageCreation(a *domain.Appeal) map[string]interface{} {
	if a.Resource == nil || a.Resource.Type != "package-create" {
		return nil
	}
	result := map[string]interface{}{}
	for _, key := range []string{"name", "description", "created_by", "type", "functional_roles"} {
		result[key] = a.Details[key]
	}
	return result
}

func notificationExpiration(a *domain.Appeal) *time.Time {
	if a.Status != domain.AppealStatusApproved {
		return nil
	}
	if a.Grant != nil {
		if a.Grant.IsPermanent {
			return nil
		}
		return a.Grant.ExpirationDate
	}
	if a.Options != nil {
		return a.Options.ExpirationDate
	}
	return nil
}
