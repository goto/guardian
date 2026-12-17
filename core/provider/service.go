package provider

import (
	"context"
	"fmt"
	"reflect"
	"slices"
	"strings"
	"time"

	"github.com/go-playground/validator/v10"
	"github.com/goto/salt/audit"

	"github.com/goto/guardian/domain"
	"github.com/goto/guardian/pkg/evaluator"
	"github.com/goto/guardian/pkg/log"
	"github.com/goto/guardian/plugins/providers"
	"github.com/goto/guardian/utils"
)

const (
	AuditKeyCreate = "provider.create"
	AuditKeyUpdate = "provider.update"
	AuditKeyDelete = "provider.delete"
)

//go:generate mockery --name=repository --exported --with-expecter
type repository interface {
	Create(context.Context, *domain.Provider) error
	Update(context.Context, *domain.Provider) error
	Find(context.Context, domain.ListProvidersFilter) ([]*domain.Provider, error)
	GetByID(ctx context.Context, id string) (*domain.Provider, error)
	GetTypes(context.Context) ([]domain.ProviderType, error)
	GetOne(ctx context.Context, pType, urn string) (*domain.Provider, error)
	Delete(ctx context.Context, id string) error
	GetCount(context.Context, domain.ListProvidersFilter) (int64, error)
}

type Client interface {
	providers.PermissionManager
	providers.Client
}

// anyAccountTypeProvider is implemented by providers that pass the account through to the target
// system without interpreting it, and therefore accept whichever account types their config
// declares instead of a fixed list.
type anyAccountTypeProvider interface {
	AllowsAnyAccountType() bool
}

//go:generate mockery --name=CompleteClient --exported --with-expecter
type CompleteClient interface {
	Client
	resourceFetcher
}

//go:generate mockery --name=activityManager --exported --with-expecter
type activityManager interface {
	GetActivities(context.Context, domain.Provider, domain.ListActivitiesFilter) ([]*domain.Activity, error)
}

//go:generate mockery --name=dormancyChecker --exported --with-expecter
type dormancyChecker interface {
	ListActivities(context.Context, domain.Provider, domain.ListActivitiesFilter) ([]*domain.Activity, error)
	CorrelateGrantActivities(context.Context, domain.Provider, []*domain.Grant, []*domain.Activity) error
}

//go:generate mockery --name=assignmentTyper --exported --with-expecter
type assignmentTyper interface {
	IsExclusiveRoleAssignment(context.Context) bool
}

type grantDependenciesResolver interface {
	GetDependencyGrants(context.Context, domain.Provider, domain.Grant) ([]*domain.Grant, error)
}

type resourceFetcher interface {
	GetResources(context.Context, *domain.ProviderConfig) ([]*domain.Resource, error)
}

type resourceValidator interface {
	ValidateResourceIdentifiers(context.Context, *domain.Resource) error
	ValidateResourceDetails(context.Context, *domain.Resource) error
}

type appealValidator interface {
	ValidateAppeal(ctx context.Context, a *domain.Appeal) error
}

type appealValidatorWithProvider interface {
	ValidateAppeal(ctx context.Context, a *domain.Appeal, p *domain.Provider) error
}

//go:generate mockery --name=resourceService --exported --with-expecter
type resourceService interface {
	Create(context.Context, *domain.Resource) error
	Update(context.Context, *domain.Resource) error
	GetOne(context.Context, string) (*domain.Resource, error)
	Find(context.Context, domain.ListResourcesFilter) ([]*domain.Resource, error)
	BulkUpsert(context.Context, []*domain.Resource) error
	SyncCatalog(ctx context.Context, discovered, declared []*domain.Resource) error
	BatchDelete(context.Context, []string) error
}

//go:generate mockery --name=auditLogger --exported --with-expecter
type auditLogger interface {
	Log(ctx context.Context, action string, data interface{}) error
}

// Service handling the business logics
type Service struct {
	repository      repository
	resourceService resourceService
	clients         map[string]Client

	validator   *validator.Validate
	logger      log.Logger
	auditLogger auditLogger
}

type ServiceDeps struct {
	Repository      repository
	ResourceService resourceService
	Clients         []Client

	Validator   *validator.Validate
	Logger      log.Logger
	AuditLogger auditLogger
}

// NewService returns service struct
func NewService(deps ServiceDeps) *Service {
	mapProviderClients := make(map[string]Client)
	for _, c := range deps.Clients {
		mapProviderClients[c.GetType()] = c
	}

	return &Service{
		deps.Repository,
		deps.ResourceService,
		mapProviderClients,

		deps.Validator,
		deps.Logger,
		deps.AuditLogger,
	}
}

// Create record
func (s *Service) Create(ctx context.Context, p *domain.Provider) error {
	c := s.getClient(p.Type)
	if c == nil {
		return ErrInvalidProviderType
	}

	accountTypes := c.GetAccountTypes()
	if err := s.validateAccountTypes(p.Config, c, accountTypes); err != nil {
		s.logger.Error(ctx, "failed to validate account types", "type", p.Type, "provider_urn", p.URN, "error", err)
		return err
	}

	if p.Config.Appeal != nil {
		if err := s.validateAppealConfig(p.Config.Appeal); err != nil {
			s.logger.Error(ctx, "failed to validate appeal config", "type", p.Type, "provider_urn", p.URN, "error", err)
			return err
		}
	}

	if err := s.validateStaticCatalog(ctx, p, c); err != nil {
		return err
	}
	if err := c.CreateConfig(p.Config); err != nil {
		return err
	}
	s.logger.Debug(ctx, "provider config created", "provider_urn", p.URN)

	if isDryRun(ctx) {
		s.logger.Info(ctx, "dry run enabled, skipping provider creation", "provider_urn", p.URN)
		return nil
	}
	if err := s.repository.Create(ctx, p); err != nil {
		return err
	}

	go func() {
		ctx := context.WithoutCancel(ctx)
		if err := s.auditLogger.Log(ctx, AuditKeyCreate, p); err != nil {
			s.logger.Error(ctx, "failed to record audit log", "error", err)
		}
	}()

	go func() {
		s.logger.Info(ctx, "post-create resources sync", "provider_urn", p.URN)
		ctx := audit.WithActor(context.Background(), domain.SystemActorName)
		resources, fetchedCount, err := s.syncResources(ctx, p)
		if err != nil {
			s.logger.Error(ctx, "failed to sync resources", "error", err, "provider_urn", p.URN)
		}
		s.logger.Info(ctx, "post-create resources sync completed", "provider_urn", p.URN, "fetched_count", fetchedCount, "synced_count", getflattenedCount(resources))
	}()

	return nil
}

// Find records
func (s *Service) Find(ctx context.Context, filter domain.ListProvidersFilter) ([]*domain.Provider, error) {
	providers, err := s.repository.Find(ctx, filter)
	if err != nil {
		return nil, err
	}

	return providers, nil
}

func (s *Service) GetCount(ctx context.Context, filter domain.ListProvidersFilter) (int64, error) {
	return s.repository.GetCount(ctx, filter)
}

func (s *Service) GetByID(ctx context.Context, id string) (*domain.Provider, error) {
	return s.repository.GetByID(ctx, id)
}

func (s *Service) GetTypes(ctx context.Context) ([]domain.ProviderType, error) {
	return s.repository.GetTypes(ctx)
}

func (s *Service) GetOne(ctx context.Context, pType, urn string) (*domain.Provider, error) {
	return s.repository.GetOne(ctx, pType, urn)
}

// Update updates the non-zero value(s) only
func (s *Service) Update(ctx context.Context, p *domain.Provider) error {
	c := s.getClient(p.Type)
	if c == nil {
		return ErrInvalidProviderType
	}

	accountTypes := c.GetAccountTypes()
	if err := s.validateAccountTypes(p.Config, c, accountTypes); err != nil {
		s.logger.Error(ctx, "failed to validate account types", "type", p.Type, "provider_urn", p.URN, "error", err)
		return err
	}

	if p.Config.Appeal != nil {
		if err := s.validateAppealConfig(p.Config.Appeal); err != nil {
			s.logger.Error(ctx, "failed to validate appeal config", "type", p.Type, "provider_urn", p.URN, "error", err)
			return err
		}
	}

	if err := s.validateStaticCatalog(ctx, p, c); err != nil {
		return err
	}
	if err := c.CreateConfig(p.Config); err != nil {
		return err
	}
	s.logger.Debug(ctx, "provider config created", "provider_urn", p.URN)

	if isDryRun(ctx) {
		s.logger.Info(ctx, "dry run enabled, skipping provider update", "provider_urn", p.URN)
		return nil
	}
	if err := s.repository.Update(ctx, p); err != nil {
		return err
	}

	go func() {
		ctx := context.WithoutCancel(ctx)
		if err := s.auditLogger.Log(ctx, AuditKeyUpdate, p); err != nil {
			s.logger.Error(ctx, "failed to record audit log", "error", err)
		}
	}()

	go func() {
		s.logger.Info(ctx, "post-update resources sync", "provider_urn", p.URN)
		ctx := audit.WithActor(context.Background(), domain.SystemActorName)
		resources, fetchedCount, err := s.syncResources(ctx, p)
		if err != nil {
			s.logger.Error(ctx, "failed to sync resources", "error", err, "provider_urn", p.URN)
		}
		s.logger.Info(ctx, "post-update resources sync completed", "provider_urn", p.URN, "fetched_count", fetchedCount, "synced_count", getflattenedCount(resources))
	}()

	return nil
}

// FetchResources fetches all resources for all registered providers
func (s *Service) FetchResources(ctx context.Context) error {
	providers, err := s.repository.Find(ctx, domain.ListProvidersFilter{})
	if err != nil {
		return err
	}
	failedProviders := map[string]error{}
	totalFetchedCount := 0
	updatedResourcesCount := 0
	for _, p := range providers {
		if err := ctx.Err(); err != nil {
			return err
		}
		startTime := time.Now()
		s.logger.Info(ctx, "syncing resources", "provider_urn", p.URN)
		resources, fetchedCount, err := s.syncResources(ctx, p)
		if err != nil {
			failedProviders[p.URN] = err
			s.logger.Error(ctx, "failed to sync resources", "error", err)
			continue
		}
		totalFetchedCount += fetchedCount

		if len(resources) == 0 {
			s.logger.Info(ctx, "no changes in this provider", "provider_urn", p.URN)
			continue
		}
		updatedResourcesCount += len(resources)

		s.logger.Info(ctx, "resources sync completed", "provider_urn", p.URN, "duration", time.Since(startTime), "fetched_count", fetchedCount, "synced_count", getflattenedCount(resources))
	}
	s.logger.Info(ctx, "resources", "count", totalFetchedCount, "upserted", updatedResourcesCount)
	if len(failedProviders) > 0 {
		var urns []string
		for providerURN, err := range failedProviders {
			s.logger.Error(ctx, "failed to add resources for provider", "provider_urn", providerURN, "error", err)
			urns = append(urns, providerURN)
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		return fmt.Errorf("%w: %v", ErrPartialResourceSync, urns)
	}
	return nil
}

func (s *Service) CreateResource(ctx context.Context, r *domain.Resource) error {
	p, err := s.repository.GetOne(ctx, r.ProviderType, r.ProviderURN)
	if err != nil {
		return err
	}

	c := s.getClient(r.ProviderType)

	if !slices.Contains(p.Config.GetResourceTypes(), r.Type) {
		return fmt.Errorf("%w: %q", ErrInvalidResourceType, r.Type)
	}

	validator, ok := c.(resourceValidator)
	if !ok {
		return ErrCreateResourceNotSupported
	}
	if err := validator.ValidateResourceIdentifiers(ctx, r); err != nil {
		return fmt.Errorf("%w: %v", ErrInvalidResource, err)
	}
	if err := validator.ValidateResourceDetails(ctx, r); err != nil {
		return fmt.Errorf("%w: %v", ErrInvalidResource, err)
	}

	return s.resourceService.Create(ctx, r)
}

func (s *Service) PatchResource(ctx context.Context, r *domain.Resource) error {
	resourceDetails, err := s.resourceService.GetOne(ctx, r.ID)
	if err != nil {
		return fmt.Errorf("getting resource details: %w", err)
	}

	// TODO: move patch logic from resource service to here

	c := s.getClient(resourceDetails.ProviderType)

	if validator, ok := c.(resourceValidator); ok {
		if err := validator.ValidateResourceDetails(ctx, r); err != nil {
			return fmt.Errorf("%w: %v", ErrInvalidResource, err)
		}
	}

	return s.resourceService.Update(ctx, r)
}

func (s *Service) GetRoles(ctx context.Context, id string, resourceType string) ([]*domain.Role, error) {
	p, err := s.GetByID(ctx, id)
	if err != nil {
		return nil, err
	}

	c := s.getClient(p.Type)
	return c.GetRoles(p.Config, resourceType)
}

func (s *Service) GetPermissions(_ context.Context, pc *domain.ProviderConfig, resourceType, role string) ([]interface{}, error) {
	c := s.getClient(pc.Type)
	return c.GetPermissions(pc, resourceType, role)
}

func (s *Service) ValidateAppeal(ctx context.Context, a *domain.Appeal, p *domain.Provider, policy *domain.Policy) error {
	if err := s.validateAppealParam(a); err != nil {
		return err
	}

	resourceType := a.Resource.Type
	c := s.getClient(p.Type)
	if c == nil {
		return ErrInvalidProviderType
	}

	if !utils.ContainsString(p.Config.AllowedAccountTypes, a.AccountType) {
		allowedAccountTypesStr := strings.Join(p.Config.AllowedAccountTypes, ", ")
		return fmt.Errorf("%w: %q. allowed account types: %v", ErrAppealValidationInvalidAccountType, a.AccountType, allowedAccountTypesStr)
	}

	roles, err := c.GetRoles(p.Config, resourceType)
	if err != nil {
		return err
	}

	isRoleExists := len(roles) == 0
	for _, role := range roles {
		if a.Role == role.ID {
			isRoleExists = true
			break
		}
	}

	if !isRoleExists {
		return fmt.Errorf("%w: %q", ErrAppealValidationInvalidRole, a.Role)
	}

	// Default to use provider config if policy config is not set
	AllowPermanentAccess := false
	if p.Config.Appeal != nil {
		AllowPermanentAccess = p.Config.Appeal.AllowPermanentAccess
	}

	if policy != nil && policy.AppealConfig != nil {
		AllowPermanentAccess = policy.AppealConfig.AllowPermanentAccess
	}

	if !AllowPermanentAccess {
		if a.Options == nil {
			return ErrAppealValidationDurationNotSpecified
		}

		if a.Options.Duration == "" {
			return ErrAppealValidationEmptyDuration
		}

		if err := validateDuration(a.Options.Duration); err != nil {
			return fmt.Errorf("%w: %q", ErrAppealValidationInvalidDurationValue, a.Options.Duration)
		}
	}

	if err = s.validateQuestionsAndParameters(a, p, policy); err != nil {
		return err
	}

	if validator, ok := c.(appealValidatorWithProvider); ok {
		if err := validator.ValidateAppeal(ctx, a, p); err != nil {
			return err
		}
	} else if validator, ok := c.(appealValidator); ok {
		if err := validator.ValidateAppeal(ctx, a); err != nil {
			return err
		}
	}

	return nil
}

func (*Service) validateQuestionsAndParameters(a *domain.Appeal, p *domain.Provider, policy *domain.Policy) error {
	parameterKeys := getFilledKeys(a, domain.ReservedDetailsKeyProviderParameters)
	questionKeys := getFilledKeys(a, domain.ReservedDetailsKeyPolicyQuestions)

	if p != nil && p.Config.Parameters != nil {
		for _, param := range p.Config.Parameters {
			if param.Required && !utils.ContainsString(parameterKeys, param.Key) {
				return fmt.Errorf("%w: %q", ErrAppealValidationMissingRequiredParameter, fmt.Sprintf("details.%s.%s", domain.ReservedDetailsKeyProviderParameters, param.Key))
			}
		}
	}

	// TODO: do validation outside of provider.ValidateAppeal
	if policy != nil && policy.AppealConfig != nil && len(policy.AppealConfig.Questions) > 0 {
		for _, question := range policy.AppealConfig.Questions {
			if question.Required && !utils.ContainsString(questionKeys, question.Key) {
				return fmt.Errorf("%w: %q", ErrAppealValidationMissingRequiredQuestion, fmt.Sprintf("details.%s.%s", domain.ReservedDetailsKeyPolicyQuestions, question.Key))
			}
		}
	}

	return nil
}

func getFilledKeys(a *domain.Appeal, key string) (filledKeys []string) {
	if a == nil {
		return
	}

	if parameters, ok := a.Details[key].(map[string]any); ok {
		for k, v := range parameters {
			if v != nil && !reflect.ValueOf(v).IsZero() {
				filledKeys = append(filledKeys, k)
			}
		}
	}
	return
}

func (s *Service) GrantAccess(ctx context.Context, a domain.Grant) error {
	if err := s.validateAccessParam(a); err != nil {
		return err
	}

	c := s.getClient(a.Resource.ProviderType)
	if c == nil {
		return ErrInvalidProviderType
	}

	p, err := s.getProviderConfig(ctx, a.Resource.ProviderType, a.Resource.ProviderURN)
	if err != nil {
		return err
	}

	return c.GrantAccess(ctx, p.Config, a)
}

func (s *Service) RevokeAccess(ctx context.Context, a domain.Grant) error {
	if err := s.validateAccessParam(a); err != nil {
		return err
	}

	c := s.getClient(a.Resource.ProviderType)
	if c == nil {
		return ErrInvalidProviderType
	}

	p, err := s.getProviderConfig(ctx, a.Resource.ProviderType, a.Resource.ProviderURN)
	if err != nil {
		return err
	}

	return c.RevokeAccess(ctx, p.Config, a)
}

func (s *Service) Delete(ctx context.Context, id string) error {
	p, err := s.repository.GetByID(ctx, id)
	if err != nil {
		return fmt.Errorf("getting provider details: %w", err)
	}

	s.logger.Info(ctx, "retrieving related resources", "provider", id)
	resources, err := s.resourceService.Find(ctx, domain.ListResourcesFilter{
		ProviderType: p.Type,
		ProviderURN:  p.URN,
	})
	if err != nil {
		return fmt.Errorf("retrieving related resources: %w", err)
	}
	var resourceIds []string
	for _, r := range resources {
		resourceIds = append(resourceIds, r.ID)
	}
	s.logger.Info(ctx, "deleting resources", "provider", id, "count", len(resourceIds))

	// TODO: execute in transaction
	if err := s.resourceService.BatchDelete(ctx, resourceIds); err != nil {
		return fmt.Errorf("batch deleting resources: %w", err)
	}

	if err := s.repository.Delete(ctx, id); err != nil {
		return err
	}
	s.logger.Info(ctx, "provider deleted", "provider", id)

	go func() {
		ctx := context.WithoutCancel(ctx)
		if err := s.auditLogger.Log(ctx, AuditKeyDelete, p); err != nil {
			s.logger.Error(ctx, "failed to record audit log", "error", err)
		}
	}()

	return nil
}

func (s *Service) ListAccess(ctx context.Context, p domain.Provider, resources []*domain.Resource) (domain.MapResourceAccess, error) {
	c := s.getClient(p.Type)
	providerAccesses, err := c.ListAccess(ctx, *p.Config, resources)
	if err != nil {
		return nil, err
	}

	for resourceURN, accessEntries := range providerAccesses {
		var filteredAccessEntries []domain.AccessEntry
		for _, ae := range accessEntries {
			if utils.ContainsString(p.Config.AllowedAccountTypes, ae.AccountType) {
				filteredAccessEntries = append(filteredAccessEntries, ae)
			}
		}
		providerAccesses[resourceURN] = filteredAccessEntries
	}

	return providerAccesses, nil
}

func (s *Service) ListAccessForUsers(ctx context.Context, p domain.Provider, resources []*domain.Resource, users []string) (domain.MapResourceAccess, error) {
	c := s.getClient(p.Type)
	providerAccesses, err := c.ListAccessForUsers(ctx, *p.Config, resources, users)
	if err != nil {
		return nil, err
	}

	for resourceURN, accessEntries := range providerAccesses {
		var filteredAccessEntries []domain.AccessEntry
		for _, ae := range accessEntries {
			if utils.ContainsString(p.Config.AllowedAccountTypes, ae.AccountType) {
				filteredAccessEntries = append(filteredAccessEntries, ae)
			}
		}
		providerAccesses[resourceURN] = filteredAccessEntries
	}

	return providerAccesses, nil
}

func (s *Service) ImportActivities(ctx context.Context, filter domain.ListActivitiesFilter) ([]*domain.Activity, error) {
	p, err := s.GetByID(ctx, filter.ProviderID)
	if err != nil {
		return nil, fmt.Errorf("getting provider details: %w", err)
	}

	client := s.getClient(p.Type)
	activityClient, ok := client.(activityManager)
	if !ok {
		return nil, fmt.Errorf("%w: %s", ErrImportActivitiesMethodNotSupported, p.Type)
	}

	resources, err := s.resourceService.Find(ctx, domain.ListResourcesFilter{
		IDs: filter.ResourceIDs,
	})
	if err != nil {
		return nil, fmt.Errorf("retrieving specified resources: %w", err)
	}
	if err := filter.PopulateResources(domain.Resources(resources).ToMap()); err != nil {
		return nil, fmt.Errorf("populating resources: %w", err)
	}

	activities, err := activityClient.GetActivities(ctx, *p, filter)
	if err != nil {
		return nil, fmt.Errorf("getting activities: %w", err)
	}

	return activities, nil
}

func (s *Service) ListActivities(ctx context.Context, p domain.Provider, filter domain.ListActivitiesFilter) ([]*domain.Activity, error) {
	c := s.getClient(p.Type)
	activityClient, ok := c.(dormancyChecker)
	if !ok {
		return nil, fmt.Errorf("%w: %s", ErrGetActivityMethodNotSupported, p.Type)
	}

	return activityClient.ListActivities(ctx, p, filter)
}

func (s *Service) CorrelateGrantActivities(ctx context.Context, p domain.Provider, grants []*domain.Grant, activities []*domain.Activity) error {
	c := s.getClient(p.Type)
	activityClient, ok := c.(dormancyChecker)
	if !ok {
		return fmt.Errorf("%w: %s", ErrGetActivityMethodNotSupported, p.Type)
	}
	return activityClient.CorrelateGrantActivities(ctx, p, grants, activities)
}

// IsExclusiveRoleAssignment returns true if the provider only supports exclusive role assignment
// i.e. a user can only have one role per resource
func (s *Service) IsExclusiveRoleAssignment(ctx context.Context, providerType, resourceType string) bool {
	client := s.getClient(providerType)
	if c, ok := client.(assignmentTyper); ok {
		return c.IsExclusiveRoleAssignment(ctx)
	}
	return false
}

func (s *Service) GetDependencyGrants(ctx context.Context, g domain.Grant) ([]*domain.Grant, error) {
	client := s.getClient(g.Resource.ProviderType)
	if client == nil {
		return nil, ErrInvalidProviderType
	}

	c, ok := client.(grantDependenciesResolver)
	if !ok {
		return nil, nil
	}

	p, err := s.getProviderConfig(ctx, g.Resource.ProviderType, g.Resource.ProviderURN)
	if err != nil {
		return nil, err
	}

	dependencies, err := c.GetDependencyGrants(ctx, *p, g)
	if err != nil {
		return nil, err
	}

	for _, d := range dependencies {
		filter := domain.ListResourcesFilter{Size: 1}
		if d.ResourceID != "" {
			filter.IDs = []string{d.ResourceID}
		} else if d.Resource != nil {
			filter.ProviderType = d.Resource.ProviderType
			filter.ProviderURN = d.Resource.ProviderURN
			filter.ResourceType = d.Resource.Type
			filter.ResourceURN = d.Resource.URN
		} else {
			return nil, fmt.Errorf("invalid resource in grant dependency: missing resource identifier")
		}

		resources, err := s.resourceService.Find(ctx, filter)
		if err != nil {
			return nil, fmt.Errorf("unable to resolve resource %q for grant dependency: %w", d.Resource.URN, err)
		}
		if len(resources) == 0 {
			return nil, fmt.Errorf("unable to resolve resource %q for grant dependency: not found", d.Resource.URN)
		}

		d.ResourceID = resources[0].ID
		d.Resource = resources[0]
	}

	return dependencies, nil
}

func (s *Service) syncResources(ctx context.Context, p *domain.Provider) ([]*domain.Resource, int, error) {
	c := s.getClient(p.Type)
	if c == nil {
		return nil, 0, fmt.Errorf("%w: %v", ErrInvalidProviderType, p.Type)
	}

	existingResources, err := s.resourceService.Find(ctx, domain.ListResourcesFilter{
		ProviderType: p.Type,
		ProviderURN:  p.URN,
	})
	if err != nil {
		return nil, 0, err
	}
	catalog, err := configuredStaticResources(ctx, p, c)
	if err != nil {
		return nil, 0, err
	}
	staticCount := len(catalog)
	rf, supportsDiscovery := c.(resourceFetcher)
	if !supportsDiscovery && staticCount == 0 {
		return nil, 0, nil
	}
	config := p.Config
	staticTypes := make(map[string]bool)
	if staticCount > 0 {
		discovery := *config
		discovery.Resources = nil
		for _, rc := range config.Resources {
			if len(rc.StaticResources) > 0 {
				staticTypes[rc.Type] = true
			} else {
				discovery.Resources = append(discovery.Resources, rc)
			}
		}
		config = &discovery
	}
	var changes []*domain.Resource
	fetched := 0
	if supportsDiscovery && (staticCount == 0 || len(config.Resources) > 0) {
		discovered, err := rf.GetResources(ctx, config)
		if err != nil {
			return nil, 0, fmt.Errorf("error fetching resources for %v: %w", p.ID, err)
		}
		if staticCount > 0 {
			discovered = excludeStaticTypes(discovered, staticTypes)
		}
		changes, err = s.discoveryChanges(ctx, config, existingResources, discovered, staticTypes)
		if err != nil {
			return nil, 0, err
		}
		fetched = len(discovered)
	}
	var staticChanges []*domain.Resource
	if staticCount > 0 {
		staticChanges, err = catalog.changes(ctx, c, existingResources)
		if err != nil {
			return nil, 0, err
		}
	}
	if len(changes)+len(staticChanges) == 0 {
		return []*domain.Resource{}, 0, nil
	}
	if !isDryRun(ctx) {
		if len(staticChanges) > 0 {
			err = s.resourceService.SyncCatalog(ctx, changes, staticChanges)
		} else {
			err = s.resourceService.BulkUpsert(ctx, changes)
		}
		if err != nil {
			return nil, 0, fmt.Errorf("failed to upsert resources to db: %w", err)
		}
	}
	changes = append(changes, staticChanges...)
	if !isDryRun(ctx) {
		s.logger.Info(ctx, "resources synced", "provider_urn", p.URN, "synced_count", len(changes))
	}
	return changes, fetched + staticCount, nil
}

func (s *Service) discoveryChanges(ctx context.Context, config *domain.ProviderConfig, existingResources, discovered []*domain.Resource, staticTypes map[string]bool) ([]*domain.Resource, error) {
	mapExistingResources := make(map[string]*domain.Resource, len(existingResources))
	for _, existing := range existingResources {
		if !staticTypes[existing.Type] {
			mapExistingResources[existing.GlobalURN] = existing
		}
	}
	resourceTypeFilterMap := make(map[string]string)
	for _, rc := range config.Resources {
		if len(rc.Filter) > 0 {
			resourceTypeFilterMap[rc.Type] = rc.Filter
		}
	}
	filteredResources := make([]*domain.Resource, 0)
	for _, r := range discovered {
		if filterExpression, ok := resourceTypeFilterMap[r.Type]; ok {
			v, err := evaluator.Expression(filterExpression).EvaluateWithStruct(r)
			if err != nil {
				return nil, err
			}
			if !reflect.ValueOf(v).IsZero() {
				filteredResources = append(filteredResources, r)
			}
		} else {
			filteredResources = append(filteredResources, r)
		}
	}

	newAndUpdatedResources := s.compareResources(ctx, mapExistingResources, filteredResources)
	if len(newAndUpdatedResources) == 0 {
		return nil, nil
	}
	discoveryTypes := config.GetResourceTypes()
	for _, deletedResource := range mapExistingResources {
		// Mixed catalogs limit cleanup to discovered types. Discovery-only
		// providers retain their existing cleanup behavior.
		if len(staticTypes) > 0 && !slices.Contains(discoveryTypes, deletedResource.Type) {
			continue
		}
		deletedResource.IsDeleted = true
		newAndUpdatedResources = append(newAndUpdatedResources, deletedResource)
		s.logger.Info(ctx, "resource deleted", "resource", deletedResource.GlobalURN)
	}

	return newAndUpdatedResources, nil
}

func (s *Service) compareResources(ctx context.Context, existingResources map[string]*domain.Resource, newResources []*domain.Resource) []*domain.Resource {
	var res []*domain.Resource
	for _, new := range newResources {
		new.Children = s.compareResources(ctx, existingResources, new.Children)

		existing, exist := existingResources[new.GlobalURN]
		if !exist {
			// new resource
			res = append(res, new)
			continue
		}
		delete(existingResources, new.GlobalURN)
		if existingDetails := existing.Details; existingDetails != nil {
			if new.Details != nil {
				for key, value := range existingDetails {
					if _, ok := new.Details[key]; !ok {
						new.Details[key] = value
					}
				}
			} else {
				new.Details = existingDetails
			}
		}
		if len(new.Children) == 0 {
			isUpdated, diff := compareResource(*existing, *new)
			if !isUpdated {
				continue
			}
			s.logger.Debug(ctx, "diff", "resources", diff)
			s.logger.Info(ctx, "resources is updated", "resource", new.URN)
		}

		res = append(res, new)
	}

	return res
}

func (s *Service) validateAppealParam(a *domain.Appeal) error {
	if a == nil {
		return ErrNilAppeal
	}
	if a.Resource == nil {
		return ErrNilResource
	}
	//TO-DO
	//Make sure the user and role is required
	return nil
}

func (s *Service) validateAccessParam(a domain.Grant) error {
	if a.Resource == nil {
		return ErrNilResource
	}
	return nil
}

func (s *Service) getClient(pType string) Client {
	return s.clients[pType]
}

func (s *Service) getProviderConfig(ctx context.Context, pType, urn string) (*domain.Provider, error) {
	p, err := s.GetOne(ctx, pType, urn)
	if err != nil {
		return nil, err
	}
	return p, nil
}

func (s *Service) validateAccountTypes(pc *domain.ProviderConfig, c Client, accountTypes []string) error {
	if pc.AllowedAccountTypes == nil {
		pc.AllowedAccountTypes = accountTypes
		return nil
	}

	if err := s.validator.Var(pc.AllowedAccountTypes, "min=1,unique"); err != nil {
		return err
	}

	// Providers that do not interpret the account leave the choice to their config: the account is
	// passed through to the target system as-is, so the plugin has no list to check against. What an
	// appeal may use is still limited to this config's allowed_account_types.
	if anyAccountType, ok := c.(anyAccountTypeProvider); ok && anyAccountType.AllowsAnyAccountType() {
		return nil
	}

	for _, at := range pc.AllowedAccountTypes {
		accountTypesStr := strings.Join(accountTypes, " ")
		if err := s.validator.Var(at, fmt.Sprintf("oneof=%v", accountTypesStr)); err != nil {
			return fmt.Errorf("invalid account type %q, allowed types are: %v", at, accountTypesStr)
		}
	}

	return nil
}

func (s *Service) validateAppealConfig(a *domain.AppealConfig) error {
	if a.AllowActiveAccessExtensionIn != "" {
		if err := validateDuration(a.AllowActiveAccessExtensionIn); err != nil {
			return fmt.Errorf("invalid appeal extension policy: %v", err)
		}
	}

	return nil
}

func validateDuration(d string) error {
	_, err := time.ParseDuration(d)
	return err
}

func getflattenedCount(resources []*domain.Resource) int {
	count := 0
	for _, r := range resources {
		count++
		if len(r.Children) > 0 {
			count += getflattenedCount(r.Children)
		}
	}
	return count
}

type isDryRunKey string

func WithDryRun(ctx context.Context) context.Context {
	return context.WithValue(ctx, isDryRunKey("dry_run"), true)
}

func isDryRun(ctx context.Context) bool {
	return ctx.Value(isDryRunKey("dry_run")) != nil
}
