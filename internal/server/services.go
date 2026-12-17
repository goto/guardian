package server

import (
	"context"

	"github.com/go-playground/validator/v10"
	"github.com/google/uuid"
	"github.com/goto/salt/audit"
	audit_repos "github.com/goto/salt/audit/repositories"
	"google.golang.org/grpc/metadata"

	"github.com/goto/guardian/core"
	"github.com/goto/guardian/core/activity"
	"github.com/goto/guardian/core/appeal"
	"github.com/goto/guardian/core/approval"
	"github.com/goto/guardian/core/comment"
	"github.com/goto/guardian/core/event"
	"github.com/goto/guardian/core/grant"
	"github.com/goto/guardian/core/labeling"
	"github.com/goto/guardian/core/policy"
	"github.com/goto/guardian/core/provider"
	"github.com/goto/guardian/core/report"
	"github.com/goto/guardian/core/resource"
	"github.com/goto/guardian/domain"
	"github.com/goto/guardian/internal/store/postgres"
	"github.com/goto/guardian/pkg/auth"
	"github.com/goto/guardian/pkg/log"
	"github.com/goto/guardian/plugins/identities"
	"github.com/goto/guardian/plugins/notifiers"
	"github.com/goto/guardian/plugins/notifiers/alertmanager"
	"github.com/goto/guardian/plugins/providers/alicloud_ram"
	"github.com/goto/guardian/plugins/providers/alicloud_sso"
	"github.com/goto/guardian/plugins/providers/bigquery"
	"github.com/goto/guardian/plugins/providers/custom_http"
	"github.com/goto/guardian/plugins/providers/dataplex"
	"github.com/goto/guardian/plugins/providers/gate"
	"github.com/goto/guardian/plugins/providers/gcloudiam"
	"github.com/goto/guardian/plugins/providers/gcs"
	"github.com/goto/guardian/plugins/providers/gitlab"
	"github.com/goto/guardian/plugins/providers/googlegroup"
	"github.com/goto/guardian/plugins/providers/grafana"
	"github.com/goto/guardian/plugins/providers/guardian"
	"github.com/goto/guardian/plugins/providers/maxcompute"
	"github.com/goto/guardian/plugins/providers/metabase"
	"github.com/goto/guardian/plugins/providers/noop"
	"github.com/goto/guardian/plugins/providers/optimus"
	"github.com/goto/guardian/plugins/providers/oss"
	"github.com/goto/guardian/plugins/providers/shield"
	"github.com/goto/guardian/plugins/providers/tableau"
)

type Services struct {
	Store           *postgres.Store
	ResourceService *resource.Service
	ActivityService *activity.Service
	ProviderService *provider.Service
	PolicyService   *policy.Service
	ApprovalService *approval.Service
	AppealService   *appeal.Service
	GrantService    *grant.Service
	CommentService  *comment.Service
	ReportService   *report.Service
}

type ServiceDeps struct {
	Config *Config
	// TODO: make items below as options
	Logger    log.Logger
	Validator *validator.Validate
	Notifier  notifiers.Client
	Crypto    domain.Crypto
}

func InitServices(deps ServiceDeps) (*Services, error) {
	store, err := getStore(deps.Config)
	if err != nil {
		return nil, err
	}

	sqldb, err := store.DB().DB()
	if err != nil {
		return nil, err
	}

	auditRepository := audit_repos.NewPostgresRepository(sqldb)
	auditRepository.Init(context.TODO())

	actorExtractor := getActorExtractor(deps.Config)

	auditLogger := audit.New(
		audit.WithRepository(auditRepository),
		audit.WithMetadataExtractor(func(ctx context.Context) map[string]interface{} {
			md := map[string]interface{}{
				"app_name":    "guardian",
				"app_version": core.Version,
			}

			// trace id
			var traceID string
			if md, ok := metadata.FromIncomingContext(ctx); ok {
				if rawTraceID := md.Get(deps.Config.AuditLogTraceIDHeaderKey); len(rawTraceID) > 0 {
					traceID = rawTraceID[0]
				}
			}
			if traceID == "" {
				traceID = uuid.New().String()
			}
			md[domain.TraceIDKey] = traceID

			return md
		}),
		actorExtractor,
	)

	activityRepository := postgres.NewActivityRepository(store.DB())
	providerRepository := postgres.NewProviderRepository(store.DB())
	policyRepository := postgres.NewPolicyRepository(store.DB())
	resourceRepository := postgres.NewResourceRepository(store.DB())
	appealRepository := postgres.NewAppealRepository(store.DB())
	approvalRepository := postgres.NewApprovalRepository(store.DB())
	grantRepository := postgres.NewGrantRepository(store.DB())
	commentRepository := postgres.NewCommentRepository(store.DB())
	auditLogRepository := postgres.NewAuditLogRepository(store.DB())
	reportRepository := report.NewRepository(store.DB())

	resourceService := resource.NewService(resource.ServiceDeps{
		Repository:  resourceRepository,
		Logger:      deps.Logger,
		AuditLogger: auditLogger,
	})

	providerClients := []provider.Client{
		alicloud_ram.NewProvider(domain.ProviderTypeAliCloudRAM, deps.Crypto, deps.Logger),
		alicloud_sso.NewProvider(domain.ProviderTypeAliCloudSSO, deps.Crypto, deps.Logger),
		bigquery.NewProvider(domain.ProviderTypeBigQuery, deps.Crypto, deps.Logger),
		metabase.NewProvider(domain.ProviderTypeMetabase, deps.Crypto, deps.Logger),
		grafana.NewProvider(domain.ProviderTypeGrafana, deps.Crypto),
		tableau.NewProvider(domain.ProviderTypeTableau, deps.Crypto),
		gcloudiam.NewProvider(domain.ProviderTypeGCloudIAM, deps.Crypto, deps.Logger),
		noop.NewProvider(domain.ProviderTypeNoOp, deps.Logger),
		optimus.NewProvider(domain.ProviderTypeOptimus, deps.Crypto, deps.Logger),
		gcs.NewProvider(domain.ProviderTypeGCS, deps.Crypto),
		dataplex.NewProvider(domain.ProviderTypePolicyTag, deps.Crypto),
		shield.NewProvider(domain.ProviderTypeShield, resourceService, deps.Logger),
		gitlab.NewProvider(domain.ProviderTypeGitlab, deps.Crypto, deps.Logger),
		gate.NewProvider(domain.ProviderTypeGate, deps.Crypto),
		maxcompute.New(domain.ProviderTypeMaxCompute, deps.Crypto, deps.Logger),
		oss.NewProvider(domain.ProviderTypeOss, deps.Crypto),
		googlegroup.NewProvider(domain.ProviderTypeGoogleGroup, deps.Crypto, deps.Logger),
		guardian.NewProvider(domain.ProviderTypeGuardian, resourceService, deps.Logger),
		custom_http.NewProvider(domain.ProviderTypeCustomHTTP, deps.Logger),
	}

	iamManager := identities.NewManager(deps.Crypto, deps.Validator)

	providerService := provider.NewService(provider.ServiceDeps{
		Repository:      providerRepository,
		ResourceService: resourceService,
		Clients:         providerClients,
		Validator:       deps.Validator,
		Logger:          deps.Logger,
		AuditLogger:     auditLogger,
	})
	activityService := activity.NewService(activity.ServiceDeps{
		Repository:      activityRepository,
		ProviderService: providerService,
		Validator:       deps.Validator,
		Logger:          deps.Logger,
		AuditLogger:     auditLogger,
	})
	policyService := policy.NewService(policy.ServiceDeps{
		Repository:      policyRepository,
		ResourceService: resourceService,
		ProviderService: providerService,
		IAMManager:      iamManager,
		Crypto:          deps.Crypto,
		Validator:       deps.Validator,
		Logger:          deps.Logger,
		AuditLogger:     auditLogger,
	})

	alertClient := alertmanager.GetAlertManagerSender(deps.Config.AlertManager)
	grantService := grant.NewService(grant.ServiceDeps{
		Repository:      grantRepository,
		ProviderService: providerService,
		ResourceService: resourceService,
		Notifier:        deps.Notifier,
		AlertManager:    alertmanager.New(alertClient, deps.Logger),
		Logger:          deps.Logger,
		Validator:       deps.Validator,
		AuditLogger:     auditLogger,
	})
	approvalService := approval.NewService(approval.ServiceDeps{
		Repository:    approvalRepository,
		PolicyService: policyService,
	})
	commentService := comment.NewService(comment.ServiceDeps{
		Repository:  commentRepository,
		Logger:      deps.Logger,
		AuditLogger: auditLogger,
	})
	eventService := event.NewService(auditLogRepository, deps.Logger)
	labelingService := labeling.NewService(labeling.ServiceDeps{
		Logger: deps.Logger,
	})
	appealService := appeal.NewService(appeal.ServiceDeps{
		Repository:      appealRepository,
		ResourceService: resourceService,
		ApprovalService: approvalService,
		ProviderService: providerService,
		PolicyService:   policyService,
		GrantService:    grantService,
		GrantReuseLock:  store.WithGrantReuseLock,
		CommentService:  commentService,
		EventService:    eventService,
		LabelingService: labelingService,
		IAMManager:      iamManager,
		Notifier:        deps.Notifier,
		Validator:       deps.Validator,
		Logger:          deps.Logger,
		AuditLogger:     auditLogger,
	})
	if err := appealService.ConfigurePostHookTimeout(deps.Config.PostAppealHookTimeoutSeconds); err != nil {
		return nil, err
	}
	reportService := report.NewService(report.ServiceDeps{
		Repository: reportRepository,
		Logger:     deps.Logger,
		Notifier:   deps.Notifier,
	})

	grantService.SetAppealService(appealService)

	return &Services{
		Store: store, ResourceService: resourceService, ActivityService: activityService, ProviderService: providerService,
		PolicyService: policyService, ApprovalService: approvalService, AppealService: appealService, GrantService: grantService,
		CommentService: commentService, ReportService: reportService,
	}, nil
}

func getActorExtractor(config *Config) audit.AuditOption {
	var contextKey interface{}

	contextKey = authenticatedUserEmailContextKey{}
	if config.Auth.Provider == "oidc" {
		contextKey = auth.OIDCEmailContextKey{}
	}

	return audit.WithActorExtractor(func(ctx context.Context) (string, error) {
		if actor, ok := ctx.Value(contextKey).(string); ok {
			return actor, nil
		}
		return "", nil
	})
}
