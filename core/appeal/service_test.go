package appeal_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/go-playground/validator/v10"
	"github.com/google/go-cmp/cmp"
	"github.com/google/go-cmp/cmp/cmpopts"
	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/suite"

	"github.com/goto/guardian/core/appeal"
	appealmocks "github.com/goto/guardian/core/appeal/mocks"
	"github.com/goto/guardian/core/comment"
	commentmocks "github.com/goto/guardian/core/comment/mocks"
	"github.com/goto/guardian/core/event"
	eventmocks "github.com/goto/guardian/core/event/mocks"
	labelingmocks "github.com/goto/guardian/core/labeling/mocks"
	"github.com/goto/guardian/core/policy"
	"github.com/goto/guardian/core/provider"
	"github.com/goto/guardian/domain"
	"github.com/goto/guardian/mocks"
	"github.com/goto/guardian/pkg/log"
)

var (
	timeNow = time.Now()
)

type serviceTestHelper struct {
	mockRepository      *appealmocks.Repository
	mockCommentRepo     *commentmocks.Repository
	mockAuditLogRepo    *eventmocks.Repository
	mockApprovalService *appealmocks.ApprovalService
	mockResourceService *appealmocks.ResourceService
	mockProviderService *appealmocks.ProviderService
	mockPolicyService   *appealmocks.PolicyService
	mockGrantService    *appealmocks.GrantService
	mockIAMManager      *appealmocks.IamManager
	mockIAMClient       *mocks.IAMClient
	mockNotifier        *appealmocks.Notifier
	mockAuditLogger     *appealmocks.AuditLogger

	service    *appeal.Service
	now        time.Time
	ctxMatcher interface{}
}

func (h *serviceTestHelper) assertExpectations(t *testing.T) {
	t.Helper()
	// wait go routines to finish
	time.Sleep(200 * time.Millisecond)
	h.mockRepository.AssertExpectations(t)
	h.mockCommentRepo.AssertExpectations(t)
	h.mockAuditLogRepo.AssertExpectations(t)
	h.mockApprovalService.AssertExpectations(t)
	h.mockResourceService.AssertExpectations(t)
	h.mockProviderService.AssertExpectations(t)
	h.mockPolicyService.AssertExpectations(t)
	h.mockGrantService.AssertExpectations(t)
	h.mockIAMManager.AssertExpectations(t)
	h.mockIAMClient.AssertExpectations(t)
	h.mockNotifier.AssertExpectations(t)
	h.mockAuditLogger.AssertExpectations(t)
}

func newServiceTestHelper() *serviceTestHelper {
	logger := log.NewNoop()

	h := &serviceTestHelper{}
	h.mockAuditLogger = new(appealmocks.AuditLogger)
	h.mockRepository = new(appealmocks.Repository)
	h.mockCommentRepo = new(commentmocks.Repository)
	h.mockApprovalService = new(appealmocks.ApprovalService)
	h.mockResourceService = new(appealmocks.ResourceService)
	h.mockProviderService = new(appealmocks.ProviderService)
	h.mockPolicyService = new(appealmocks.PolicyService)
	h.mockGrantService = new(appealmocks.GrantService)

	commentService := comment.NewService(comment.ServiceDeps{
		Repository:  h.mockCommentRepo,
		Logger:      logger,
		AuditLogger: h.mockAuditLogger,
	})
	h.mockAuditLogRepo = new(eventmocks.Repository)
	eventService := event.NewService(h.mockAuditLogRepo, logger)
	h.mockIAMManager = new(appealmocks.IamManager)
	h.mockIAMClient = new(mocks.IAMClient)
	h.mockNotifier = new(appealmocks.Notifier)
	h.now = time.Now()
	h.ctxMatcher = mock.MatchedBy(func(ctx context.Context) bool { return true })

	service := appeal.NewService(appeal.ServiceDeps{
		Repository:      h.mockRepository,
		ApprovalService: h.mockApprovalService,
		ResourceService: h.mockResourceService,
		ProviderService: h.mockProviderService,
		PolicyService:   h.mockPolicyService,
		GrantService:    h.mockGrantService,
		CommentService:  commentService,
		EventService:    eventService,
		IAMManager:      h.mockIAMManager,
		LabelingService: nil,
		Notifier:        h.mockNotifier,
		Validator:       validator.New(),
		Logger:          logger,
		AuditLogger:     h.mockAuditLogger,
	})
	service.TimeNow = func() time.Time {
		return h.now
	}

	h.service = service
	return h
}

type ServiceTestSuite struct {
	suite.Suite
}

func TestService(t *testing.T) {
	suite.Run(t, new(ServiceTestSuite))
}

// cloneAppealForLockCallback returns a fresh copy of the appeal suitable for handing to the
// UpdateWithLock callback. In production the callback receives a freshly read row;
// reusing the same pointer the production code already mutated in phase 2 would break the
// "still pending" pre-checks the callback re-runs.
func cloneAppealForLockCallback(a *domain.Appeal) *domain.Appeal {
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
	clone.Grant = nil
	return &clone
}

func (s *ServiceTestSuite) TestGetByID() {
	s.Run("should return error if id is empty/0", func() {
		h := newServiceTestHelper()
		defer h.assertExpectations(s.T())
		expectedError := appeal.ErrAppealIDEmptyParam

		actualResult, actualError := h.service.GetByID(context.Background(), "")

		s.Nil(actualResult)
		s.EqualError(actualError, expectedError.Error())
	})

	s.Run("should return error if got any from repository", func() {
		h := newServiceTestHelper()
		defer h.assertExpectations(s.T())
		expectedError := errors.New("repository error")
		h.mockRepository.EXPECT().GetByID(h.ctxMatcher, mock.Anything).Return(nil, expectedError).Once()

		id := uuid.New().String()
		actualResult, actualError := h.service.GetByID(context.Background(), id)

		s.Nil(actualResult)
		s.EqualError(actualError, expectedError.Error())
	})

	s.Run("should return record on success", func() {
		h := newServiceTestHelper()
		defer h.assertExpectations(s.T())
		expectedID := uuid.New().String()
		expectedResult := &domain.Appeal{
			ID: expectedID,
		}
		h.mockRepository.EXPECT().GetByID(h.ctxMatcher, expectedID).Return(expectedResult, nil).Once()

		actualResult, actualError := h.service.GetByID(context.Background(), expectedID)

		s.Equal(expectedResult, actualResult)
		s.Nil(actualError)
	})
}

func (s *ServiceTestSuite) TestFind() {
	s.Run("should return error if got any from repository", func() {
		h := newServiceTestHelper()
		defer h.assertExpectations(s.T())
		expectedError := errors.New("unexpected repository error")
		h.mockRepository.EXPECT().Find(h.ctxMatcher, mock.Anything).Return(nil, expectedError).Once()

		actualResult, actualError := h.service.Find(context.Background(), &domain.ListAppealsFilter{})

		s.Nil(actualResult)
		s.EqualError(actualError, expectedError.Error())
	})

	s.Run("should return records on success", func() {
		h := newServiceTestHelper()
		defer h.assertExpectations(s.T())
		expectedFilters := &domain.ListAppealsFilter{
			AccountID: "user@email.com",
		}
		expectedResult := []*domain.Appeal{
			{
				ID:         "1",
				ResourceID: "1",
				AccountID:  "user@email.com",
				Role:       "viewer",
			},
		}
		h.mockRepository.EXPECT().Find(h.ctxMatcher, expectedFilters).Return(expectedResult, nil).Once()

		actualResult, actualError := h.service.Find(context.Background(), expectedFilters)

		s.Equal(expectedResult, actualResult)
		s.Nil(actualError)
	})
}

func (s *ServiceTestSuite) TestCreate() {
	appeal.TimeNow = func() time.Time {
		return timeNow
	}
	accountID := "test@email.com"

	s.Run("should return error if got error from resource service", func() {
		h := newServiceTestHelper()
		defer h.assertExpectations(s.T())
		expectedError := fmt.Errorf("error getting resource map: %w", errors.New("resource service error"))
		expectedProviders := []*domain.Provider{}
		expectedPolicies := []*domain.Policy{}
		expectedAppeals := []*domain.Appeal{}
		h.mockResourceService.EXPECT().Find(mock.Anything, mock.Anything).Return(nil, expectedError).Once()
		h.mockProviderService.EXPECT().Find(mock.Anything, mock.Anything).Return(expectedProviders, nil).Once()
		h.mockPolicyService.EXPECT().Find(mock.Anything, mock.Anything).Return(expectedPolicies, nil).Once()
		h.mockRepository.EXPECT().
			Find(h.ctxMatcher, mock.Anything).
			Return(expectedAppeals, nil).Once()

		actualError := h.service.Create(context.Background(), []*domain.Appeal{})

		s.ErrorIs(actualError, expectedError)
	})

	s.Run("should return error if got error from provider service", func() {
		h := newServiceTestHelper()
		defer h.assertExpectations(s.T())
		expectedResources := []*domain.Resource{}
		expectedError := fmt.Errorf("error getting provider map: %w", errors.New("provider service error"))
		expectedPolicies := []*domain.Policy{}
		expectedAppeals := []*domain.Appeal{}
		h.mockResourceService.EXPECT().Find(mock.Anything, mock.Anything).Return(expectedResources, nil).Once()
		h.mockProviderService.EXPECT().Find(mock.Anything, mock.Anything).Return(nil, expectedError).Once()
		h.mockPolicyService.EXPECT().Find(mock.Anything, mock.Anything).Return(expectedPolicies, nil).Once()
		h.mockRepository.EXPECT().
			Find(h.ctxMatcher, mock.Anything).
			Return(expectedAppeals, nil).Once()

		actualError := h.service.Create(context.Background(), []*domain.Appeal{})

		s.ErrorIs(actualError, expectedError)
	})

	s.Run("should return error if got error from policy service", func() {
		h := newServiceTestHelper()
		defer h.assertExpectations(s.T())
		expectedResources := []*domain.Resource{}
		expectedProviders := []*domain.Provider{}
		expectedError := fmt.Errorf("error getting service map: %w", errors.New("service service error"))
		expectedAppeals := []*domain.Appeal{}
		h.mockResourceService.EXPECT().Find(mock.Anything, mock.Anything).Return(expectedResources, nil).Once()
		h.mockProviderService.EXPECT().Find(mock.Anything, mock.Anything).Return(expectedProviders, nil).Once()
		h.mockPolicyService.EXPECT().Find(mock.Anything, mock.Anything).Return(nil, expectedError).Once()
		h.mockRepository.EXPECT().
			Find(h.ctxMatcher, mock.Anything).
			Return(expectedAppeals, nil).Once()

		actualError := h.service.Create(context.Background(), []*domain.Appeal{})

		s.ErrorIs(actualError, expectedError)
	})

	s.Run("should return error if got error from appeal repository", func() {
		h := newServiceTestHelper()
		defer h.assertExpectations(s.T())
		expectedResources := []*domain.Resource{}
		expectedProviders := []*domain.Provider{}
		expectedPolicies := []*domain.Policy{}
		h.mockResourceService.EXPECT().Find(mock.Anything, mock.Anything).Return(expectedResources, nil).Once()
		h.mockProviderService.EXPECT().Find(mock.Anything, mock.Anything).Return(expectedProviders, nil).Once()
		h.mockPolicyService.EXPECT().Find(mock.Anything, mock.Anything).Return(expectedPolicies, nil).Once()
		expectedError := errors.New("appeal repository error")
		h.mockRepository.EXPECT().
			Find(h.ctxMatcher, mock.Anything).
			Return(nil, expectedError).Once()

		actualError := h.service.Create(context.Background(), []*domain.Appeal{})

		s.ErrorIs(actualError, expectedError)
	})

	s.Run("should return error for invalid appeals", func() {
		testProvider := &domain.Provider{
			ID:   "1",
			Type: "provider_type",
			URN:  "provider_urn",
			Config: &domain.ProviderConfig{
				Appeal: &domain.AppealConfig{
					AllowPermanentAccess: false,
				},
				Resources: []*domain.ResourceConfig{
					{
						Type: "resource_type",
						Policy: &domain.PolicyConfig{
							ID:      "policy_id",
							Version: 1,
						},
						Roles: []*domain.Role{
							{
								ID: "role_1",
							},
						},
					},
				},
			},
		}
		expDate := timeNow.Add(24 * time.Hour)

		testPolicies := []*domain.Policy{{ID: "policy_id", Version: 1}}

		testCases := []struct {
			name                          string
			resources                     []*domain.Resource
			providers                     []*domain.Provider
			policies                      []*domain.Policy
			existingAppeals               []*domain.Appeal
			activeGrants                  []domain.Grant
			callMockValidateAppeal        bool
			expectedAppealValidationError error
			callMockGetPermissions        bool
			appeals                       []*domain.Appeal
			expectedError                 error
		}{
			{
				name: "creating appeal for other normal user with allow_on_behalf=false",
				appeals: []*domain.Appeal{{
					CreatedBy:  "addOnBehalfApprovedNotification-user",
					AccountID:  "addOnBehalfApprovedNotification-user-2",
					ResourceID: "1",
					Role:       "addOnBehalfApprovedNotification-role",
				}},
				resources: []*domain.Resource{{
					ID:           "1",
					ProviderType: testProvider.Type,
					ProviderURN:  testProvider.URN,
					Type:         "resource_type",
				}},
				providers:              []*domain.Provider{testProvider},
				policies:               []*domain.Policy{{ID: "policy_id", Version: 1, AppealConfig: &domain.PolicyAppealConfig{AllowOnBehalf: false}}},
				callMockValidateAppeal: true,
				callMockGetPermissions: true,
				expectedError:          appeal.ErrCannotCreateAppealForOtherUser,
			},
			{
				name: "duplicate appeal",
				existingAppeals: []*domain.Appeal{{
					CreatedBy:  "test-user",
					AccountID:  "test-user",
					ResourceID: "1",
					Role:       "test-role",
					Status:     domain.AppealStatusPending,
				}},
				appeals: []*domain.Appeal{{
					CreatedBy:  "test-user",
					AccountID:  "test-user",
					ResourceID: "1",
					Role:       "test-role",
				}},
				expectedError: appeal.ErrAppealDuplicate,
			},
			{
				name: "resource not found",
				resources: []*domain.Resource{{
					ID: "1",
				}},
				appeals: []*domain.Appeal{{
					CreatedBy:  "test-user",
					AccountID:  "test-user",
					ResourceID: "2",
					Role:       "test-role",
				}},
				expectedError: appeal.ErrResourceNotFound,
			},
			{
				name: "provider type not found",
				resources: []*domain.Resource{{
					ID:           "1",
					ProviderType: "invalid_provider_type",
					ProviderURN:  "provider_urn",
				}},
				providers:     []*domain.Provider{testProvider},
				appeals:       []*domain.Appeal{{ResourceID: "1"}},
				expectedError: appeal.ErrProviderNotFound,
			},
			{
				name: "provider urn not found",
				resources: []*domain.Resource{{
					ID:           "1",
					ProviderType: "provider_type",
					ProviderURN:  "invalid_provider_urn",
				}},
				providers:     []*domain.Provider{testProvider},
				appeals:       []*domain.Appeal{{ResourceID: "1"}},
				expectedError: appeal.ErrProviderNotFound,
			},
			{
				name: "user still have active grant",
				resources: []*domain.Resource{{
					ID:           "1",
					Type:         "resource_type",
					ProviderType: testProvider.Type,
					ProviderURN:  testProvider.URN,
				}},
				activeGrants: []domain.Grant{{
					AccountID:  "test-user",
					ResourceID: "1",
					Role:       "test-role",
					Status:     domain.GrantStatusActive,
				}},
				policies: testPolicies,
				appeals: []*domain.Appeal{{
					CreatedBy:  "test-user",
					AccountID:  "test-user",
					ResourceID: "1",
					Role:       "test-role",
				}},
				providers:     []*domain.Provider{testProvider},
				expectedError: appeal.ErrAppealFoundActiveGrant,
			},
			{
				name: "invalid extension duration",
				resources: []*domain.Resource{{
					ID:           "1",
					Type:         "resource_type",
					ProviderType: testProvider.Type,
					ProviderURN:  testProvider.URN,
				}},
				activeGrants: []domain.Grant{{
					AccountID:  "test-user",
					ResourceID: "1",
					Role:       "test-role",
					Status:     domain.GrantStatusActive,
				}},
				appeals: []*domain.Appeal{{
					CreatedBy:  "test-user",
					AccountID:  "test-user",
					ResourceID: "1",
					Role:       "test-role",
				}},
				policies: testPolicies,
				providers: []*domain.Provider{{
					ID:   "1",
					Type: testProvider.Type,
					URN:  testProvider.URN,
					Config: &domain.ProviderConfig{
						Appeal: &domain.AppealConfig{
							AllowActiveAccessExtensionIn: "invalid",
						},
						Resources: testProvider.Config.Resources,
					},
				}},
				expectedError: appeal.ErrAppealInvalidExtensionDuration,
			},
			{
				name: "extension not eligible",
				resources: []*domain.Resource{{
					ID:           "1",
					Type:         "resource_type",
					ProviderType: testProvider.Type,
					ProviderURN:  testProvider.URN,
				}},
				activeGrants: []domain.Grant{{
					AccountID:      "test-user",
					ResourceID:     "1",
					Role:           "test-role",
					Status:         domain.GrantStatusActive,
					ExpirationDate: &expDate,
				}},
				appeals: []*domain.Appeal{{
					CreatedBy:  "test-user",
					AccountID:  "test-user",
					ResourceID: "1",
					Role:       "test-role",
				}},
				policies: testPolicies,
				providers: []*domain.Provider{{
					ID:   "1",
					Type: testProvider.Type,
					URN:  testProvider.URN,
					Config: &domain.ProviderConfig{
						Appeal: &domain.AppealConfig{
							AllowActiveAccessExtensionIn: "23h",
						},
						Resources: testProvider.Config.Resources,
					},
				}},
				expectedError: appeal.ErrGrantNotEligibleForExtension,
			},
			{
				name: "duration not found when the appeal config prevents permanent access",
				resources: []*domain.Resource{{
					ID:           "1",
					ProviderType: "provider_type",
					ProviderURN:  "provider_urn",
					Type:         "resource_type",
				}},
				policies:                      []*domain.Policy{{ID: "policy_id", Version: 1}},
				providers:                     []*domain.Provider{testProvider},
				callMockValidateAppeal:        true,
				expectedAppealValidationError: provider.ErrAppealValidationDurationNotSpecified,
				appeals: []*domain.Appeal{{
					ResourceID: "1",
				}},
				expectedError: provider.ErrAppealValidationDurationNotSpecified,
			},
			{
				name: "empty duration option",
				resources: []*domain.Resource{{
					ID:           "1",
					ProviderType: "provider_type",
					ProviderURN:  "provider_urn",
					Type:         "resource_type",
				}},
				policies:                      testPolicies,
				providers:                     []*domain.Provider{testProvider},
				callMockValidateAppeal:        true,
				expectedAppealValidationError: provider.ErrAppealValidationEmptyDuration,
				appeals: []*domain.Appeal{{
					ResourceID: "1",
					Options: &domain.AppealOptions{
						Duration: "",
					},
				}},
				expectedError: provider.ErrAppealValidationEmptyDuration,
			},
			{
				name: "invalid duration value",
				resources: []*domain.Resource{{
					ID:           "1",
					ProviderType: "provider_type",
					ProviderURN:  "provider_urn",
					Type:         "resource_type",
				}},
				policies:                      testPolicies,
				providers:                     []*domain.Provider{testProvider},
				callMockValidateAppeal:        true,
				expectedAppealValidationError: provider.ErrAppealValidationInvalidDurationValue,
				appeals: []*domain.Appeal{{
					ResourceID: "1",
					Options: &domain.AppealOptions{
						Duration: "invalid-duration",
					},
				}},
				expectedError: provider.ErrAppealValidationInvalidDurationValue,
			},
			{
				name: "invalid role",
				resources: []*domain.Resource{{
					ID:           "1",
					ProviderType: "provider_type",
					ProviderURN:  "provider_urn",
					Type:         "resource_type",
				}},
				policies:                      testPolicies,
				providers:                     []*domain.Provider{testProvider},
				callMockValidateAppeal:        true,
				expectedAppealValidationError: provider.ErrInvalidRole,
				appeals: []*domain.Appeal{{
					ResourceID: "1",
					Role:       "invalid_role",
					Options: &domain.AppealOptions{
						Duration: "24h",
					},
				}},
				expectedError: appeal.ErrInvalidRole,
			},
			{
				name: "resource type not found",
				resources: []*domain.Resource{{
					ID:           "1",
					ProviderType: "provider_type",
					ProviderURN:  "provider_urn",
					Type:         "invalid_resource_type",
				}},
				policies:      testPolicies,
				providers:     []*domain.Provider{testProvider},
				appeals:       []*domain.Appeal{{ResourceID: "1"}},
				expectedError: appeal.ErrInvalidResourceType,
			},
			{
				name: "policy id not found",
				resources: []*domain.Resource{{
					ID:           "1",
					ProviderType: "provider_type",
					ProviderURN:  "provider_urn",
					Type:         "resource_type",
				}},
				providers: []*domain.Provider{testProvider},
				appeals: []*domain.Appeal{{
					ResourceID: "1",
					Role:       "role_1",
					Options: &domain.AppealOptions{
						Duration: "24h",
					},
				}},
				expectedError: appeal.ErrPolicyNotFound,
			},
			{
				name: "policy version not found",
				resources: []*domain.Resource{{
					ID:           "1",
					ProviderType: "provider_type",
					ProviderURN:  "provider_urn",
					Type:         "resource_type",
				}},
				providers: []*domain.Provider{testProvider},
				policies: []*domain.Policy{{
					ID: "policy_id",
				}},
				appeals: []*domain.Appeal{{
					ResourceID: "1",
					Role:       "role_1",
					Options: &domain.AppealOptions{
						Duration: "24h",
					},
				}},
				expectedError: appeal.ErrPolicyNotFound,
			},
			{
				name: "appeal duration not found in policy appeal config",
				resources: []*domain.Resource{{
					ID:           "1",
					ProviderType: "provider_type",
					ProviderURN:  "provider_urn",
					Type:         "resource_type",
				}},
				providers: []*domain.Provider{testProvider},
				policies: []*domain.Policy{{
					ID:      "policy_id",
					Version: uint(1),
					AppealConfig: &domain.PolicyAppealConfig{
						DurationOptions: []domain.AppealDurationOption{
							{Name: "1 Day", Value: "24h"},
							{Name: "3 Days", Value: "72h"},
							{Name: "90 Days", Value: "2160h"},
						},
					},
				}},
				callMockValidateAppeal: true,
				callMockGetPermissions: true,
				appeals: []*domain.Appeal{{
					ResourceID:    "1",
					Role:          "role_1",
					PolicyID:      "policy_id",
					PolicyVersion: uint(1),
					Options: &domain.AppealOptions{
						Duration: "100h",
					},
				}},
				expectedError: appeal.ErrDurationNotAllowed,
			},
			{
				name: "should return error when both ExpirationDate and Duration are provided",
				resources: []*domain.Resource{{
					ID:           "1",
					ProviderType: "provider_type",
					ProviderURN:  "provider_urn",
					Type:         "resource_type",
				}},
				callMockValidateAppeal: true,
				callMockGetPermissions: true,
				providers:              []*domain.Provider{testProvider},
				policies: []*domain.Policy{{
					ID:      "policy_id",
					Version: uint(1),
					AppealConfig: &domain.PolicyAppealConfig{
						DurationOptions: []domain.AppealDurationOption{
							{Name: "1 Day", Value: "24h"},
						},
					},
				}},
				appeals: []*domain.Appeal{{
					ResourceID: "1",
					Role:       "role_1",
					Options: &domain.AppealOptions{
						ExpirationDate: func() *time.Time {
							t := time.Now().Add(24 * time.Hour)
							return &t
						}(),
						Duration: "24h",
					},
				}},
				expectedError: fmt.Errorf("cannot specify both expiration_date and duration, please provide only one"),
			},
			{
				name: "should return error when ExpirationDate is in the past",
				resources: []*domain.Resource{{
					ID:           "1",
					ProviderType: "provider_type",
					ProviderURN:  "provider_urn",
					Type:         "resource_type",
				}},
				callMockValidateAppeal: true,
				callMockGetPermissions: true,
				providers:              []*domain.Provider{testProvider},
				policies: []*domain.Policy{{
					ID:      "policy_id",
					Version: uint(1),
				}},
				appeals: []*domain.Appeal{{
					ResourceID: "1",
					Role:       "role_1",
					Options: &domain.AppealOptions{
						ExpirationDate: func() *time.Time {
							t := time.Now().Add(-24 * time.Hour)
							return &t
						}(),
					},
				}},
				expectedError: fmt.Errorf("expiration date must be in the future"),
			},
		}

		for _, tc := range testCases {
			s.Run(tc.name, func() {
				h := newServiceTestHelper()
				h.mockResourceService.EXPECT().
					Find(mock.Anything, mock.Anything).
					Return(tc.resources, nil).Once()
				h.mockProviderService.EXPECT().
					Find(mock.Anything, mock.Anything).
					Return(tc.providers, nil).Once()
				h.mockPolicyService.EXPECT().
					Find(mock.Anything, mock.Anything).
					Return(tc.policies, nil).Once()
				// getPoliciesMap now loads only the latest version per policy id, so a
				// pinned non-latest version (or a missing id) falls back to GetOne. The
				// negative "policy (id|version) not found" cases exercise that fallback.
				h.mockPolicyService.EXPECT().
					GetOne(mock.Anything, mock.Anything, mock.Anything).
					Return(nil, policy.ErrPolicyNotFound).Maybe()
				h.mockRepository.EXPECT().
					Find(h.ctxMatcher, mock.Anything).
					Return(tc.existingAppeals, nil).Once()
				h.mockGrantService.EXPECT().
					List(h.ctxMatcher, mock.AnythingOfType("domain.ListGrantsFilter")).
					Return(tc.activeGrants, nil)
				if tc.callMockValidateAppeal {
					h.mockProviderService.EXPECT().
						ValidateAppeal(mock.Anything, mock.Anything, mock.Anything, mock.Anything).
						Return(tc.expectedAppealValidationError).Once()
				}
				if tc.callMockGetPermissions {
					h.mockProviderService.EXPECT().
						GetPermissions(mock.Anything, mock.Anything, mock.Anything, mock.Anything).
						Return([]interface{}{}, nil).Once()
				}

				actualError := h.service.Create(context.Background(), tc.appeals)

				s.Contains(actualError.Error(), tc.expectedError.Error())
			})
		}
	})

	s.Run("should return error if got error from repository on bulk upsert", func() {
		h := newServiceTestHelper()
		defer h.assertExpectations(s.T())
		expectedResources := []*domain.Resource{}
		expectedProviders := []*domain.Provider{}
		expectedPolicies := []*domain.Policy{}
		expectedPendingAppeals := []*domain.Appeal{}
		h.mockResourceService.EXPECT().
			Find(mock.Anything, mock.Anything).
			Return(expectedResources, nil).Once()
		h.mockProviderService.EXPECT().
			Find(mock.Anything, mock.Anything).
			Return(expectedProviders, nil).Once()
		h.mockPolicyService.EXPECT().
			Find(mock.Anything, mock.Anything).
			Return(expectedPolicies, nil).Once()
		h.mockRepository.EXPECT().
			Find(h.ctxMatcher, mock.Anything).
			Return(expectedPendingAppeals, nil).Once()
		h.mockRepository.EXPECT().
			BulkUpsert(h.ctxMatcher, mock.Anything).
			Return(assert.AnError).Once()

		actualError := h.service.Create(context.Background(), []*domain.Appeal{})

		s.ErrorIs(actualError, assert.AnError)
	})

	s.Run("should return appeals on success", func() {
		h := newServiceTestHelper()
		resources := []*domain.Resource{
			{
				ID:           "1",
				Type:         "resource_type_1",
				ProviderType: "provider_type",
				ProviderURN:  "provider1",
				Details: map[string]interface{}{
					"owner": []string{"resource.owner@email.com"},
				},
			},
			{
				ID:           "2",
				Type:         "resource_type_2",
				ProviderType: "provider_type",
				ProviderURN:  "provider1",
				Details: map[string]interface{}{
					"owner": []string{"resource.owner@email.com"},
				},
			},
		}
		providers := []*domain.Provider{
			{
				ID:   "1",
				Type: "provider_type",
				URN:  "provider1",
				Config: &domain.ProviderConfig{
					Appeal: &domain.AppealConfig{
						AllowPermanentAccess:         true,
						AllowActiveAccessExtensionIn: "24h",
					},
					Resources: []*domain.ResourceConfig{
						{
							Type: "resource_type_1",
							Policy: &domain.PolicyConfig{
								ID:      "policy_1",
								Version: 1,
							},
							Roles: []*domain.Role{
								{
									ID:          "role_id",
									Permissions: []interface{}{"test-permission-1"},
								},
							},
						},
						{
							Type: "resource_type_2",
							Policy: &domain.PolicyConfig{
								ID:      "policy_2",
								Version: 1,
							},
							Roles: []*domain.Role{
								{
									ID:          "role_id",
									Permissions: []interface{}{"test-permission-1"},
								},
							},
						},
					},
				},
			},
		}
		expDate := timeNow.Add(23 * time.Hour)
		expectedExistingAppeals := []*domain.Appeal{}
		expectedActiveGrants := []domain.Grant{
			{
				ID:         "99",
				AccountID:  accountID,
				ResourceID: "2",
				Resource: &domain.Resource{
					ID:  "2",
					URN: "urn",
				},
				Role:           "role_id",
				Status:         domain.GrantStatusActive,
				ExpirationDate: &expDate,
			},
		}
		policies := []*domain.Policy{
			{
				ID:      "policy_1",
				Version: 1,
				Steps: []*domain.Step{
					{
						Name:     "step_1",
						Strategy: "manual",
						Approvers: []string{
							"$appeal.resource.details.owner",
						},
					},
					{
						Name:     "step_2",
						Strategy: "manual",
						Approvers: []string{
							"$appeal.creator.managers",
							"$appeal.creator.managers", // test duplicate approvers
						},
					},
				},
				IAM: &domain.IAMConfig{
					Provider: "http",
					Config: map[string]interface{}{
						"url": "http://localhost",
					},
					Schema: map[string]string{
						"managers": `managers`,
						"name":     "name",
						"role":     `$response.roles[0].name`,
						"roles":    `map($response.roles, {#.name})`,
					},
				},
				AppealConfig: &domain.PolicyAppealConfig{AllowOnBehalf: true},
			},
			{
				ID:      "policy_2",
				Version: 1,
				Steps: []*domain.Step{
					{
						Name:     "step_1",
						Strategy: "manual",
						Approvers: []string{
							"$appeal.resource.details.owner",
						},
					},
					{
						Name:     "step_2",
						Strategy: "manual",
						Approvers: []string{
							`$appeal.creator != nil ? $appeal.creator.managers : "approver@example.com"`,
						},
					},
				},
				IAM: &domain.IAMConfig{
					Provider: "http",
					Config: map[string]interface{}{
						"url": "http://localhost",
					},
					Schema: map[string]string{
						"managers": `managers`,
						"name":     "name",
						"role":     `$response.roles[0].name`,
						"roles":    `map($response.roles, {#.name})`,
					},
				},
				AppealConfig: &domain.PolicyAppealConfig{
					AllowOnBehalf:              true,
					AllowCreatorDetailsFailure: true,
				},
			},
		}
		expectedCreatorUser := map[string]interface{}{
			"managers": []interface{}{"user.approver@email.com"},
			"name":     "test-name",
			"role":     "test-role-1",
			"roles":    []interface{}{"test-role-1", "test-role-2"},
		}
		expectedAppealsInsertionParam := []*domain.Appeal{
			{
				ResourceID:    resources[0].ID,
				Resource:      resources[0],
				PolicyID:      "policy_1",
				PolicyVersion: 1,
				Status:        domain.AppealStatusPending,
				AccountID:     accountID,
				AccountType:   domain.DefaultAppealAccountType,
				CreatedBy:     accountID,
				Creator:       expectedCreatorUser,
				Role:          "role_id",
				Permissions:   []string{"test-permission-1"},
				Approvals: []*domain.Approval{
					{
						Name:          "step_1",
						Index:         0,
						Status:        domain.ApprovalStatusPending,
						PolicyID:      "policy_1",
						PolicyVersion: 1,
						Approvers:     []string{"resource.owner@email.com"},
					},
					{
						Name:          "step_2",
						Index:         1,
						Status:        domain.ApprovalStatusBlocked,
						PolicyID:      "policy_1",
						PolicyVersion: 1,
						Approvers:     []string{"user.approver@email.com"},
					},
				},
				Description: "The answer is 42",
			},
			{
				ResourceID:    resources[1].ID,
				Resource:      resources[1],
				PolicyID:      "policy_2",
				PolicyVersion: 1,
				Status:        domain.AppealStatusPending,
				AccountID:     "addOnBehalfApprovedNotification-user",
				AccountType:   domain.DefaultAppealAccountType,
				CreatedBy:     accountID,
				Creator:       nil,
				Role:          "role_id",
				Permissions:   []string{"test-permission-1"},
				Approvals: []*domain.Approval{
					{
						Name:          "step_1",
						Index:         0,
						Status:        domain.ApprovalStatusPending,
						PolicyID:      "policy_2",
						PolicyVersion: 1,
						Approvers:     []string{"resource.owner@email.com"},
					},
					{
						Name:          "step_2",
						Index:         1,
						Status:        domain.ApprovalStatusBlocked,
						PolicyID:      "policy_2",
						PolicyVersion: 1,
						Approvers:     []string{"approver@example.com"},
					},
				},
				Description: "The answer is 42",
			},
		}
		expectedResult := []*domain.Appeal{
			{
				ID:            "1",
				ResourceID:    "1",
				Resource:      resources[0],
				PolicyID:      "policy_1",
				PolicyVersion: 1,
				Status:        domain.AppealStatusPending,
				AccountID:     accountID,
				AccountType:   domain.DefaultAppealAccountType,
				CreatedBy:     accountID,
				Creator:       expectedCreatorUser,
				Role:          "role_id",
				Permissions:   []string{"test-permission-1"},
				Approvals: []*domain.Approval{
					{
						ID:            "1",
						Name:          "step_1",
						Index:         0,
						Status:        domain.ApprovalStatusPending,
						PolicyID:      "policy_1",
						PolicyVersion: 1,
						Approvers:     []string{"resource.owner@email.com"},
					},
					{
						ID:            "2",
						Name:          "step_2",
						Index:         1,
						Status:        domain.ApprovalStatusBlocked,
						PolicyID:      "policy_1",
						PolicyVersion: 1,
						Approvers:     []string{"user.approver@email.com"},
					},
				},
				Description: "The answer is 42",
			},
			{
				ID:            "2",
				ResourceID:    "2",
				Resource:      resources[1],
				PolicyID:      "policy_2",
				PolicyVersion: 1,
				Status:        domain.AppealStatusPending,
				AccountID:     "addOnBehalfApprovedNotification-user",
				AccountType:   domain.DefaultAppealAccountType,
				CreatedBy:     accountID,
				Creator:       nil,
				Role:          "role_id",
				Permissions:   []string{"test-permission-1"},
				Approvals: []*domain.Approval{
					{
						ID:            "1",
						Name:          "step_1",
						Index:         0,
						Status:        domain.ApprovalStatusPending,
						PolicyID:      "policy_2",
						PolicyVersion: 1,
						Approvers:     []string{"resource.owner@email.com"},
					},
					{
						ID:            "2",
						Name:          "step_2",
						Index:         1,
						Status:        domain.ApprovalStatusBlocked,
						PolicyID:      "policy_2",
						PolicyVersion: 1,
						Approvers:     []string{"approver@example.com"},
					},
				},
				Description: "The answer is 42",
			},
		}

		appeals := []*domain.Appeal{
			{
				CreatedBy:  accountID,
				AccountID:  accountID,
				ResourceID: "1",
				Resource: &domain.Resource{
					ID:  "1",
					URN: "urn",
				},
				Role:        "role_id",
				Description: "The answer is 42",
			},
			{
				CreatedBy:  accountID,
				AccountID:  "addOnBehalfApprovedNotification-user",
				ResourceID: "2",
				Resource: &domain.Resource{
					ID:  "2",
					URN: "urn",
				},
				Role:        "role_id",
				Description: "The answer is 42",
			},
		}

		expectedResourceFilters := domain.ListResourcesFilter{IDs: []string{resources[0].ID, resources[1].ID}}
		h.mockResourceService.EXPECT().
			Find(mock.Anything, expectedResourceFilters).Return(resources, nil).Once()
		h.mockProviderService.EXPECT().
			Find(mock.Anything, mock.Anything).Return(providers, nil).Once()
		h.mockPolicyService.EXPECT().
			Find(mock.Anything, mock.Anything).Return(policies, nil).Once()
		expectedExistingAppealsFilters := &domain.ListAppealsFilter{
			Statuses:   []string{domain.AppealStatusPending},
			AccountIDs: []string{"test@email.com", "addOnBehalfApprovedNotification-user"},
		}
		h.mockRepository.EXPECT().
			Find(h.ctxMatcher, expectedExistingAppealsFilters).
			Return(expectedExistingAppeals, nil).Once()
		for _, a := range appeals {
			h.mockGrantService.EXPECT().
				List(h.ctxMatcher, domain.ListGrantsFilter{
					Statuses:    []string{string(domain.GrantStatusActive)},
					AccountIDs:  []string{a.AccountID},
					ResourceIDs: []string{a.ResourceID},
					Roles:       []string{a.Role},
					OrderBy:     []string{"updated_at:desc"},
				}).
				Return(expectedActiveGrants, nil).Once()
		}
		h.mockProviderService.EXPECT().
			ValidateAppeal(mock.Anything, mock.Anything, mock.Anything, mock.Anything).Return(nil)
		h.mockProviderService.EXPECT().
			GetPermissions(mock.Anything, mock.Anything, mock.AnythingOfType("string"), "role_id").
			Return([]interface{}{"test-permission-1"}, nil)
		h.mockIAMManager.EXPECT().
			ParseConfig(mock.Anything).Return(nil, nil)
		h.mockIAMManager.EXPECT().
			GetClient(mock.Anything).Return(h.mockIAMClient, nil)
		expectedCreatorResponse := map[string]interface{}{
			"managers": []interface{}{"user.approver@email.com"},
			"name":     "test-name",
			"roles": []map[string]interface{}{
				{"name": "test-role-1"},
				{"name": "test-role-2"},
			},
		}
		h.mockIAMClient.EXPECT().
			GetUser(accountID).Return(expectedCreatorResponse, nil).Once()
		h.mockIAMClient.EXPECT().
			GetUser(accountID).Return(nil, errors.New("404 not found")).Once()
		h.mockRepository.EXPECT().
			BulkUpsert(h.ctxMatcher, expectedAppealsInsertionParam).
			Return(nil).
			Run(func(_a0 context.Context, appeals []*domain.Appeal) {
				for i, a := range appeals {
					a.ID = expectedResult[i].ID
					for j, approval := range a.Approvals {
						approval.ID = expectedResult[i].Approvals[j].ID
					}
				}
			}).
			Once()
		h.mockNotifier.EXPECT().
			Notify(h.ctxMatcher, mock.Anything).Return(nil).Once()
		h.mockAuditLogger.EXPECT().
			Log(h.ctxMatcher, appeal.AuditKeyBulkInsert, mock.Anything).Return(nil).Once()

		actualError := h.service.Create(context.Background(), appeals)
		time.Sleep(time.Millisecond)

		s.Nil(actualError)
		s.Equal(expectedResult, appeals)

		time.Sleep(time.Millisecond)
		h.assertExpectations(s.T())
	})

	s.Run("should return appeals on success with latest policy", func() {
		h := newServiceTestHelper()
		expDate := timeNow.Add(23 * time.Hour)

		resources := []*domain.Resource{
			{
				ID:           "1",
				Type:         "resource_type_1",
				ProviderType: "provider_type",
				ProviderURN:  "provider1",
				Details: map[string]interface{}{
					"owner": []string{"resource.owner@email.com"},
				},
			},
			{
				ID:           "2",
				Type:         "resource_type_2",
				ProviderType: "provider_type",
				ProviderURN:  "provider1",
				Details: map[string]interface{}{
					"owner": []string{"resource.owner@email.com"},
				},
			},
		}
		providers := []*domain.Provider{
			{
				ID:   "1",
				Type: "provider_type",
				URN:  "provider1",
				Config: &domain.ProviderConfig{
					Appeal: &domain.AppealConfig{
						AllowPermanentAccess:         true,
						AllowActiveAccessExtensionIn: "24h",
					},
					Resources: []*domain.ResourceConfig{
						{
							Type: "resource_type_1",
							Policy: &domain.PolicyConfig{ // specify policy with version
								ID:      "policy_1",
								Version: 1,
							},
							Roles: []*domain.Role{
								{
									ID:          "role_id",
									Permissions: []interface{}{"test-permission-1"},
								},
							},
						},
						{
							Type: "resource_type_2",
							Policy: &domain.PolicyConfig{ // specify policy without version (always use latest)
								ID: "policy_2",
							},
							Roles: []*domain.Role{
								{
									ID:          "role_id",
									Permissions: []interface{}{"test-permission-1"},
								},
							},
						},
					},
				},
			},
		}
		policies := []*domain.Policy{
			{
				ID:      "policy_1",
				Version: 1,
				Steps: []*domain.Step{
					{
						Name:     "step_1",
						Strategy: "manual",
						Approvers: []string{
							"$appeal.resource.details.owner",
						},
					},
					{
						Name:     "step_2",
						Strategy: "manual",
						Approvers: []string{
							`$appeal.creator != nil ? $appeal.creator.managers : "approver@example.com"`,
						},
					},
				},
				IAM: &domain.IAMConfig{
					Provider: "http",
					Config: map[string]interface{}{
						"url": "http://localhost",
					},
					Schema: map[string]string{
						"managers": `managers`,
						"name":     "name",
						"role":     `$response.roles[0].name`,
						"roles":    `map($response.roles, {#.name})`,
					},
				},
				AppealConfig: &domain.PolicyAppealConfig{
					AllowOnBehalf:              true,
					AllowCreatorDetailsFailure: true,
				},
			},
			{
				ID:      "policy_1",
				Version: 2,
				Steps: []*domain.Step{
					{
						Name:     "step_1",
						Strategy: "manual",
						Approvers: []string{
							"$appeal.resource.details.owner",
						},
					},
					{
						Name:     "step_2",
						Strategy: "manual",
						Approvers: []string{
							`$appeal.creator != nil ? $appeal.creator.managers : "approver@example.com"`,
						},
					},
				},
				IAM: &domain.IAMConfig{
					Provider: "http",
					Config: map[string]interface{}{
						"url": "http://localhost",
					},
					Schema: map[string]string{
						"managers": `managers`,
						"name":     "name",
						"role":     `$response.roles[0].name`,
						"roles":    `map($response.roles, {#.name})`,
					},
				},
				AppealConfig: &domain.PolicyAppealConfig{
					AllowOnBehalf:              true,
					AllowCreatorDetailsFailure: true,
				},
			},
			{
				ID:      "policy_2",
				Version: 1,
				Steps: []*domain.Step{
					{
						Name:     "step_1",
						Strategy: "manual",
						Approvers: []string{
							"$appeal.resource.details.owner",
						},
					},
					{
						Name:     "step_2",
						Strategy: "manual",
						Approvers: []string{
							"$appeal.creator.managers",
						},
					},
				},
				IAM: &domain.IAMConfig{
					Provider: "http",
					Config: map[string]interface{}{
						"url": "http://localhost",
					},
					Schema: map[string]string{
						"managers": `managers`,
						"name":     "name",
						"role":     `$response.roles[0].name`,
						"roles":    `map($response.roles, {#.name})`,
					},
				},
				AppealConfig: &domain.PolicyAppealConfig{
					AllowOnBehalf: true,
				},
			}, {
				ID:      "policy_2",
				Version: 20,
				Steps: []*domain.Step{
					{
						Name:     "step_1",
						Strategy: "manual",
						Approvers: []string{
							"$appeal.resource.details.owner",
						},
					},
					{
						Name:     "step_2",
						Strategy: "manual",
						Approvers: []string{
							"$appeal.creator.managers",
						},
					},
				},
				IAM: &domain.IAMConfig{
					Provider: "http",
					Config: map[string]interface{}{
						"url": "http://localhost",
					},
					Schema: map[string]string{
						"managers": `managers`,
						"name":     "name",
						"role":     `$response.roles[0].name`,
						"roles":    `map($response.roles, {#.name})`,
					},
				},
				AppealConfig: &domain.PolicyAppealConfig{
					AllowOnBehalf: true,
				},
			},
		}

		expectedCreatorUser := map[string]interface{}{
			"managers": []interface{}{"user.approver@email.com"},
			"name":     "test-name",
			"role":     "test-role-1",
			"roles":    []interface{}{"test-role-1", "test-role-2"},
		}
		expectedAppealsInsertionParam := []*domain.Appeal{
			{
				ResourceID:    resources[0].ID,
				Resource:      resources[0],
				PolicyID:      "policy_1",
				PolicyVersion: 1,
				Status:        domain.AppealStatusPending,
				AccountID:     "addOnBehalfApprovedNotification-user",
				AccountType:   domain.DefaultAppealAccountType,
				CreatedBy:     accountID,
				Creator:       nil,
				Role:          "role_id",
				Permissions:   []string{"test-permission-1"},
				Approvals: []*domain.Approval{
					{
						Name:          "step_1",
						Index:         0,
						Status:        domain.ApprovalStatusPending,
						PolicyID:      "policy_1",
						PolicyVersion: 1,
						Approvers:     []string{"resource.owner@email.com"},
					},
					{
						Name:          "step_2",
						Index:         1,
						Status:        domain.ApprovalStatusBlocked,
						PolicyID:      "policy_1",
						PolicyVersion: 1,
						Approvers:     []string{"approver@example.com"},
					},
				},
				Description: "The answer is 42",
			},
			{
				ResourceID:    resources[1].ID,
				Resource:      resources[1],
				PolicyID:      "policy_2",
				PolicyVersion: 20,
				Status:        domain.AppealStatusPending,
				AccountID:     accountID,
				AccountType:   domain.DefaultAppealAccountType,
				CreatedBy:     accountID,
				Creator:       expectedCreatorUser,
				Role:          "role_id",
				Permissions:   []string{"test-permission-1"},
				Approvals: []*domain.Approval{
					{
						Name:          "step_1",
						Index:         0,
						Status:        domain.ApprovalStatusPending,
						PolicyID:      "policy_2",
						PolicyVersion: 20,
						Approvers:     []string{"resource.owner@email.com"},
					},
					{
						Name:          "step_2",
						Index:         1,
						Status:        domain.ApprovalStatusBlocked,
						PolicyID:      "policy_2",
						PolicyVersion: 20,
						Approvers:     []string{"user.approver@email.com"},
					},
				},
				Description: "The answer is 42",
			},
		}
		expectedExistingAppeals := []*domain.Appeal{}
		expectedActiveGrants := []domain.Grant{
			{
				ID:         "99",
				AccountID:  accountID,
				ResourceID: "1",
				Resource: &domain.Resource{
					ID:  "1",
					URN: "urn",
				},
				Role:           "role_id",
				Status:         domain.GrantStatusActive,
				ExpirationDate: &expDate,
			},
		}
		expectedResult := []*domain.Appeal{
			{
				ID:            "1",
				ResourceID:    "1",
				Resource:      resources[0],
				PolicyID:      "policy_1",
				PolicyVersion: 1,
				Status:        domain.AppealStatusPending,
				AccountID:     "addOnBehalfApprovedNotification-user",
				AccountType:   domain.DefaultAppealAccountType,
				CreatedBy:     accountID,
				Creator:       nil,
				Role:          "role_id",
				Permissions:   []string{"test-permission-1"},
				Approvals: []*domain.Approval{
					{
						ID:            "1",
						Name:          "step_1",
						Index:         0,
						Status:        domain.ApprovalStatusPending,
						PolicyID:      "policy_1",
						PolicyVersion: 1,
						Approvers:     []string{"resource.owner@email.com"},
					},
					{
						ID:            "2",
						Name:          "step_2",
						Index:         1,
						Status:        domain.ApprovalStatusBlocked,
						PolicyID:      "policy_1",
						PolicyVersion: 1,
						Approvers:     []string{"approver@example.com"},
					},
				},
				Description: "The answer is 42",
			},
			{
				ID:            "2",
				ResourceID:    "2",
				Resource:      resources[1],
				PolicyID:      "policy_2",
				PolicyVersion: 20, // result expected to be created with the latest policy
				Status:        domain.AppealStatusPending,
				AccountID:     accountID,
				AccountType:   domain.DefaultAppealAccountType,
				CreatedBy:     accountID,
				Creator:       expectedCreatorUser,
				Role:          "role_id",
				Permissions:   []string{"test-permission-1"},
				Approvals: []*domain.Approval{
					{
						ID:            "1",
						Name:          "step_1",
						Index:         0,
						Status:        domain.ApprovalStatusPending,
						PolicyID:      "policy_2",
						PolicyVersion: 20,
						Approvers:     []string{"resource.owner@email.com"},
					},
					{
						ID:            "2",
						Name:          "step_2",
						Index:         1,
						Status:        domain.ApprovalStatusBlocked,
						PolicyID:      "policy_2",
						PolicyVersion: 20,
						Approvers:     []string{"user.approver@email.com"},
					},
				},
				Description: "The answer is 42",
			},
		}
		expectedResourceFilters := domain.ListResourcesFilter{IDs: []string{resources[0].ID, resources[1].ID}}
		expectedExistingAppealsFilters := &domain.ListAppealsFilter{
			Statuses:   []string{domain.AppealStatusPending},
			AccountIDs: []string{"addOnBehalfApprovedNotification-user", "test@email.com"},
		}

		appeals := []*domain.Appeal{
			{
				CreatedBy:  accountID,
				AccountID:  "addOnBehalfApprovedNotification-user",
				ResourceID: "1",
				Resource: &domain.Resource{
					ID:  "1",
					URN: "urn",
				},
				Role:        "role_id",
				Description: "The answer is 42",
			},
			{
				CreatedBy:  accountID,
				AccountID:  accountID,
				ResourceID: "2",
				Resource: &domain.Resource{
					ID:  "2",
					URN: "urn",
				},
				Role:        "role_id",
				Description: "The answer is 42",
			},
		}

		h.mockResourceService.EXPECT().
			Find(mock.Anything, expectedResourceFilters).Return(resources, nil).Once()
		h.mockProviderService.EXPECT().
			Find(mock.Anything, mock.Anything).Return(providers, nil).Once()
		h.mockPolicyService.EXPECT().
			Find(mock.Anything, mock.Anything).Return(policies, nil).Once()
		h.mockRepository.EXPECT().
			Find(h.ctxMatcher, expectedExistingAppealsFilters).
			Return(expectedExistingAppeals, nil).Once()
		for _, a := range appeals {
			h.mockGrantService.EXPECT().
				List(h.ctxMatcher, domain.ListGrantsFilter{
					Statuses:    []string{string(domain.GrantStatusActive)},
					AccountIDs:  []string{a.AccountID},
					ResourceIDs: []string{a.ResourceID},
					Roles:       []string{a.Role},
					OrderBy:     []string{"updated_at:desc"},
				}).
				Return(expectedActiveGrants, nil).Once()
		}
		h.mockProviderService.EXPECT().
			ValidateAppeal(mock.Anything, mock.Anything, mock.Anything, mock.Anything).Return(nil)
		h.mockProviderService.EXPECT().
			GetPermissions(mock.Anything, mock.Anything, mock.AnythingOfType("string"), "role_id").
			Return([]interface{}{"test-permission-1"}, nil)
		h.mockIAMManager.EXPECT().
			ParseConfig(mock.Anything).Return(nil, nil)
		h.mockIAMManager.EXPECT().
			GetClient(mock.Anything).Return(h.mockIAMClient, nil)
		expectedCreatorResponse := map[string]interface{}{
			"managers": []interface{}{"user.approver@email.com"},
			"name":     "test-name",
			"roles": []map[string]interface{}{
				{"name": "test-role-1"},
				{"name": "test-role-2"},
			},
		}
		h.mockIAMClient.EXPECT().
			GetUser(accountID).Return(nil, errors.New("404 not found")).Once()
		h.mockIAMClient.EXPECT().
			GetUser(accountID).Return(expectedCreatorResponse, nil).Once()
		h.mockRepository.EXPECT().
			BulkUpsert(h.ctxMatcher, expectedAppealsInsertionParam).
			Return(nil).
			Run(func(_a0 context.Context, appeals []*domain.Appeal) {
				for i, a := range appeals {
					a.ID = expectedResult[i].ID
					for j, approval := range a.Approvals {
						approval.ID = expectedResult[i].Approvals[j].ID
					}
				}
			}).
			Once()
		h.mockNotifier.EXPECT().
			Notify(h.ctxMatcher, mock.Anything).Return(nil).Once()
		h.mockAuditLogger.EXPECT().
			Log(h.ctxMatcher, appeal.AuditKeyBulkInsert, mock.Anything).
			Return(nil).Once()

		actualError := h.service.Create(context.Background(), appeals)

		s.Nil(actualError)
		s.Equal(expectedResult, appeals)

		time.Sleep(time.Millisecond)
		h.assertExpectations(s.T())
	})

	s.Run("should return appeals on success with latest dynamic policy", func() {
		h := newServiceTestHelper()
		expDate := timeNow.Add(23 * time.Hour)

		resources := []*domain.Resource{
			{
				ID:           "7b98c66e-a33b-11ef-b864-0242ac120002",
				Type:         "dataset",
				ProviderType: "bigquery",
				ProviderURN:  "provider-bigquery",
				Details: map[string]interface{}{
					"owner": []string{"resource.owner@email.com"},
				},
			},
			{
				ID:           "81a92c88-a33b-11ef-b864-0242ac120002",
				Type:         "table",
				ProviderType: "bigquery",
				ProviderURN:  "provider-bigquery",
				Details: map[string]interface{}{
					"owner": []string{"resource.owner@email.com"},
				},
			},
		}
		providers := []*domain.Provider{
			{
				ID:   "f51f319c-a33d-11ef-b864-0242ac120002",
				Type: "bigquery",
				URN:  "provider-bigquery",
				Config: &domain.ProviderConfig{
					Appeal: &domain.AppealConfig{
						AllowPermanentAccess:         true,
						AllowActiveAccessExtensionIn: "24h",
					},
					Resources: []*domain.ResourceConfig{
						{
							Type: "dataset",
							Policy: &domain.PolicyConfig{
								ID:      "policy_dataset",
								Version: 1,
							},
							Roles: []*domain.Role{
								{
									ID:          "f51f33ea-a33d-11ef-b864-0242ac120002",
									Permissions: []interface{}{"test-permission-1"},
								},
							},
						},
						{
							Type: "table",
							Policy: &domain.PolicyConfig{ // specify policy without version (always use latest)
								ID: "policy_table",
							},
							Roles: []*domain.Role{
								{
									ID:          "f51f33ea-a33d-11ef-b864-0242ac120002",
									Permissions: []interface{}{"test-permission-1"},
								},
							},
						},
					},
					Policies: []*domain.ProviderPolicy{
						{
							When:   "$appeal.resource.type == 'dataset'",
							Policy: "policy_dataset@latest",
						},
						{
							When:   "$appeal.resource.type == 'dataset2'",
							Policy: "policy_dataset@2",
						},
					},
				},
			},
		}
		policies := []*domain.Policy{
			{
				ID:      "policy_dataset",
				Version: 1,
				Steps: []*domain.Step{
					{
						Name:     "step_1",
						Strategy: "manual",
						Approvers: []string{
							"$appeal.resource.details.owner",
						},
					},
					{
						Name:     "step_2",
						Strategy: "manual",
						Approvers: []string{
							`$appeal.creator != nil ? $appeal.creator.managers : "approver@example.com"`,
						},
					},
				},
				IAM: &domain.IAMConfig{
					Provider: "http",
					Config: map[string]interface{}{
						"url": "http://localhost",
					},
					Schema: map[string]string{
						"managers": `managers`,
						"name":     "name",
						"role":     `$response.roles[0].name`,
						"roles":    `map($response.roles, {#.name})`,
					},
				},
				AppealConfig: &domain.PolicyAppealConfig{
					AllowOnBehalf:              true,
					AllowCreatorDetailsFailure: true,
				},
			},
			{
				ID:      "policy_table",
				Version: 2,
				Steps: []*domain.Step{
					{
						Name:     "step_1",
						Strategy: "manual",
						Approvers: []string{
							"$appeal.resource.details.owner",
						},
					},
					{
						Name:     "step_2",
						Strategy: "manual",
						Approvers: []string{
							"$appeal.creator.managers",
						},
					},
				},
				IAM: &domain.IAMConfig{
					Provider: "http",
					Config: map[string]interface{}{
						"url": "http://localhost",
					},
					Schema: map[string]string{
						"managers": `managers`,
						"name":     "name",
						"role":     `$response.roles[0].name`,
						"roles":    `map($response.roles, {#.name})`,
					},
				},
				AppealConfig: &domain.PolicyAppealConfig{
					AllowOnBehalf: true,
				},
			},
			{
				ID:      "policy_table",
				Version: 20,
				Steps: []*domain.Step{
					{
						Name:     "step_1",
						Strategy: "manual",
						Approvers: []string{
							"$appeal.resource.details.owner",
						},
					},
					{
						Name:     "step_2",
						Strategy: "manual",
						Approvers: []string{
							"$appeal.creator.managers",
						},
					},
				},
				IAM: &domain.IAMConfig{
					Provider: "http",
					Config: map[string]interface{}{
						"url": "http://localhost",
					},
					Schema: map[string]string{
						"managers": `managers`,
						"name":     "name",
						"role":     `$response.roles[0].name`,
						"roles":    `map($response.roles, {#.name})`,
					},
				},
				AppealConfig: &domain.PolicyAppealConfig{
					AllowOnBehalf: true,
				},
			},
		}

		expectedCreatorUser := map[string]interface{}{
			"managers": []interface{}{"user.approver@email.com"},
			"name":     "test-name",
			"role":     "test-role-1",
			"roles":    []interface{}{"test-role-1", "test-role-2"},
		}
		expectedAppealsInsertionParam := []*domain.Appeal{
			{
				ResourceID:    resources[0].ID,
				Resource:      resources[0],
				PolicyID:      "policy_dataset",
				PolicyVersion: 1,
				Status:        domain.AppealStatusPending,
				AccountID:     "addOnBehalfApprovedNotification-user",
				AccountType:   domain.DefaultAppealAccountType,
				CreatedBy:     accountID,
				Creator:       nil,
				Role:          "role_id",
				Permissions:   []string{"test-permission-1"},
				Approvals: []*domain.Approval{
					{
						Name:          "step_1",
						Index:         0,
						Status:        domain.ApprovalStatusPending,
						PolicyID:      "policy_dataset",
						PolicyVersion: 1,
						Approvers:     []string{"resource.owner@email.com"},
					},
					{
						Name:          "step_2",
						Index:         1,
						Status:        domain.ApprovalStatusBlocked,
						PolicyID:      "policy_dataset",
						PolicyVersion: 1,
						Approvers:     []string{"approver@example.com"},
					},
				},
				Description: "The answer is 42",
			},
			{
				ResourceID:    resources[1].ID,
				Resource:      resources[1],
				PolicyID:      "policy_table",
				PolicyVersion: 20,
				Status:        domain.AppealStatusPending,
				AccountID:     accountID,
				AccountType:   domain.DefaultAppealAccountType,
				CreatedBy:     accountID,
				Creator:       expectedCreatorUser,
				Role:          "role_id",
				Permissions:   []string{"test-permission-1"},
				Approvals: []*domain.Approval{
					{
						Name:          "step_1",
						Index:         0,
						Status:        domain.ApprovalStatusPending,
						PolicyID:      "policy_table",
						PolicyVersion: 20,
						Approvers:     []string{"resource.owner@email.com"},
					},
					{
						Name:          "step_2",
						Index:         1,
						Status:        domain.ApprovalStatusBlocked,
						PolicyID:      "policy_table",
						PolicyVersion: 20,
						Approvers:     []string{"user.approver@email.com"},
					},
				},
				Description: "The answer is 42",
			},
		}
		expectedExistingAppeals := []*domain.Appeal{}
		expectedActiveGrants := []domain.Grant{
			{
				ID:         "99",
				AccountID:  accountID,
				ResourceID: resources[0].ID,
				Resource: &domain.Resource{
					ID:  resources[0].ID,
					URN: resources[0].URN,
				},
				Role:           "role_id",
				Status:         domain.GrantStatusActive,
				ExpirationDate: &expDate,
			},
		}
		expectedResult := []*domain.Appeal{
			{
				ID:            "1",
				ResourceID:    resources[0].ID,
				Resource:      resources[0],
				PolicyID:      "policy_dataset",
				PolicyVersion: 1,
				Status:        domain.AppealStatusPending,
				AccountID:     "addOnBehalfApprovedNotification-user",
				AccountType:   domain.DefaultAppealAccountType,
				CreatedBy:     accountID,
				Creator:       nil,
				Role:          "role_id",
				Permissions:   []string{"test-permission-1"},
				Approvals: []*domain.Approval{
					{
						ID:            "1",
						Name:          "step_1",
						Index:         0,
						Status:        domain.ApprovalStatusPending,
						PolicyID:      "policy_dataset",
						PolicyVersion: 1,
						Approvers:     []string{"resource.owner@email.com"},
					},
					{
						ID:            "2",
						Name:          "step_2",
						Index:         1,
						Status:        domain.ApprovalStatusBlocked,
						PolicyID:      "policy_dataset",
						PolicyVersion: 1,
						Approvers:     []string{"approver@example.com"},
					},
				},
				Description: "The answer is 42",
			},
			{
				ID:            "2",
				ResourceID:    resources[1].ID,
				Resource:      resources[1],
				PolicyID:      "policy_table",
				PolicyVersion: 20, // result expected to be created with the latest policy
				Status:        domain.AppealStatusPending,
				AccountID:     accountID,
				AccountType:   domain.DefaultAppealAccountType,
				CreatedBy:     accountID,
				Creator:       expectedCreatorUser,
				Role:          "role_id",
				Permissions:   []string{"test-permission-1"},
				Approvals: []*domain.Approval{
					{
						ID:            "1",
						Name:          "step_1",
						Index:         0,
						Status:        domain.ApprovalStatusPending,
						PolicyID:      "policy_table",
						PolicyVersion: 20,
						Approvers:     []string{"resource.owner@email.com"},
					},
					{
						ID:            "2",
						Name:          "step_2",
						Index:         1,
						Status:        domain.ApprovalStatusBlocked,
						PolicyID:      "policy_table",
						PolicyVersion: 20,
						Approvers:     []string{"user.approver@email.com"},
					},
				},
				Description: "The answer is 42",
			},
		}
		expectedResourceFilters := domain.ListResourcesFilter{IDs: []string{resources[0].ID, resources[1].ID}}
		expectedExistingAppealsFilters := &domain.ListAppealsFilter{
			Statuses:   []string{domain.AppealStatusPending},
			AccountIDs: []string{"addOnBehalfApprovedNotification-user", "test@email.com"},
		}

		appeals := []*domain.Appeal{
			{
				CreatedBy:  accountID,
				AccountID:  "addOnBehalfApprovedNotification-user",
				ResourceID: resources[0].ID,
				Resource: &domain.Resource{
					ID:  resources[0].ID,
					URN: resources[0].URN,
				},
				Role:        "role_id",
				Description: "The answer is 42",
			},
			{
				CreatedBy:  accountID,
				AccountID:  accountID,
				ResourceID: resources[1].ID,
				Resource: &domain.Resource{
					ID:  resources[1].ID,
					URN: resources[1].URN,
				},
				Role:        "role_id",
				Description: "The answer is 42",
			},
		}

		h.mockResourceService.EXPECT().
			Find(mock.Anything, expectedResourceFilters).Return(resources, nil).Once()
		h.mockProviderService.EXPECT().
			Find(mock.Anything, mock.Anything).Return(providers, nil).Once()
		h.mockPolicyService.EXPECT().
			Find(mock.Anything, mock.Anything).Return(policies, nil).Once()
		h.mockRepository.EXPECT().
			Find(h.ctxMatcher, expectedExistingAppealsFilters).
			Return(expectedExistingAppeals, nil).Once()
		for _, a := range appeals {
			h.mockGrantService.EXPECT().
				List(h.ctxMatcher, domain.ListGrantsFilter{
					Statuses:    []string{string(domain.GrantStatusActive)},
					AccountIDs:  []string{a.AccountID},
					ResourceIDs: []string{a.ResourceID},
					Roles:       []string{a.Role},
					OrderBy:     []string{"updated_at:desc"},
				}).
				Return(expectedActiveGrants, nil).Once()
		}
		h.mockProviderService.EXPECT().
			ValidateAppeal(mock.Anything, mock.Anything, mock.Anything, mock.Anything).Return(nil)
		h.mockProviderService.EXPECT().
			GetPermissions(mock.Anything, mock.Anything, mock.AnythingOfType("string"), "role_id").
			Return([]interface{}{"test-permission-1"}, nil)
		h.mockIAMManager.EXPECT().
			ParseConfig(mock.Anything).Return(nil, nil)
		h.mockIAMManager.EXPECT().
			GetClient(mock.Anything).Return(h.mockIAMClient, nil)
		expectedCreatorResponse := map[string]interface{}{
			"managers": []interface{}{"user.approver@email.com"},
			"name":     "test-name",
			"roles": []map[string]interface{}{
				{"name": "test-role-1"},
				{"name": "test-role-2"},
			},
		}
		h.mockIAMClient.EXPECT().
			GetUser(accountID).Return(nil, errors.New("404 not found")).Once()
		h.mockIAMClient.EXPECT().
			GetUser(accountID).Return(expectedCreatorResponse, nil).Once()
		h.mockRepository.EXPECT().
			BulkUpsert(h.ctxMatcher, expectedAppealsInsertionParam).
			Return(nil).
			Run(func(_a0 context.Context, appeals []*domain.Appeal) {
				for i, a := range appeals {
					a.ID = expectedResult[i].ID
					for j, approval := range a.Approvals {
						approval.ID = expectedResult[i].Approvals[j].ID
					}
				}
			}).
			Once()
		h.mockNotifier.EXPECT().
			Notify(h.ctxMatcher, mock.Anything).Return(nil).Once()
		h.mockAuditLogger.EXPECT().
			Log(h.ctxMatcher, appeal.AuditKeyBulkInsert, mock.Anything).
			Return(nil).Once()

		actualError := h.service.Create(context.Background(), appeals)

		s.Nil(actualError)
		s.Equal(expectedResult, appeals)

		time.Sleep(time.Millisecond)
		h.assertExpectations(s.T())
	})

	s.Run("should resolve pinned non-latest policy from provider When override via GetOne fallback", func() {
		// The provider overrides the resource policy through a `When` condition that
		// points at a pinned, non-latest version (policy_dataset@2). getPoliciesMap now
		// loads only the latest version per id, so @2 is NOT in the map and getPolicy
		// must resolve it on demand via policyService.GetOne. This exercises the fallback
		// path introduced together with the latest-only policy cache.
		h := newServiceTestHelper()

		resource := &domain.Resource{
			ID:           "c3f4d1aa-a33b-11ef-b864-0242ac120002",
			Type:         "dataset2",
			ProviderType: "bigquery",
			ProviderURN:  "provider-bigquery",
			URN:          "resource-urn-dataset2",
			Details: map[string]interface{}{
				"owner": []string{"resource.owner@email.com"},
			},
		}
		providers := []*domain.Provider{
			{
				ID:   "f51f319c-a33d-11ef-b864-0242ac120002",
				Type: "bigquery",
				URN:  "provider-bigquery",
				Config: &domain.ProviderConfig{
					Appeal: &domain.AppealConfig{
						AllowPermanentAccess:         true,
						AllowActiveAccessExtensionIn: "24h",
					},
					Resources: []*domain.ResourceConfig{
						{
							Type: "dataset2",
							Policy: &domain.PolicyConfig{ // base resource policy points at latest
								ID: "policy_dataset",
							},
							Roles: []*domain.Role{
								{
									ID:          "role_id",
									Permissions: []interface{}{"test-permission-1"},
								},
							},
						},
					},
					Policies: []*domain.ProviderPolicy{
						{
							When:   "$appeal.resource.type == 'dataset2'",
							Policy: "policy_dataset@2", // override to a pinned, non-latest version
						},
					},
				},
			},
		}

		// getPoliciesMap loads latest-only, so the map holds policy_dataset@1 (latest)
		// but NOT the pinned @2 selected by the When override.
		latestPolicies := []*domain.Policy{
			{
				ID:      "policy_dataset",
				Version: 1,
				Steps: []*domain.Step{
					{
						Name:      "latest_step",
						Strategy:  "manual",
						Approvers: []string{"$appeal.resource.details.owner"},
					},
				},
			},
		}
		// The pinned override version, resolved on demand through the GetOne fallback.
		overridePolicy := &domain.Policy{
			ID:      "policy_dataset",
			Version: 2,
			Steps: []*domain.Step{
				{
					Name:      "override_step",
					Strategy:  "manual",
					Approvers: []string{"$appeal.resource.details.owner"},
				},
			},
		}

		appeals := []*domain.Appeal{
			{
				CreatedBy:  accountID,
				AccountID:  accountID,
				ResourceID: resource.ID,
				Resource: &domain.Resource{
					ID:  resource.ID,
					URN: resource.URN,
				},
				Role:        "role_id",
				Description: "pinned override via When",
			},
		}

		h.mockResourceService.EXPECT().
			Find(mock.Anything, mock.Anything).Return([]*domain.Resource{resource}, nil).Once()
		h.mockProviderService.EXPECT().
			Find(mock.Anything, mock.Anything).Return(providers, nil).Once()
		h.mockPolicyService.EXPECT().
			Find(mock.Anything, mock.Anything).Return(latestPolicies, nil).Once()
		// The pinned (id, version) override is absent from the latest-only map, so
		// getPolicy resolves it directly. This is the path the PR introduces.
		h.mockPolicyService.EXPECT().
			GetOne(mock.Anything, "policy_dataset", uint(2)).Return(overridePolicy, nil).Once()
		h.mockRepository.EXPECT().
			Find(h.ctxMatcher, mock.Anything).Return([]*domain.Appeal{}, nil).Once()
		h.mockGrantService.EXPECT().
			List(h.ctxMatcher, mock.AnythingOfType("domain.ListGrantsFilter")).
			Return([]domain.Grant{}, nil).Once()
		h.mockProviderService.EXPECT().
			ValidateAppeal(mock.Anything, mock.Anything, mock.Anything, mock.Anything).Return(nil)
		h.mockProviderService.EXPECT().
			GetPermissions(mock.Anything, mock.Anything, mock.AnythingOfType("string"), "role_id").
			Return([]interface{}{"test-permission-1"}, nil)
		h.mockRepository.EXPECT().
			BulkUpsert(h.ctxMatcher, mock.Anything).Return(nil).Once()
		h.mockNotifier.EXPECT().
			Notify(h.ctxMatcher, mock.Anything).Return(nil).Once()
		h.mockAuditLogger.EXPECT().
			Log(h.ctxMatcher, appeal.AuditKeyBulkInsert, mock.Anything).Return(nil).Once()

		actualError := h.service.Create(context.Background(), appeals)

		s.Nil(actualError)
		s.Require().Len(appeals, 1)
		// The appeal is built from the pinned override policy, not the latest map entry.
		s.Equal("policy_dataset", appeals[0].PolicyID)
		s.Equal(uint(2), appeals[0].PolicyVersion)
		s.Require().Len(appeals[0].Approvals, 1)
		s.Equal("override_step", appeals[0].Approvals[0].Name)
		s.Equal(uint(2), appeals[0].Approvals[0].PolicyVersion)

		time.Sleep(time.Millisecond)
		h.assertExpectations(s.T())
	})

	s.Run("should return appeals on success with metadata sources", func() {
		h := newServiceTestHelper()
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method == "GET" && r.URL.RawQuery == "user=addOnBehalfApprovedNotification-user" {
				w.WriteHeader(http.StatusOK)
				w.Write([]byte(`{"message": "success"}`))
				return
			}
			w.WriteHeader(http.StatusBadRequest)
		}))
		url := fmt.Sprintf("'%s?user=' + $appeal.account_id", server.URL)
		expDate := timeNow.Add(23 * time.Hour)

		resources := []*domain.Resource{
			{
				ID:           "1",
				Type:         "resource_type_1",
				ProviderType: "provider_type",
				ProviderURN:  "provider1",
				Details: map[string]interface{}{
					"owner": []string{"resource.owner@email.com"},
				},
			},
			{
				ID:           "2",
				Type:         "resource_type_2",
				ProviderType: "provider_type",
				ProviderURN:  "provider1",
				Details: map[string]interface{}{
					"owner": []string{"resource.owner@email.com"},
				},
			},
		}
		providers := []*domain.Provider{
			{
				ID:   "1",
				Type: "provider_type",
				URN:  "provider1",
				Config: &domain.ProviderConfig{
					Appeal: &domain.AppealConfig{
						AllowPermanentAccess:         true,
						AllowActiveAccessExtensionIn: "24h",
					},
					Resources: []*domain.ResourceConfig{
						{
							Type: "resource_type_1",
							Policy: &domain.PolicyConfig{ // specify policy with version
								ID:      "policy_1",
								Version: 1,
							},
							Roles: []*domain.Role{
								{
									ID:          "role_id",
									Permissions: []interface{}{"test-permission-1"},
								},
							},
						},
						{
							Type: "resource_type_2",
							Policy: &domain.PolicyConfig{ // specify policy without version (always use latest)
								ID: "policy_2",
							},
							Roles: []*domain.Role{
								{
									ID:          "role_id",
									Permissions: []interface{}{"test-permission-1"},
								},
							},
						},
					},
				},
			},
		}
		policies := []*domain.Policy{
			{
				ID:      "policy_1",
				Version: 1,
				Steps: []*domain.Step{
					{
						Name:     "step_1",
						Strategy: "manual",
						Approvers: []string{
							"$appeal.resource.details.owner",
						},
					},
					{
						Name:     "step_2",
						Strategy: "manual",
						Approvers: []string{
							`$appeal.creator != nil ? $appeal.creator.managers : "approver@example.com"`,
						},
					},
				},
				IAM: &domain.IAMConfig{
					Provider: "http",
					Config: map[string]interface{}{
						"url": "http://localhost",
					},
					Schema: map[string]string{
						"managers": `managers`,
						"name":     "name",
						"role":     `$response.roles[0].name`,
						"roles":    `map($response.roles, {#.name})`,
					},
				},
				AppealConfig: &domain.PolicyAppealConfig{
					AllowOnBehalf:              true,
					AllowCreatorDetailsFailure: true,
					MetadataSources: map[string]*domain.AppealMetadataSource{
						"source1": {
							Name:        "test",
							Description: "test",
							Type:        "http",
							Config: map[string]interface{}{
								"url":    url,
								"method": "GET",
							},
							Value: "$response.body.message",
						},
					},
				},
			},
		}

		expectedAppealsInsertionParam := []*domain.Appeal{
			{
				ResourceID:    resources[0].ID,
				Resource:      resources[0],
				PolicyID:      "policy_1",
				PolicyVersion: 1,
				Status:        domain.AppealStatusPending,
				AccountID:     "addOnBehalfApprovedNotification-user",
				AccountType:   domain.DefaultAppealAccountType,
				CreatedBy:     accountID,
				Creator:       nil,
				Role:          "role_id",
				Permissions:   []string{"test-permission-1"},
				Approvals: []*domain.Approval{
					{
						Name:          "step_1",
						Index:         0,
						Status:        domain.ApprovalStatusPending,
						PolicyID:      "policy_1",
						PolicyVersion: 1,
						Approvers:     []string{"resource.owner@email.com"},
					},
					{
						Name:          "step_2",
						Index:         1,
						Status:        domain.ApprovalStatusBlocked,
						PolicyID:      "policy_1",
						PolicyVersion: 1,
						Approvers:     []string{"approver@example.com"},
					},
				},
				Description: "The answer is 42",
				Details: map[string]interface{}{
					"__policy_metadata": map[string]interface{}{
						"source1": "success",
					},
				},
			},
		}
		expectedExistingAppeals := []*domain.Appeal{}
		expectedActiveGrants := []domain.Grant{
			{
				ID:         "99",
				AccountID:  accountID,
				ResourceID: "1",
				Resource: &domain.Resource{
					ID:  "1",
					URN: "urn",
				},
				Role:           "role_id",
				Status:         domain.GrantStatusActive,
				ExpirationDate: &expDate,
			},
		}
		expectedResult := []*domain.Appeal{
			{
				ID:            "1",
				ResourceID:    "1",
				Resource:      resources[0],
				PolicyID:      "policy_1",
				PolicyVersion: 1,
				Status:        domain.AppealStatusPending,
				AccountID:     "addOnBehalfApprovedNotification-user",
				AccountType:   domain.DefaultAppealAccountType,
				CreatedBy:     accountID,
				Creator:       nil,
				Role:          "role_id",
				Permissions:   []string{"test-permission-1"},
				Approvals: []*domain.Approval{
					{
						ID:            "1",
						Name:          "step_1",
						Index:         0,
						Status:        domain.ApprovalStatusPending,
						PolicyID:      "policy_1",
						PolicyVersion: 1,
						Approvers:     []string{"resource.owner@email.com"},
					},
					{
						ID:            "2",
						Name:          "step_2",
						Index:         1,
						Status:        domain.ApprovalStatusBlocked,
						PolicyID:      "policy_1",
						PolicyVersion: 1,
						Approvers:     []string{"approver@example.com"},
					},
				},
				Description: "The answer is 42",
				Details: map[string]interface{}{
					"__policy_metadata": map[string]interface{}{
						"source1": "success",
					},
				},
			},
		}
		expectedResourceFilters := domain.ListResourcesFilter{IDs: []string{resources[0].ID}}
		expectedExistingAppealsFilters := &domain.ListAppealsFilter{
			Statuses:   []string{domain.AppealStatusPending},
			AccountIDs: []string{"addOnBehalfApprovedNotification-user"},
		}

		appeals := []*domain.Appeal{
			{
				CreatedBy:  accountID,
				AccountID:  "addOnBehalfApprovedNotification-user",
				ResourceID: "1",
				Resource: &domain.Resource{
					ID:  "1",
					URN: "urn",
				},
				Role:        "role_id",
				Description: "The answer is 42",
			},
		}

		defer server.Close()

		h.mockResourceService.EXPECT().
			Find(mock.Anything, expectedResourceFilters).Return(resources, nil).Once()
		h.mockProviderService.EXPECT().
			Find(mock.Anything, mock.Anything).Return(providers, nil).Once()
		h.mockPolicyService.EXPECT().
			Find(mock.Anything, mock.Anything).Return(policies, nil).Once()
		h.mockRepository.EXPECT().
			Find(h.ctxMatcher, expectedExistingAppealsFilters).
			Return(expectedExistingAppeals, nil).Once()
		for _, a := range appeals {
			h.mockGrantService.EXPECT().
				List(h.ctxMatcher, domain.ListGrantsFilter{
					Statuses:    []string{string(domain.GrantStatusActive)},
					AccountIDs:  []string{a.AccountID},
					ResourceIDs: []string{a.ResourceID},
					Roles:       []string{a.Role},
					OrderBy:     []string{"updated_at:desc"},
				}).
				Return(expectedActiveGrants, nil).Once()
		}
		h.mockProviderService.EXPECT().
			ValidateAppeal(mock.Anything, mock.Anything, mock.Anything, mock.Anything).Return(nil)
		h.mockProviderService.EXPECT().
			GetPermissions(mock.Anything, mock.Anything, mock.AnythingOfType("string"), "role_id").
			Return([]interface{}{"test-permission-1"}, nil)
		h.mockIAMManager.EXPECT().
			ParseConfig(mock.Anything).Return(nil, nil)
		h.mockIAMManager.EXPECT().
			GetClient(mock.Anything).Return(h.mockIAMClient, nil)

		h.mockIAMClient.EXPECT().
			GetUser(accountID).Return(nil, errors.New("404 not found")).Once()
		h.mockRepository.EXPECT().
			BulkUpsert(h.ctxMatcher, expectedAppealsInsertionParam).
			Return(nil).
			Run(func(_a0 context.Context, appeals []*domain.Appeal) {
				for i, a := range appeals {
					a.ID = expectedResult[i].ID
					for j, approval := range a.Approvals {
						approval.ID = expectedResult[i].Approvals[j].ID
					}
				}
			}).
			Once()
		h.mockNotifier.EXPECT().
			Notify(h.ctxMatcher, mock.Anything).Return(nil).Once()
		h.mockAuditLogger.EXPECT().
			Log(h.ctxMatcher, appeal.AuditKeyBulkInsert, mock.Anything).
			Return(nil).Once()

		actualError := h.service.Create(context.Background(), appeals)

		s.Nil(actualError)
		s.Equal(expectedResult, appeals)

		time.Sleep(time.Millisecond)
		h.assertExpectations(s.T())
	})

	s.Run("should return appeals on success with metadata sources for invalid expression", func() {
		h := newServiceTestHelper()
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			body, _ := io.ReadAll(r.Body)
			if r.Method == "POST" && string(body) == "{\"user\": addOnBehalfApprovedNotification-user}" {
				w.WriteHeader(http.StatusOK)
				w.Write([]byte(`{"message": "success"}`))
			} else {
				w.WriteHeader(http.StatusBadRequest)
			}
		}))
		url := fmt.Sprintf("'%s?user= + $appeal.account_id", server.URL)
		expDate := timeNow.Add(23 * time.Hour)

		resources := []*domain.Resource{
			{
				ID:           "1",
				Type:         "resource_type_1",
				ProviderType: "provider_type",
				ProviderURN:  "provider1",
				Details: map[string]interface{}{
					"owner": []string{"resource.owner@email.com"},
				},
			},
			{
				ID:           "2",
				Type:         "resource_type_2",
				ProviderType: "provider_type",
				ProviderURN:  "provider1",
				Details: map[string]interface{}{
					"owner": []string{"resource.owner@email.com"},
				},
			},
		}
		providers := []*domain.Provider{
			{
				ID:   "1",
				Type: "provider_type",
				URN:  "provider1",
				Config: &domain.ProviderConfig{
					Appeal: &domain.AppealConfig{
						AllowPermanentAccess:         true,
						AllowActiveAccessExtensionIn: "24h",
					},
					Resources: []*domain.ResourceConfig{
						{
							Type: "resource_type_1",
							Policy: &domain.PolicyConfig{ // specify policy with version
								ID:      "policy_1",
								Version: 1,
							},
							Roles: []*domain.Role{
								{
									ID:          "role_id",
									Permissions: []interface{}{"test-permission-1"},
								},
							},
						},
						{
							Type: "resource_type_2",
							Policy: &domain.PolicyConfig{ // specify policy without version (always use latest)
								ID: "policy_2",
							},
							Roles: []*domain.Role{
								{
									ID:          "role_id",
									Permissions: []interface{}{"test-permission-1"},
								},
							},
						},
					},
				},
			},
		}
		policies := []*domain.Policy{
			{
				ID:      "policy_1",
				Version: 1,
				Steps: []*domain.Step{
					{
						Name:     "step_1",
						Strategy: "manual",
						Approvers: []string{
							"$appeal.resource.details.owner",
						},
					},
					{
						Name:     "step_2",
						Strategy: "manual",
						Approvers: []string{
							`$appeal.creator != nil ? $appeal.creator.managers : "approver@example.com"`,
						},
					},
				},
				IAM: &domain.IAMConfig{
					Provider: "http",
					Config: map[string]interface{}{
						"url": "http://localhost",
					},
					Schema: map[string]string{
						"managers": `managers`,
						"name":     "name",
						"role":     `$response.roles[0].name`,
						"roles":    `map($response.roles, {#.name})`,
					},
				},
				AppealConfig: &domain.PolicyAppealConfig{
					AllowOnBehalf:              true,
					AllowCreatorDetailsFailure: true,
					MetadataSources: map[string]*domain.AppealMetadataSource{
						"source1": {
							Name:        "test",
							Description: "test",
							Type:        "http",
							Config: map[string]interface{}{
								"url":    url,
								"method": "GET",
							},
							Value: "$response.body.message",
						},
					},
				},
			},
		}
		expectedExistingAppeals := []*domain.Appeal{}
		expectedActiveGrants := []domain.Grant{
			{
				ID:         "99",
				AccountID:  accountID,
				ResourceID: "1",
				Resource: &domain.Resource{
					ID:  "1",
					URN: "urn",
				},
				Role:           "role_id",
				Status:         domain.GrantStatusActive,
				ExpirationDate: &expDate,
			},
		}
		expectedResourceFilters := domain.ListResourcesFilter{IDs: []string{resources[0].ID}}
		expectedExistingAppealsFilters := &domain.ListAppealsFilter{
			Statuses:   []string{domain.AppealStatusPending},
			AccountIDs: []string{"addOnBehalfApprovedNotification-user"},
		}

		appeals := []*domain.Appeal{
			{
				CreatedBy:  accountID,
				AccountID:  "addOnBehalfApprovedNotification-user",
				ResourceID: "1",
				Resource: &domain.Resource{
					ID:  "1",
					URN: "urn",
				},
				Role:        "role_id",
				Description: "The answer is 42",
			},
		}

		defer server.Close()

		h.mockResourceService.EXPECT().
			Find(mock.Anything, expectedResourceFilters).Return(resources, nil).Once()
		h.mockProviderService.EXPECT().
			Find(mock.Anything, mock.Anything).Return(providers, nil).Once()
		h.mockPolicyService.EXPECT().
			Find(mock.Anything, mock.Anything).Return(policies, nil).Once()
		h.mockRepository.EXPECT().
			Find(h.ctxMatcher, expectedExistingAppealsFilters).
			Return(expectedExistingAppeals, nil).Once()
		for _, a := range appeals {
			h.mockGrantService.EXPECT().
				List(h.ctxMatcher, domain.ListGrantsFilter{
					Statuses:    []string{string(domain.GrantStatusActive)},
					AccountIDs:  []string{a.AccountID},
					ResourceIDs: []string{a.ResourceID},
					Roles:       []string{a.Role},
					OrderBy:     []string{"updated_at:desc"},
				}).
				Return(expectedActiveGrants, nil).Once()
		}
		h.mockProviderService.EXPECT().
			ValidateAppeal(mock.Anything, mock.Anything, mock.Anything, mock.Anything).Return(nil)
		h.mockProviderService.EXPECT().
			GetPermissions(mock.Anything, mock.Anything, mock.AnythingOfType("string"), "role_id").
			Return([]interface{}{"test-permission-1"}, nil)
		h.mockIAMManager.EXPECT().
			ParseConfig(mock.Anything).Return(nil, nil)
		h.mockIAMManager.EXPECT().
			GetClient(mock.Anything).Return(h.mockIAMClient, nil)

		h.mockIAMClient.EXPECT().
			GetUser(accountID).Return(nil, errors.New("404 not found")).Once()
		actualError := h.service.Create(context.Background(), appeals)
		s.NotNil(actualError)
		time.Sleep(time.Millisecond)
		h.assertExpectations(s.T())
	})

	s.Run("should return appeals on success with metadata sources for post method", func() {
		h := newServiceTestHelper()
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			// Here you can specify what the server should return when it receives a request

			body, _ := io.ReadAll(r.Body)
			if r.Method == "POST" && string(body) == "{\"user\": addOnBehalfApprovedNotification-user}" {
				w.WriteHeader(http.StatusOK)
				w.Write([]byte(`{"message": "success"}`))
			} else {
				w.WriteHeader(http.StatusBadRequest)
			}
		}))

		body := "'{\"user\": ' + $appeal.account_id + '}'"
		expDate := timeNow.Add(23 * time.Hour)

		resources := []*domain.Resource{
			{
				ID:           "1",
				Type:         "resource_type_1",
				ProviderType: "provider_type",
				ProviderURN:  "provider1",
				Details: map[string]interface{}{
					"owner": []string{"resource.owner@email.com"},
				},
			},
			{
				ID:           "2",
				Type:         "resource_type_2",
				ProviderType: "provider_type",
				ProviderURN:  "provider1",
				Details: map[string]interface{}{
					"owner": []string{"resource.owner@email.com"},
				},
			},
		}
		providers := []*domain.Provider{
			{
				ID:   "1",
				Type: "provider_type",
				URN:  "provider1",
				Config: &domain.ProviderConfig{
					Appeal: &domain.AppealConfig{
						AllowPermanentAccess:         true,
						AllowActiveAccessExtensionIn: "24h",
					},
					Resources: []*domain.ResourceConfig{
						{
							Type: "resource_type_1",
							Policy: &domain.PolicyConfig{ // specify policy with version
								ID:      "policy_1",
								Version: 1,
							},
							Roles: []*domain.Role{
								{
									ID:          "role_id",
									Permissions: []interface{}{"test-permission-1"},
								},
							},
						},
						{
							Type: "resource_type_2",
							Policy: &domain.PolicyConfig{ // specify policy without version (always use latest)
								ID: "policy_2",
							},
							Roles: []*domain.Role{
								{
									ID:          "role_id",
									Permissions: []interface{}{"test-permission-1"},
								},
							},
						},
					},
				},
			},
		}
		policies := []*domain.Policy{
			{
				ID:      "policy_1",
				Version: 1,
				Steps: []*domain.Step{
					{
						Name:     "step_1",
						Strategy: "manual",
						Approvers: []string{
							"$appeal.resource.details.owner",
						},
					},
					{
						Name:     "step_2",
						Strategy: "manual",
						Approvers: []string{
							`$appeal.creator != nil ? $appeal.creator.managers : "approver@example.com"`,
						},
					},
				},
				IAM: &domain.IAMConfig{
					Provider: "http",
					Config: map[string]interface{}{
						"url": "http://localhost",
					},
					Schema: map[string]string{
						"managers": `managers`,
						"name":     "name",
						"role":     `$response.roles[0].name`,
						"roles":    `map($response.roles, {#.name})`,
					},
				},
				AppealConfig: &domain.PolicyAppealConfig{
					AllowOnBehalf:              true,
					AllowCreatorDetailsFailure: true,
					MetadataSources: map[string]*domain.AppealMetadataSource{
						"source1": {
							Name:        "test",
							Description: "test",
							Type:        "http",
							Config: map[string]interface{}{
								"url":    server.URL,
								"method": "POST",
								"body":   body,
							},
							Value: "$response.body.message",
						},
					},
				},
			},
		}

		expectedAppealsInsertionParam := []*domain.Appeal{
			{
				ResourceID:    resources[0].ID,
				Resource:      resources[0],
				PolicyID:      "policy_1",
				PolicyVersion: 1,
				Status:        domain.AppealStatusPending,
				AccountID:     "addOnBehalfApprovedNotification-user",
				AccountType:   domain.DefaultAppealAccountType,
				CreatedBy:     accountID,
				Creator:       nil,
				Role:          "role_id",
				Permissions:   []string{"test-permission-1"},
				Approvals: []*domain.Approval{
					{
						Name:          "step_1",
						Index:         0,
						Status:        domain.ApprovalStatusPending,
						PolicyID:      "policy_1",
						PolicyVersion: 1,
						Approvers:     []string{"resource.owner@email.com"},
					},
					{
						Name:          "step_2",
						Index:         1,
						Status:        domain.ApprovalStatusBlocked,
						PolicyID:      "policy_1",
						PolicyVersion: 1,
						Approvers:     []string{"approver@example.com"},
					},
				},
				Description: "The answer is 42",
				Details: map[string]interface{}{
					"__policy_metadata": map[string]interface{}{
						"source1": "success",
					},
				},
			},
		}
		expectedExistingAppeals := []*domain.Appeal{}
		expectedActiveGrants := []domain.Grant{
			{
				ID:         "99",
				AccountID:  accountID,
				ResourceID: "1",
				Resource: &domain.Resource{
					ID:  "1",
					URN: "urn",
				},
				Role:           "role_id",
				Status:         domain.GrantStatusActive,
				ExpirationDate: &expDate,
			},
		}
		expectedResult := []*domain.Appeal{
			{
				ID:            "1",
				ResourceID:    "1",
				Resource:      resources[0],
				PolicyID:      "policy_1",
				PolicyVersion: 1,
				Status:        domain.AppealStatusPending,
				AccountID:     "addOnBehalfApprovedNotification-user",
				AccountType:   domain.DefaultAppealAccountType,
				CreatedBy:     accountID,
				Creator:       nil,
				Role:          "role_id",
				Permissions:   []string{"test-permission-1"},
				Approvals: []*domain.Approval{
					{
						ID:            "1",
						Name:          "step_1",
						Index:         0,
						Status:        domain.ApprovalStatusPending,
						PolicyID:      "policy_1",
						PolicyVersion: 1,
						Approvers:     []string{"resource.owner@email.com"},
					},
					{
						ID:            "2",
						Name:          "step_2",
						Index:         1,
						Status:        domain.ApprovalStatusBlocked,
						PolicyID:      "policy_1",
						PolicyVersion: 1,
						Approvers:     []string{"approver@example.com"},
					},
				},
				Description: "The answer is 42",
				Details: map[string]interface{}{
					"__policy_metadata": map[string]interface{}{
						"source1": "success",
					},
				},
			},
		}
		expectedResourceFilters := domain.ListResourcesFilter{IDs: []string{resources[0].ID}}
		expectedExistingAppealsFilters := &domain.ListAppealsFilter{
			Statuses:   []string{domain.AppealStatusPending},
			AccountIDs: []string{"addOnBehalfApprovedNotification-user"},
		}

		appeals := []*domain.Appeal{
			{
				CreatedBy:  accountID,
				AccountID:  "addOnBehalfApprovedNotification-user",
				ResourceID: "1",
				Resource: &domain.Resource{
					ID:  "1",
					URN: "urn",
				},
				Role:        "role_id",
				Description: "The answer is 42",
			},
		}

		defer server.Close()

		h.mockResourceService.EXPECT().
			Find(mock.Anything, expectedResourceFilters).Return(resources, nil).Once()
		h.mockProviderService.EXPECT().
			Find(mock.Anything, mock.Anything).Return(providers, nil).Once()
		h.mockPolicyService.EXPECT().
			Find(mock.Anything, mock.Anything).Return(policies, nil).Once()
		h.mockRepository.EXPECT().
			Find(h.ctxMatcher, expectedExistingAppealsFilters).
			Return(expectedExistingAppeals, nil).Once()
		for _, a := range appeals {
			h.mockGrantService.EXPECT().
				List(h.ctxMatcher, domain.ListGrantsFilter{
					Statuses:    []string{string(domain.GrantStatusActive)},
					AccountIDs:  []string{a.AccountID},
					ResourceIDs: []string{a.ResourceID},
					Roles:       []string{a.Role},
					OrderBy:     []string{"updated_at:desc"},
				}).
				Return(expectedActiveGrants, nil).Once()
		}
		h.mockProviderService.EXPECT().
			ValidateAppeal(mock.Anything, mock.Anything, mock.Anything, mock.Anything).Return(nil)
		h.mockProviderService.EXPECT().
			GetPermissions(mock.Anything, mock.Anything, mock.AnythingOfType("string"), "role_id").
			Return([]interface{}{"test-permission-1"}, nil)
		h.mockIAMManager.EXPECT().
			ParseConfig(mock.Anything).Return(nil, nil)
		h.mockIAMManager.EXPECT().
			GetClient(mock.Anything).Return(h.mockIAMClient, nil)

		h.mockIAMClient.EXPECT().
			GetUser(accountID).Return(nil, errors.New("404 not found")).Once()
		h.mockRepository.EXPECT().
			BulkUpsert(h.ctxMatcher, expectedAppealsInsertionParam).
			Return(nil).
			Run(func(_a0 context.Context, appeals []*domain.Appeal) {
				for i, a := range appeals {
					a.ID = expectedResult[i].ID
					for j, approval := range a.Approvals {
						approval.ID = expectedResult[i].Approvals[j].ID
					}
				}
			}).
			Once()
		h.mockNotifier.EXPECT().
			Notify(h.ctxMatcher, mock.Anything).Return(nil).Once()
		h.mockAuditLogger.EXPECT().
			Log(h.ctxMatcher, appeal.AuditKeyBulkInsert, mock.Anything).
			Return(nil).Once()

		actualError := h.service.Create(context.Background(), appeals)

		s.Nil(actualError)
		s.Equal(expectedResult, appeals)

		time.Sleep(time.Millisecond)
		h.assertExpectations(s.T())
	})

	s.Run("policy selection when the appeal names a policy", func() {
		testNamedPolicy := func(additional bool, requested, resolved uint) {
			h := newServiceTestHelper()
			const namedPolicyID = "test-policy"
			const providerPolicyID = "test-dummy-policy"
			input := &domain.Appeal{
				ResourceID:    uuid.New().String(),
				AccountID:     "user@example.com",
				AccountType:   domain.DefaultAppealAccountType,
				CreatedBy:     "user@example.com",
				Role:          "test-role",
				PolicyID:      namedPolicyID,
				PolicyVersion: requested,
			}
			dummyResource := &domain.Resource{
				ID:           input.ResourceID,
				ProviderType: "test-provider-type",
				ProviderURN:  "test-provider-urn",
				Type:         "test-type",
				URN:          "test-urn",
			}
			expectedPermissions := []string{
				"test-permission-1",
				"test-permission-2",
			}
			dummyProvider := &domain.Provider{
				Type: dummyResource.ProviderType,
				URN:  dummyResource.ProviderURN,
				Config: &domain.ProviderConfig{
					Type: dummyResource.ProviderType,
					URN:  dummyResource.ProviderURN,
					Resources: []*domain.ResourceConfig{
						{
							Type: dummyResource.Type,
							Policy: &domain.PolicyConfig{
								ID:      providerPolicyID,
								Version: 1,
							},
							Roles: []*domain.Role{
								{
									ID: input.Role,
									Permissions: []interface{}{
										expectedPermissions[0],
										expectedPermissions[1],
									},
								},
							},
						},
					},
				},
			}
			resolvedPolicy := &domain.Policy{
				ID:      namedPolicyID,
				Version: resolved,
				Steps: []*domain.Step{
					{
						Name:      "test-approval",
						Strategy:  "auto",
						ApproveIf: "true",
					},
				},
			}

			h.mockResourceService.EXPECT().Find(mock.Anything, mock.Anything).Return([]*domain.Resource{dummyResource}, nil).Once()
			h.mockProviderService.EXPECT().Find(mock.Anything, mock.Anything).Return([]*domain.Provider{dummyProvider}, nil).Once()
			h.mockRepository.EXPECT().
				Find(h.ctxMatcher, mock.Anything).
				Return([]*domain.Appeal{}, nil).Once()
			h.mockGrantService.EXPECT().
				List(h.ctxMatcher, mock.AnythingOfType("domain.ListGrantsFilter")).
				Return([]domain.Grant{}, nil).Once()
			h.mockProviderService.EXPECT().ValidateAppeal(mock.Anything, mock.Anything, mock.Anything, mock.Anything).Return(nil)
			h.mockProviderService.EXPECT().GetPermissions(mock.Anything, dummyProvider.Config, dummyResource.Type, input.Role).
				Return(dummyProvider.Config.Resources[0].Roles[0].Permissions, nil)
			h.mockRepository.EXPECT().
				BulkUpsert(h.ctxMatcher, mock.Anything).
				Return(nil).Once()
			h.mockNotifier.EXPECT().Notify(h.ctxMatcher, mock.Anything).Return(nil).Once()
			h.mockAuditLogger.EXPECT().Log(h.ctxMatcher, appeal.AuditKeyBulkInsert, mock.Anything).Return(nil).Once()
			h.mockProviderService.EXPECT().
				IsExclusiveRoleAssignment(mock.Anything, mock.Anything, mock.Anything).
				Return(false).Once()
			h.mockGrantService.EXPECT().List(mock.Anything, mock.Anything).Return([]domain.Grant{}, nil).Once()
			h.mockGrantService.EXPECT().Prepare(mock.Anything, mock.Anything).Return(&domain.Grant{}, nil).Once()
			var options []appeal.CreateAppealOption
			if additional {
				options = append(options, appeal.CreateWithAdditionalAppeal())
				h.mockPolicyService.EXPECT().GetOne(mock.Anything, namedPolicyID, requested).Return(resolvedPolicy, nil).Once()
			} else {
				resolvedPolicy.ID = providerPolicyID
				h.mockPolicyService.EXPECT().Find(mock.Anything, domain.ListPoliciesFilter{LatestOnly: true}).Return([]*domain.Policy{resolvedPolicy}, nil).Once()
			}
			// Granting uses the concrete version recorded when the appeal was created.
			h.mockPolicyService.EXPECT().GetOne(mock.Anything, resolvedPolicy.ID, resolved).Return(resolvedPolicy, nil).Once()
			h.mockProviderService.EXPECT().GetDependencyGrants(mock.Anything, mock.AnythingOfType("domain.Grant")).Return(nil, nil).Once()
			h.mockProviderService.EXPECT().GrantAccess(mock.Anything, mock.Anything).Return(nil).Once()
			h.mockRepository.EXPECT().
				UpdateByID(mock.Anything, mock.AnythingOfType("*domain.Appeal")).
				Return(nil).
				Run(func(_ context.Context, a *domain.Appeal) {
					s.NotNil(a.Grant, "Grant should be set before UpdateByID is called")
				}).Once()

			err := h.service.Create(context.Background(), []*domain.Appeal{input}, options...)

			s.NoError(err)
			s.Equal(resolvedPolicy.ID, input.PolicyID)
			s.Equal(resolved, input.PolicyVersion)
			s.Equal("test-approval", input.Approvals[0].Name)
			s.Equal(expectedPermissions, input.Permissions)

			time.Sleep(time.Millisecond)
			h.assertExpectations(s.T())
		}
		s.Run("uses the pinned version of a named child policy", func() {
			testNamedPolicy(true, 99, 99)
		})
		s.Run("uses the latest version of a named child policy when version is omitted", func() {
			testNamedPolicy(true, 0, 100)
		})
		s.Run("uses the provider policy for an ordinary appeal", func() {
			testNamedPolicy(false, 0, 1)
		})
	})
}

func (s *ServiceTestSuite) TestCreate__WithExistingAppealAndWithAutoApprovalSteps() {
	h := newServiceTestHelper()

	appeal.TimeNow = func() time.Time {
		return timeNow
	}

	accountID := "test@email.com"
	resourceIDs := []string{"1"}
	resources := []*domain.Resource{
		{
			ID:           "1",
			Type:         "resource_type_1",
			ProviderType: "provider_type",
			ProviderURN:  "provider1",
			Details: map[string]interface{}{
				"owner": []string{"resource.owner@email.com"},
			},
		},
	}

	providers := []*domain.Provider{
		{
			ID:   "1",
			Type: "provider_type",
			URN:  "provider1",
			Config: &domain.ProviderConfig{
				Appeal: &domain.AppealConfig{
					AllowPermanentAccess:         true,
					AllowActiveAccessExtensionIn: "24h",
				},
				Resources: []*domain.ResourceConfig{
					{
						Type: "resource_type_1",
						Policy: &domain.PolicyConfig{
							ID:      "policy_1",
							Version: 1,
						},
						Roles: []*domain.Role{
							{
								ID:          "role_id",
								Permissions: []interface{}{"test-permission"},
							},
						},
					},
				},
			},
		},
	}

	expectedExistingAppeals := []*domain.Appeal{}
	currentActiveGrant := domain.Grant{
		ID:         "99",
		AccountID:  accountID,
		ResourceID: "1",
		Resource: &domain.Resource{
			ID:  "1",
			URN: "urn",
		},
		Role:   "role_id",
		Status: domain.AppealStatusApproved,
	}
	expectedExistingGrants := []domain.Grant{currentActiveGrant}

	policies := []*domain.Policy{
		{
			ID:      "policy_1",
			Version: 1,
			Steps: []*domain.Step{
				{
					Name:        "step_1",
					Strategy:    "auto",
					AllowFailed: false,
					ApproveIf:   "1==1",
				},
				{
					Name:        "step_2",
					Strategy:    "manual",
					When:        "1==0",
					AllowFailed: false,
					Approvers:   []string{"test-approver@email.com"},
				},
			},
			IAM: &domain.IAMConfig{
				Provider: "http",
				Config: map[string]interface{}{
					"url": "http://localhost",
				},
			},
		},
	}

	expectedCreatorUser := map[string]interface{}{
		"managers": []interface{}{"user.approver@email.com"},
	}
	// BulkUpsert is now called before Grant is prepared, so expectedAppealsInsertionParam should NOT have Grant
	expectedAppealsInsertionParam := []*domain.Appeal{
		{
			ResourceID:    resources[0].ID,
			Resource:      resources[0],
			PolicyID:      "policy_1",
			PolicyVersion: 1,
			Status:        domain.AppealStatusApproved,
			AccountID:     accountID,
			AccountType:   domain.DefaultAppealAccountType,
			CreatedBy:     accountID,
			Creator:       expectedCreatorUser,
			Role:          "role_id",
			Permissions:   []string{"test-permission"},
			Approvals: []*domain.Approval{
				{
					Name:          "step_1",
					Index:         0,
					Status:        domain.ApprovalStatusApproved,
					PolicyID:      "policy_1",
					PolicyVersion: 1,
				}, {
					Name:          "step_2",
					Index:         1,
					Status:        domain.ApprovalStatusSkipped,
					PolicyID:      "policy_1",
					PolicyVersion: 1,
					Approvers:     []string{"test-approver@email.com"},
				},
			},
			Grant: nil, // Grant is set after BulkUpsert in the new flow
		},
	}

	expectedResult := []*domain.Appeal{
		{
			ID:            "1",
			ResourceID:    "1",
			Resource:      resources[0],
			PolicyID:      "policy_1",
			PolicyVersion: 1,
			Status:        domain.AppealStatusApproved,
			AccountID:     accountID,
			AccountType:   domain.DefaultAppealAccountType,
			CreatedBy:     accountID,
			Creator:       expectedCreatorUser,
			Role:          "role_id",
			Permissions:   []string{"test-permission"},
			Approvals: []*domain.Approval{
				{
					ID:            "1",
					Name:          "step_1",
					Index:         0,
					Status:        domain.ApprovalStatusApproved,
					PolicyID:      "policy_1",
					PolicyVersion: 1,
				},
				{
					ID:            "2",
					Name:          "step_2",
					Index:         1,
					Status:        domain.ApprovalStatusSkipped,
					PolicyID:      "policy_1",
					PolicyVersion: 1,
					Approvers:     []string{"test-approver@email.com"},
				},
			},
			Grant: &domain.Grant{
				ResourceID:  "1",
				Status:      domain.GrantStatusActive,
				AccountID:   accountID,
				AccountType: domain.DefaultAppealAccountType,
				Role:        "role_id",
				Permissions: []string{"test-permission"},
				Resource:    resources[0],
			},
		},
	}

	appeals := []*domain.Appeal{
		{
			CreatedBy:  accountID,
			AccountID:  accountID,
			ResourceID: "1",
			Resource: &domain.Resource{
				ID:  "1",
				URN: "urn",
			},
			Role: "role_id",
		},
	}

	expectedResourceFilters := domain.ListResourcesFilter{IDs: resourceIDs}
	h.mockResourceService.EXPECT().Find(mock.Anything, expectedResourceFilters).Return(resources, nil).Once()
	h.mockProviderService.EXPECT().Find(mock.Anything, mock.Anything).Return(providers, nil).Once()
	h.mockPolicyService.EXPECT().Find(mock.Anything, mock.Anything).Return(policies, nil).Once()
	expectedExistingAppealsFilters := &domain.ListAppealsFilter{
		Statuses:   []string{domain.AppealStatusPending},
		AccountIDs: []string{accountID},
	}
	h.mockRepository.EXPECT().
		Find(h.ctxMatcher, expectedExistingAppealsFilters).
		Return(expectedExistingAppeals, nil).Once()
	h.mockGrantService.EXPECT().
		List(h.ctxMatcher, domain.ListGrantsFilter{
			Statuses:    []string{string(domain.GrantStatusActive)},
			AccountIDs:  []string{appeals[0].AccountID},
			ResourceIDs: []string{appeals[0].ResourceID},
			Roles:       []string{appeals[0].Role},
			OrderBy:     []string{"updated_at:desc"},
		}).
		Return(expectedExistingGrants, nil).Once()
	// duplicate call with slight change in filters but the code needs it in order to work. appeal create code needs to be refactored.
	h.mockProviderService.EXPECT().
		IsExclusiveRoleAssignment(h.ctxMatcher, mock.Anything, mock.Anything).
		Return(false).Once()
	h.mockGrantService.EXPECT().
		List(h.ctxMatcher, domain.ListGrantsFilter{
			Statuses:    []string{string(domain.GrantStatusActive)},
			AccountIDs:  []string{appeals[0].AccountID},
			ResourceIDs: []string{appeals[0].ResourceID},
			Roles:       []string{appeals[0].Role},
			Permissions: []string{"test-permission"},
		}).
		Return(expectedExistingGrants, nil).Once()
	h.mockProviderService.EXPECT().ValidateAppeal(mock.Anything, mock.Anything, mock.Anything, mock.Anything).Return(nil)
	h.mockProviderService.EXPECT().GetPermissions(mock.Anything, mock.Anything, mock.Anything, mock.Anything).
		Return([]interface{}{"test-permission"}, nil)
	h.mockIAMManager.EXPECT().ParseConfig(mock.Anything).Return(nil, nil)
	h.mockIAMManager.EXPECT().GetClient(mock.Anything).Return(h.mockIAMClient, nil)
	h.mockIAMClient.EXPECT().GetUser(accountID).Return(expectedCreatorUser, nil)

	preparedGrant := &domain.Grant{
		Status:      domain.GrantStatusActive,
		AccountID:   accountID,
		AccountType: domain.DefaultAppealAccountType,
		ResourceID:  "1",
		Role:        "role_id",
		Permissions: []string{"test-permission"},
	}
	h.mockGrantService.EXPECT().
		Prepare(h.ctxMatcher, mock.AnythingOfType("domain.Appeal")).
		Return(preparedGrant, nil).Once()
	h.mockGrantService.EXPECT().
		Revoke(h.ctxMatcher, currentActiveGrant.ID, domain.SystemActorName, appeal.RevokeReasonForExtension,
			mock.AnythingOfType("grant.Option"), mock.AnythingOfType("grant.Option"),
		).
		Return(preparedGrant, nil).Once()
	h.mockPolicyService.EXPECT().GetOne(mock.Anything, policies[0].ID, policies[0].Version).Return(policies[0], nil).Once()
	h.mockProviderService.EXPECT().GetDependencyGrants(mock.Anything, mock.AnythingOfType("domain.Grant")).Return(nil, nil).Once()
	h.mockProviderService.EXPECT().GrantAccess(mock.Anything, mock.Anything).Return(nil).Once()

	h.mockRepository.EXPECT().
		BulkUpsert(h.ctxMatcher, expectedAppealsInsertionParam).
		Return(nil).
		Run(func(_a0 context.Context, appeals []*domain.Appeal) {
			for i, a := range appeals {
				a.ID = expectedResult[i].ID
				for j, approval := range a.Approvals {
					approval.ID = expectedResult[i].Approvals[j].ID
				}
			}
		}).Once()
	h.mockRepository.EXPECT().
		UpdateByID(h.ctxMatcher, mock.AnythingOfType("*domain.Appeal")).
		Return(nil).
		Run(func(_a0 context.Context, a *domain.Appeal) {
			s.NotNil(a.Grant, "Grant should be set before UpdateByID is called")
			s.Equal(domain.GrantStatusActive, a.Grant.Status)
		}).Once()
	h.mockNotifier.EXPECT().Notify(h.ctxMatcher, mock.Anything).Return(nil).Once()
	h.mockAuditLogger.EXPECT().Log(h.ctxMatcher, appeal.AuditKeyBulkInsert, mock.Anything).Return(nil).Once()

	actualError := h.service.Create(context.Background(), appeals)
	time.Sleep(time.Millisecond)

	s.Nil(actualError)

	s.Require().NotNil(appeals[0].Grant)
	s.Equal(resources[0].ID, appeals[0].Grant.ResourceID)
	s.Equal(domain.GrantStatusActive, appeals[0].Grant.Status)
	s.Equal(accountID, appeals[0].Grant.AccountID)
	s.Equal(domain.DefaultAppealAccountType, appeals[0].Grant.AccountType)
	s.Equal("role_id", appeals[0].Grant.Role)
	s.Equal([]string{"test-permission"}, appeals[0].Grant.Permissions)
	s.Equal(resources[0], appeals[0].Grant.Resource)

	s.Equal(expectedResult, appeals)

	time.Sleep(time.Millisecond)
	h.assertExpectations(s.T())
}

func (s *ServiceTestSuite) TestCreate__WithAdditionalAppeals() {
	for _, tc := range []struct {
		name, createdBy, expected string
	}{
		{name: "inherit parent requestor", expected: "user@example.com"},
		{name: "inherit parent requestor for blank override", createdBy: "  ", expected: "user@example.com"},
		{name: "override child requestor", createdBy: " guardian@example.test ", expected: "guardian@example.test"},
	} {
		s.Run(tc.name, func() {
			s.checkAdditionalAppealRequestor(tc.createdBy, tc.expected)
		})
	}
}

func (s *ServiceTestSuite) checkAdditionalAppealRequestor(createdBy, expected string) {
	h := newServiceTestHelper()
	providerType := "test-provider-type"
	providerURN := "test-provider-urn"
	resourceType := "test-resource-type"
	targetResource := &domain.ResourceIdentifier{
		ID: "test-resource-id-2",
	}
	targetRole := "test-role-1"

	resources := []*domain.Resource{
		{
			ID:           "test-resource-id-1",
			URN:          "test-resource-urn-1",
			Type:         resourceType,
			ProviderType: providerType,
			ProviderURN:  providerURN,
		},
		{
			ID:           "test-resource-id-2",
			URN:          "test-resource-urn-2",
			Type:         resourceType,
			ProviderType: providerType,
			ProviderURN:  providerURN,
		},
	}
	policies := []*domain.Policy{
		{
			ID:      "test-policy-id-1",
			Version: 1,
			AppealConfig: &domain.PolicyAppealConfig{
				AllowOnBehalf: true,
			},
			Steps: []*domain.Step{
				{
					Name:      "test-step-1",
					Strategy:  domain.ApprovalStepStrategyAuto,
					ApproveIf: `true`,
				},
			},
			Requirements: []*domain.Requirement{
				{
					On: &domain.RequirementTrigger{
						Expression: `$appeal.resource.urn == "test-resource-urn-1"`,
					},
					Appeals: []*domain.AdditionalAppeal{
						{
							Resource:  targetResource,
							Role:      targetRole,
							CreatedBy: createdBy,
						},
					},
				},
			},
		},
	}
	providers := []*domain.Provider{
		{
			ID:   "test-provider-id",
			Type: providerType,
			URN:  providerURN,
			Config: &domain.ProviderConfig{
				Resources: []*domain.ResourceConfig{
					{
						Type: resourceType,
						Policy: &domain.PolicyConfig{
							ID:      policies[0].ID,
							Version: int(policies[0].Version),
						},
						Roles: []*domain.Role{
							{
								ID:          "test-role-1",
								Permissions: []interface{}{"test-permission-1"},
							},
						},
					},
				},
			},
		},
	}

	appealsPayload := []*domain.Appeal{
		{
			CreatedBy:  "user@example.com",
			AccountID:  "user@example.com",
			ResourceID: "test-resource-id-1",
			Resource: &domain.Resource{
				ID:           "test-resource-id-1",
				URN:          "test-resource-urn-1",
				Type:         resourceType,
				ProviderType: providerType,
				ProviderURN:  providerURN,
			},
			Role: "test-role-1",
		},
	}

	// 1.a main appeal creation
	expectedResourceFilters := domain.ListResourcesFilter{IDs: []string{appealsPayload[0].Resource.ID}}
	h.mockResourceService.EXPECT().Find(h.ctxMatcher, expectedResourceFilters).Return([]*domain.Resource{resources[0]}, nil).Once()
	h.mockProviderService.EXPECT().Find(h.ctxMatcher, mock.Anything).Return(providers, nil).Once()
	h.mockPolicyService.EXPECT().Find(h.ctxMatcher, mock.Anything).Return(policies, nil).Once()
	h.mockGrantService.EXPECT().List(h.ctxMatcher, mock.AnythingOfType("domain.ListGrantsFilter")).Return([]domain.Grant{}, nil).Once().Run(func(args mock.Arguments) {
		filter := args.Get(1).(domain.ListGrantsFilter)
		s.Equal([]string{appealsPayload[0].AccountID}, filter.AccountIDs)
		s.Equal([]string{appealsPayload[0].Resource.ID}, filter.ResourceIDs)
		s.Equal([]string{appealsPayload[0].Role}, filter.Roles)
	})
	h.mockRepository.EXPECT().Find(h.ctxMatcher, mock.AnythingOfType("*domain.ListAppealsFilter")).Return([]*domain.Appeal{}, nil).Once()
	h.mockProviderService.EXPECT().ValidateAppeal(h.ctxMatcher, appealsPayload[0], providers[0], policies[0]).Return(nil).Once()
	h.mockProviderService.EXPECT().GetPermissions(h.ctxMatcher, providers[0].Config, appealsPayload[0].Resource.Type, appealsPayload[0].Role).Return([]interface{}{"test-permission-1"}, nil).Once()
	h.mockGrantService.EXPECT().List(h.ctxMatcher, mock.AnythingOfType("domain.ListGrantsFilter")).Return([]domain.Grant{}, nil).Once().Run(func(args mock.Arguments) {
		filter := args.Get(1).(domain.ListGrantsFilter)
		s.Equal([]string{appealsPayload[0].AccountID}, filter.AccountIDs)
		s.Equal([]string{appealsPayload[0].Resource.ID}, filter.ResourceIDs)
	})
	expectedGrant := &domain.Grant{ID: "main-grant"}
	h.mockGrantService.EXPECT().Prepare(h.ctxMatcher, mock.AnythingOfType("domain.Appeal")).Return(expectedGrant, nil).Once().Run(func(args mock.Arguments) {
		appeal := args.Get(1).(domain.Appeal)
		s.Equal(appealsPayload[0].AccountID, appeal.AccountID)
		s.Equal(appealsPayload[0].Role, appeal.Role)
		s.Equal(appealsPayload[0].ResourceID, appeal.ResourceID)
		s.Equal(len(policies[0].Steps), len(appeal.Approvals))
	})
	h.mockPolicyService.EXPECT().GetOne(h.ctxMatcher, policies[0].ID, policies[0].Version).Return(policies[0], nil).Once()

	// 2.a additional appeal creation
	h.mockResourceService.EXPECT().Get(mock.AnythingOfType("*context.cancelCtx"), targetResource).Return(resources[1], nil).Once()
	expectedResourceFilters = domain.ListResourcesFilter{IDs: []string{resources[1].ID}}
	h.mockResourceService.EXPECT().Find(mock.AnythingOfType("*context.cancelCtx"), expectedResourceFilters).Return([]*domain.Resource{resources[1]}, nil).Once()
	h.mockProviderService.EXPECT().Find(mock.AnythingOfType("*context.cancelCtx"), mock.Anything).Return(providers, nil).Once()
	h.mockPolicyService.EXPECT().Find(mock.AnythingOfType("*context.cancelCtx"), mock.Anything).Return(policies, nil).Once()
	h.mockProviderService.EXPECT().
		IsExclusiveRoleAssignment(mock.Anything, mock.Anything, mock.Anything).
		Return(false).Once()
	h.mockGrantService.EXPECT().List(mock.AnythingOfType("*context.cancelCtx"), mock.AnythingOfType("domain.ListGrantsFilter")).Return([]domain.Grant{}, nil).Once().Run(func(args mock.Arguments) {
		filter := args.Get(1).(domain.ListGrantsFilter)
		s.Equal([]string{appealsPayload[0].AccountID}, filter.AccountIDs)
		s.Equal([]string{targetResource.ID}, filter.ResourceIDs)
		s.Equal([]string{targetRole}, filter.Roles)
	})
	h.mockRepository.EXPECT().Find(mock.AnythingOfType("*context.cancelCtx"), mock.AnythingOfType("*domain.ListAppealsFilter")).Return([]*domain.Appeal{}, nil).Once()
	h.mockProviderService.EXPECT().ValidateAppeal(mock.AnythingOfType("*context.cancelCtx"), mock.AnythingOfType("*domain.Appeal"), providers[0], policies[0]).Return(nil).Once().Run(func(args mock.Arguments) {
		appeal := args.Get(1).(*domain.Appeal)
		s.Equal(appealsPayload[0].AccountID, appeal.AccountID)
		s.Equal(targetRole, appeal.Role)
		s.Equal(targetResource.ID, appeal.ResourceID)
	})
	h.mockProviderService.EXPECT().GetPermissions(mock.AnythingOfType("*context.cancelCtx"), providers[0].Config, resourceType, targetRole).Return([]interface{}{"test-permission-1"}, nil).Once()
	h.mockProviderService.EXPECT().
		IsExclusiveRoleAssignment(mock.Anything, mock.Anything, mock.Anything).
		Return(false).Once()
	h.mockGrantService.EXPECT().List(mock.AnythingOfType("*context.cancelCtx"), mock.AnythingOfType("domain.ListGrantsFilter")).Return([]domain.Grant{}, nil).Once().Run(func(args mock.Arguments) {
		filter := args.Get(1).(domain.ListGrantsFilter)
		s.Equal([]string{appealsPayload[0].AccountID}, filter.AccountIDs)
		s.Equal([]string{targetResource.ID}, filter.ResourceIDs)
	})
	expectedAdditionalGrant := &domain.Grant{ID: "additional-grant"}
	h.mockGrantService.EXPECT().Prepare(mock.AnythingOfType("*context.cancelCtx"), mock.AnythingOfType("domain.Appeal")).Return(expectedAdditionalGrant, nil).Once().Run(func(args mock.Arguments) {
		appeal := args.Get(1).(domain.Appeal)
		s.Equal(appealsPayload[0].AccountID, appeal.AccountID)
		s.Equal(targetRole, appeal.Role)
		s.Equal(targetResource.ID, appeal.ResourceID)
		s.Equal(len(policies[0].Steps), len(appeal.Approvals))
	})
	h.mockPolicyService.EXPECT().GetOne(mock.AnythingOfType("*context.cancelCtx"), policies[0].ID, policies[0].Version).Return(policies[0], nil).Once()

	// 2.b grant access for the additional appeal
	h.mockProviderService.EXPECT().GetDependencyGrants(mock.Anything, mock.AnythingOfType("domain.Grant")).Return(nil, nil).Once()
	h.mockProviderService.EXPECT().GrantAccess(mock.AnythingOfType("*context.cancelCtx"), mock.AnythingOfType("domain.Grant")).Return(nil).Once().Run(func(args mock.Arguments) {
		grant := args.Get(1).(domain.Grant)
		s.Equal(expectedAdditionalGrant.ID, grant.ID)
	})
	h.mockRepository.EXPECT().BulkUpsert(mock.AnythingOfType("*context.cancelCtx"), mock.AnythingOfType("[]*domain.Appeal")).Return(nil).Once().Run(func(args mock.Arguments) {
		appeals := args.Get(1).([]*domain.Appeal)
		appeal := appeals[0]
		s.Equal(targetResource.ID, appeal.Resource.ID)
		s.Equal(expected, appeal.CreatedBy)
		s.Equal(appealsPayload[0].AccountID, appeal.AccountID)
	})
	// UpdateByID is called for auto-approved additional appeals to update grant information
	h.mockRepository.EXPECT().
		UpdateByID(mock.AnythingOfType("*context.cancelCtx"), mock.AnythingOfType("*domain.Appeal")).
		Return(nil).
		Run(func(_ context.Context, a *domain.Appeal) {
			// Verify that Grant is set when UpdateByID is called
			s.NotNil(a.Grant, "Grant should be set before UpdateByID is called for additional appeal")
		}).Once()
	h.mockAuditLogger.EXPECT().Log(h.ctxMatcher, appeal.AuditKeyBulkInsert, mock.Anything).Return(nil).Once()
	h.mockNotifier.EXPECT().Notify(h.ctxMatcher, mock.Anything).Return(nil).Once()

	// 1.b grant access for the main appeal
	h.mockProviderService.EXPECT().GetDependencyGrants(mock.Anything, mock.AnythingOfType("domain.Grant")).Return(nil, nil).Once()
	h.mockProviderService.EXPECT().GrantAccess(h.ctxMatcher, mock.AnythingOfType("domain.Grant")).Return(nil).Once().Run(func(args mock.Arguments) {
		grant := args.Get(1).(domain.Grant)
		s.Equal(expectedGrant.ID, grant.ID)
	})
	h.mockRepository.EXPECT().BulkUpsert(h.ctxMatcher, mock.AnythingOfType("[]*domain.Appeal")).Return(nil).Once().Run(func(args mock.Arguments) {
		appeals := args.Get(1).([]*domain.Appeal)
		appeal := appeals[0]
		s.Equal(appealsPayload[0].Resource.ID, appeal.Resource.ID)
		s.Equal("user@example.com", appeal.CreatedBy)
	})
	h.mockRepository.EXPECT().
		UpdateByID(h.ctxMatcher, mock.AnythingOfType("*domain.Appeal")).
		Return(nil).
		Run(func(_ context.Context, a *domain.Appeal) {
			s.NotNil(a.Grant, "Grant should be set before UpdateByID is called for main appeal")
		}).Once()
	h.mockAuditLogger.EXPECT().Log(h.ctxMatcher, appeal.AuditKeyBulkInsert, mock.Anything).Return(nil).Once()
	h.mockNotifier.EXPECT().Notify(h.ctxMatcher, mock.Anything).Return(nil).Once()

	err := h.service.Create(context.Background(), appealsPayload)
	time.Sleep(time.Millisecond)

	s.NoError(err)

	time.Sleep(time.Millisecond)
	h.assertExpectations(s.T())
}

func (s *ServiceTestSuite) TestCreate__WithAppealMetadata() {
	h := newServiceTestHelper()
	defer h.assertExpectations(s.T())
	accountID := "test@email.com"

	expectedUserDetails := map[string]interface{}{
		"managers": []interface{}{"user.approver@email.com"},
		"name":     "test-name",
		"role":     "test-role-1",
		"roles":    []interface{}{"test-role-1", "test-role-2"},
	}
	testServer := http.NewServeMux()
	testServer.HandleFunc(fmt.Sprintf("/users/%s", accountID), func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		resp, _ := json.Marshal(expectedUserDetails)
		w.Write(resp)
	})
	ts := httptest.NewServer(testServer)

	resources := []*domain.Resource{
		{
			ID:           "1",
			Type:         "resource_type_1",
			ProviderType: "provider_type",
			ProviderURN:  "provider1",
			Details: map[string]interface{}{
				"owner": []string{"resource.owner@email.com"},
			},
		},
	}
	providers := []*domain.Provider{
		{
			ID:   "1",
			Type: "provider_type",
			URN:  "provider1",
			Config: &domain.ProviderConfig{
				Appeal: &domain.AppealConfig{
					AllowPermanentAccess:         true,
					AllowActiveAccessExtensionIn: "24h",
				},
				Resources: []*domain.ResourceConfig{
					{
						Type: "resource_type_1",
						Policy: &domain.PolicyConfig{
							ID:      "policy_1",
							Version: 1,
						},
						Roles: []*domain.Role{
							{
								ID:          "role_id",
								Permissions: []interface{}{"test-permission-1"},
							},
						},
					},
				},
			},
		},
	}
	expDate := timeNow.Add(23 * time.Hour)
	expectedExistingAppeals := []*domain.Appeal{}
	expectedActiveGrants := []domain.Grant{
		{
			ID:         "99",
			AccountID:  accountID,
			ResourceID: "2",
			Resource: &domain.Resource{
				ID:  "2",
				URN: "urn",
			},
			Role:           "role_id",
			Status:         domain.GrantStatusActive,
			ExpirationDate: &expDate,
		},
	}
	policies := []*domain.Policy{
		{
			ID:      "policy_1",
			Version: 1,
			Steps: []*domain.Step{
				{
					Name:     "step_1",
					Strategy: "manual",
					Approvers: []string{
						"$appeal.resource.details.owner",
					},
				},
				{
					Name:     "step_2",
					Strategy: "manual",
					Approvers: []string{
						fmt.Sprintf("$appeal.details.%s.creator.managers", domain.ReservedDetailsKeyPolicyMetadata),
					},
				},
			},
			AppealConfig: &domain.PolicyAppealConfig{
				MetadataSources: map[string]*domain.AppealMetadataSource{
					"creator": {
						Type: "http",
						Config: map[string]interface{}{
							"url": fmt.Sprintf(`"%s/users/" + $appeal.created_by`, ts.URL),
						},
						Value: map[string]interface{}{
							"managers": "$response.body.managers",
						},
					},
				},
			},
		},
	}
	expectedAppealsInsertionParam := []*domain.Appeal{
		{
			ResourceID:    resources[0].ID,
			Resource:      resources[0],
			PolicyID:      "policy_1",
			PolicyVersion: 1,
			Status:        domain.AppealStatusPending,
			AccountID:     accountID,
			AccountType:   domain.DefaultAppealAccountType,
			CreatedBy:     accountID,
			Role:          "role_id",
			Permissions:   []string{"test-permission-1"},
			Approvals: []*domain.Approval{
				{
					Name:          "step_1",
					Index:         0,
					Status:        domain.ApprovalStatusPending,
					PolicyID:      "policy_1",
					PolicyVersion: 1,
					Approvers:     []string{"resource.owner@email.com"},
				},
				{
					Name:          "step_2",
					Index:         1,
					Status:        domain.ApprovalStatusBlocked,
					PolicyID:      "policy_1",
					PolicyVersion: 1,
					Approvers:     []string{"user.approver@email.com"},
				},
			},
			Description: "The answer is 42",
			Details: map[string]interface{}{
				domain.ReservedDetailsKeyPolicyMetadata: map[string]interface{}{
					"creator": map[string]interface{}{
						"managers": []interface{}{"user.approver@email.com"},
					},
				},
			},
		},
	}
	expectedResult := []*domain.Appeal{
		{
			ID:            "1",
			ResourceID:    "1",
			Resource:      resources[0],
			PolicyID:      "policy_1",
			PolicyVersion: 1,
			Status:        domain.AppealStatusPending,
			AccountID:     accountID,
			AccountType:   domain.DefaultAppealAccountType,
			CreatedBy:     accountID,
			Role:          "role_id",
			Permissions:   []string{"test-permission-1"},
			Approvals: []*domain.Approval{
				{
					ID:            "1",
					Name:          "step_1",
					Index:         0,
					Status:        domain.ApprovalStatusPending,
					PolicyID:      "policy_1",
					PolicyVersion: 1,
					Approvers:     []string{"resource.owner@email.com"},
				},
				{
					ID:            "2",
					Name:          "step_2",
					Index:         1,
					Status:        domain.ApprovalStatusBlocked,
					PolicyID:      "policy_1",
					PolicyVersion: 1,
					Approvers:     []string{"user.approver@email.com"},
				},
			},
			Description: "The answer is 42",
			Details: map[string]interface{}{
				domain.ReservedDetailsKeyPolicyMetadata: map[string]interface{}{
					"creator": map[string]interface{}{
						"managers": []interface{}{"user.approver@email.com"},
					},
				},
			},
		},
	}

	expectedResourceFilters := domain.ListResourcesFilter{IDs: []string{resources[0].ID}}
	h.mockResourceService.EXPECT().
		Find(mock.Anything, expectedResourceFilters).
		Return(resources, nil).Once()
	h.mockProviderService.EXPECT().
		Find(mock.Anything, mock.Anything).Return(providers, nil).Once()
	h.mockPolicyService.EXPECT().
		Find(mock.Anything, mock.Anything).Return(policies, nil).Once()
	expectedExistingAppealsFilters := &domain.ListAppealsFilter{
		Statuses:   []string{domain.AppealStatusPending},
		AccountIDs: []string{"test@email.com"},
	}
	h.mockRepository.EXPECT().
		Find(mock.MatchedBy(func(ctx context.Context) bool { return true }), expectedExistingAppealsFilters).
		Return(expectedExistingAppeals, nil).Once()
	h.mockGrantService.EXPECT().
		List(mock.MatchedBy(func(ctx context.Context) bool { return true }), domain.ListGrantsFilter{
			Statuses:    []string{string(domain.GrantStatusActive)},
			AccountIDs:  []string{accountID},
			ResourceIDs: []string{"1"},
			Roles:       []string{"role_id"},
			OrderBy:     []string{"updated_at:desc"},
		}).
		Return(expectedActiveGrants, nil).Once()
	h.mockProviderService.EXPECT().
		ValidateAppeal(mock.Anything, mock.Anything, mock.Anything, mock.Anything).
		Return(nil)
	h.mockProviderService.EXPECT().
		GetPermissions(mock.Anything, mock.Anything, mock.AnythingOfType("string"), "role_id").
		Return([]interface{}{"test-permission-1"}, nil)

	h.mockRepository.EXPECT().
		BulkUpsert(mock.MatchedBy(func(ctx context.Context) bool { return true }), expectedAppealsInsertionParam).
		Return(nil).
		Run(func(_a0 context.Context, appeals []*domain.Appeal) {
			for i, a := range appeals {
				a.ID = expectedResult[i].ID
				for j, approval := range a.Approvals {
					approval.ID = expectedResult[i].Approvals[j].ID
				}
			}
		}).
		Once()
	h.mockNotifier.EXPECT().
		Notify(mock.MatchedBy(func(ctx context.Context) bool { return true }), mock.Anything).
		Return(nil).Once()
	h.mockAuditLogger.EXPECT().
		Log(mock.Anything, appeal.AuditKeyBulkInsert, mock.Anything).
		Return(nil).Once()

	appeals := []*domain.Appeal{
		{
			CreatedBy:  accountID,
			AccountID:  accountID,
			ResourceID: "1",
			Resource: &domain.Resource{
				ID:  "1",
				URN: "urn",
			},
			Role:        "role_id",
			Description: "The answer is 42",
		},
	}
	actualError := h.service.Create(context.Background(), appeals)

	s.Nil(actualError)
	s.Equal(expectedResult, appeals)
	time.Sleep(time.Millisecond)
	h.assertExpectations(s.T())
}

func (s *ServiceTestSuite) TestPatch() {
	appealID := uuid.New().String()
	s.Run("should return error if got error from appeal repository on GetByID", func() {
		h := newServiceTestHelper()
		defer h.assertExpectations(s.T())
		expectedError := fmt.Errorf("error from repository layer")

		h.mockRepository.EXPECT().GetByID(mock.Anything, appealID).Return(nil, expectedError).Once()
		actualError := h.service.Patch(context.Background(), &domain.Appeal{ID: appealID})

		s.ErrorIs(actualError, expectedError)
	})

	s.Run("should return error if appeal status is not pending", func() {
		h := newServiceTestHelper()
		defer h.assertExpectations(s.T())

		resAppeal := &domain.Appeal{
			Status: domain.AppealStatusCanceled,
		}

		h.mockRepository.EXPECT().GetByID(mock.Anything, appealID).Return(resAppeal, nil).Once()
		err := h.service.Patch(context.Background(), &domain.Appeal{ID: appealID})

		s.ErrorIs(err, appeal.ErrAppealStatusInvalid)
	})

	s.Run("should return error if no field is changed", func() {
		a := &domain.Appeal{
			ID:          appealID,
			ResourceID:  "1",
			Status:      domain.AppealStatusPending,
			AccountID:   "1",
			AccountType: domain.DefaultAppealAccountType,
			Role:        "viewer",
			Options: &domain.AppealOptions{
				Duration: "1d",
			},
			Description: "test-appeal",
			Details: map[string]interface{}{
				domain.ReservedDetailsKeyPolicyQuestions: map[string]string{
					"dataRequirement": "test edit appeal",
				},
				"__original_account": map[string]string{
					"account_id":   "xxxx",
					"account_type": "gitlab_user_id",
				},
				domain.ReservedDetailsKeyPolicyMetadata: map[string]interface{}{
					"resource_owners": []string{"xyz@gojek.com"},
				},
			},
		}

		reqAppeal := &domain.Appeal{
			ID: appealID,
			Details: map[string]interface{}{
				domain.ReservedDetailsKeyPolicyQuestions: map[string]string{
					"dataRequirement": "test edit appeal",
				},
				"__original_account": map[string]string{
					"account_id":   "xxxx",
					"account_type": "gitlab_user_id",
				},
			},
		}

		h := newServiceTestHelper()
		defer h.assertExpectations(s.T())

		h.mockRepository.EXPECT().GetByID(mock.Anything, appealID).Return(a, nil).Once()
		err := h.service.Patch(context.Background(), reqAppeal)

		s.ErrorIs(err, appeal.ErrNoChanges)
	})

	s.Run("should return error if got error from resource service", func() {
		h := newServiceTestHelper()
		defer h.assertExpectations(s.T())
		expectedError := fmt.Errorf("error getting resource: %w", errors.New("resource service error"))
		expectedProviders := []*domain.Provider{}
		expectedPolicies := []*domain.Policy{}
		expectedAppeals := []*domain.Appeal{}
		h.mockRepository.EXPECT().GetByID(mock.Anything, appealID).Return(&domain.Appeal{ID: appealID, ResourceID: "1", Status: domain.AppealStatusPending, Options: &domain.AppealOptions{}}, nil).Once()
		h.mockResourceService.EXPECT().Get(mock.Anything, mock.Anything).Return(nil, expectedError).Once()
		h.mockProviderService.EXPECT().Find(mock.Anything, mock.Anything).Return(expectedProviders, nil).Once()
		h.mockPolicyService.EXPECT().Find(mock.Anything, mock.Anything).Return(expectedPolicies, nil).Once()
		h.mockRepository.EXPECT().
			Find(h.ctxMatcher, mock.Anything).
			Return(expectedAppeals, nil).Once()

		actualError := h.service.Patch(context.Background(), &domain.Appeal{ID: appealID, Options: &domain.AppealOptions{Duration: "1d"}})
		s.ErrorIs(actualError, expectedError)
	})

	s.Run("should return error if got error from provider service", func() {
		h := newServiceTestHelper()
		defer h.assertExpectations(s.T())
		expectedError := fmt.Errorf("error getting providers map: %w", errors.New("resource service error"))
		expectedResource := &domain.Resource{}
		expectedPolicies := []*domain.Policy{}
		expectedAppeals := []*domain.Appeal{}
		h.mockRepository.EXPECT().GetByID(mock.Anything, appealID).Return(&domain.Appeal{ID: appealID, ResourceID: "1", Status: domain.AppealStatusPending, Options: &domain.AppealOptions{}}, nil).Once()
		h.mockResourceService.EXPECT().Get(mock.Anything, mock.Anything).Return(expectedResource, nil).Once()
		h.mockProviderService.EXPECT().Find(mock.Anything, mock.Anything).Return(nil, expectedError).Once()
		h.mockPolicyService.EXPECT().Find(mock.Anything, mock.Anything).Return(expectedPolicies, nil).Once()
		h.mockRepository.EXPECT().
			Find(h.ctxMatcher, mock.Anything).
			Return(expectedAppeals, nil).Once()

		actualError := h.service.Patch(context.Background(), &domain.Appeal{ID: appealID, Options: &domain.AppealOptions{Duration: "1d"}})
		s.ErrorIs(actualError, expectedError)
	})

	s.Run("should return error if got error from policy service", func() {
		h := newServiceTestHelper()
		defer h.assertExpectations(s.T())
		expectedError := fmt.Errorf("error getting policies map: %w", errors.New("resource service error"))
		expectedResource := &domain.Resource{}
		expectedProviders := []*domain.Provider{}
		expectedAppeals := []*domain.Appeal{}
		h.mockRepository.EXPECT().GetByID(mock.Anything, appealID).Return(&domain.Appeal{ID: appealID, ResourceID: "1", Status: domain.AppealStatusPending, Options: &domain.AppealOptions{}}, nil).Once()
		h.mockResourceService.EXPECT().Get(mock.Anything, mock.Anything).Return(expectedResource, nil).Once()
		h.mockProviderService.EXPECT().Find(mock.Anything, mock.Anything).Return(expectedProviders, nil).Once()
		h.mockPolicyService.EXPECT().Find(mock.Anything, mock.Anything).Return(nil, expectedError).Once()
		h.mockRepository.EXPECT().
			Find(h.ctxMatcher, mock.Anything).
			Return(expectedAppeals, nil).Once()

		actualError := h.service.Patch(context.Background(), &domain.Appeal{ID: appealID, Options: &domain.AppealOptions{Duration: "1d"}})
		s.ErrorIs(actualError, expectedError)
	})

	s.Run("should return error if got error from repository while fetching pending appeals", func() {
		h := newServiceTestHelper()
		defer h.assertExpectations(s.T())
		expectedError := fmt.Errorf("error while listing pending appeals: %w", errors.New("resource service error"))
		expectedResource := &domain.Resource{}
		expectedProviders := []*domain.Provider{}
		expectedPolicies := []*domain.Policy{}
		h.mockRepository.EXPECT().GetByID(mock.Anything, appealID).Return(&domain.Appeal{ID: appealID, ResourceID: "1", Status: domain.AppealStatusPending, Options: &domain.AppealOptions{}}, nil).Once()
		h.mockResourceService.EXPECT().Get(mock.Anything, mock.Anything).Return(expectedResource, nil).Once()
		h.mockProviderService.EXPECT().Find(mock.Anything, mock.Anything).Return(expectedProviders, nil).Once()
		h.mockPolicyService.EXPECT().Find(mock.Anything, mock.Anything).Return(expectedPolicies, nil).Once()
		h.mockRepository.EXPECT().
			Find(h.ctxMatcher, mock.Anything).
			Return(nil, expectedError).Once()

		actualError := h.service.Patch(context.Background(), &domain.Appeal{ID: appealID, Options: &domain.AppealOptions{Duration: "1d"}})
		s.ErrorIs(actualError, expectedError)
	})

	s.Run("should return error for updating appeal with invalid values", func() {
		testProvider := &domain.Provider{
			ID:   "1",
			Type: "provider_type",
			URN:  "provider_urn",
			Config: &domain.ProviderConfig{
				Appeal: &domain.AppealConfig{
					AllowPermanentAccess: false,
				},
				Resources: []*domain.ResourceConfig{
					{
						Type: "resource_type",
						Policy: &domain.PolicyConfig{
							ID:      "policy_id",
							Version: 1,
						},
						Roles: []*domain.Role{
							{
								ID: "role_1",
							},
						},
					},
				},
			},
		}

		expDate := timeNow.Add(24 * time.Hour)
		testPolicies := []*domain.Policy{{ID: "policy_id", Version: 1}}

		testCases := []struct {
			name                          string
			reqAppeal                     *domain.Appeal
			existingAppeal                *domain.Appeal
			resource                      *domain.Resource
			providers                     []*domain.Provider
			policies                      []*domain.Policy
			pendingAppeals                []*domain.Appeal
			activeGrants                  []domain.Grant
			callMockValidateAppeal        bool
			expectedAppealValidationError error
			callMockGetPermissions        bool
			expectedError                 error
		}{
			{
				name: "updating  appeal for other normal user with allow_on_behalf=false",
				reqAppeal: &domain.Appeal{
					ID:        appealID,
					AccountID: "addOnBehalfApprovedNotification-user2",
				},
				existingAppeal: &domain.Appeal{
					ID:         appealID,
					CreatedBy:  "addOnBehalfApprovedNotification-user",
					AccountID:  "addOnBehalfApprovedNotification-user",
					ResourceID: "1",
					Role:       "addOnBehalfApprovedNotification-role",
					Status:     domain.AppealStatusPending,
				},
				pendingAppeals: []*domain.Appeal{},
				resource: &domain.Resource{
					ID:           "1",
					ProviderType: testProvider.Type,
					ProviderURN:  testProvider.URN,
					Type:         "resource_type",
				},
				providers:              []*domain.Provider{testProvider},
				policies:               []*domain.Policy{{ID: "policy_id", Version: 1, AppealConfig: &domain.PolicyAppealConfig{AllowOnBehalf: false}}},
				callMockValidateAppeal: true,
				callMockGetPermissions: true,
				expectedError:          appeal.ErrCannotCreateAppealForOtherUser,
			},
			{
				name: "duplicate appeal",
				pendingAppeals: []*domain.Appeal{{
					CreatedBy:  "test-user",
					AccountID:  "test-user",
					ResourceID: "2",
					Role:       "test-role",
					Status:     domain.AppealStatusPending,
				}},
				resource: &domain.Resource{
					ID:           "2",
					ProviderType: testProvider.Type,
					ProviderURN:  testProvider.URN,
					Type:         "resource_type",
				},
				providers: []*domain.Provider{testProvider},
				policies:  []*domain.Policy{{ID: "policy_id", Version: 1, AppealConfig: &domain.PolicyAppealConfig{AllowOnBehalf: false}}},
				reqAppeal: &domain.Appeal{
					ID:         appealID,
					ResourceID: "2",
				},
				existingAppeal: &domain.Appeal{
					ID:         appealID,
					CreatedBy:  "test-user",
					AccountID:  "test-user",
					ResourceID: "1",
					Role:       "test-role",
					Status:     domain.AppealStatusPending,
				},
				expectedError: appeal.ErrAppealDuplicate,
			},
			{
				name:           "provider type not found",
				pendingAppeals: []*domain.Appeal{},
				resource: &domain.Resource{
					ID:           "1",
					ProviderType: "invalid_provider_type",
					ProviderURN:  "provider_urn",
				},
				providers: []*domain.Provider{testProvider},
				existingAppeal: &domain.Appeal{
					ID:         appealID,
					CreatedBy:  "addOnBehalfApprovedNotification-user",
					AccountID:  "addOnBehalfApprovedNotification-user",
					ResourceID: "1",
					Role:       "addOnBehalfApprovedNotification-role",
					Status:     domain.AppealStatusPending,
				},
				reqAppeal: &domain.Appeal{
					ID:         appealID,
					ResourceID: "2",
				},
				expectedError: appeal.ErrProviderNotFound,
			},
			{
				name:           "provider urn not found",
				pendingAppeals: []*domain.Appeal{},
				resource: &domain.Resource{
					ID:           "1",
					ProviderType: "provider_type",
					ProviderURN:  "invalid_provider_urn",
				},
				providers: []*domain.Provider{testProvider},
				existingAppeal: &domain.Appeal{
					ID:         appealID,
					CreatedBy:  "addOnBehalfApprovedNotification-user",
					AccountID:  "addOnBehalfApprovedNotification-user",
					ResourceID: "1",
					Role:       "addOnBehalfApprovedNotification-role",
					Status:     domain.AppealStatusPending,
				},
				reqAppeal: &domain.Appeal{
					ID:         appealID,
					ResourceID: "2",
				},
				expectedError: appeal.ErrProviderNotFound,
			},
			{
				name: "user still have active grant for the updated resource",
				resource: &domain.Resource{
					ID:           "1",
					Type:         "resource_type",
					ProviderType: testProvider.Type,
					ProviderURN:  testProvider.URN,
				},
				activeGrants: []domain.Grant{{
					AccountID:  "test-user",
					ResourceID: "1",
					Role:       "test-role",
					Status:     domain.GrantStatusActive,
				}},
				policies: testPolicies,
				reqAppeal: &domain.Appeal{
					ID:         appealID,
					ResourceID: "1",
				},
				existingAppeal: &domain.Appeal{
					ID:         appealID,
					CreatedBy:  "test-user",
					AccountID:  "test-user",
					ResourceID: "2",
					Role:       "test-role",
					Status:     domain.AppealStatusPending,
				},
				providers:     []*domain.Provider{testProvider},
				expectedError: appeal.ErrAppealFoundActiveGrant,
			},
			{
				name: "invalid extension duration",
				resource: &domain.Resource{
					ID:           "1",
					Type:         "resource_type",
					ProviderType: testProvider.Type,
					ProviderURN:  testProvider.URN,
				},
				activeGrants: []domain.Grant{{
					AccountID:  "test-user",
					ResourceID: "1",
					Role:       "test-role",
					Status:     domain.GrantStatusActive,
				}},
				reqAppeal: &domain.Appeal{
					ID: appealID,
					Options: &domain.AppealOptions{
						Duration: "72h",
					},
				},
				existingAppeal: &domain.Appeal{
					ID:         appealID,
					CreatedBy:  "test-user",
					AccountID:  "test-user",
					ResourceID: "2",
					Role:       "test-role",
					Status:     domain.AppealStatusPending,
					Options: &domain.AppealOptions{
						Duration: "24h",
					},
				},
				policies: testPolicies,
				providers: []*domain.Provider{{
					ID:   "1",
					Type: testProvider.Type,
					URN:  testProvider.URN,
					Config: &domain.ProviderConfig{
						Appeal: &domain.AppealConfig{
							AllowActiveAccessExtensionIn: "invalid",
						},
						Resources: testProvider.Config.Resources,
					},
				}},
				expectedError: appeal.ErrAppealInvalidExtensionDuration,
			},
			{
				name: "extension not eligible",
				resource: &domain.Resource{
					ID:           "1",
					Type:         "resource_type",
					ProviderType: testProvider.Type,
					ProviderURN:  testProvider.URN,
				},
				activeGrants: []domain.Grant{{
					AccountID:      "test-user",
					ResourceID:     "1",
					Role:           "test-role",
					Status:         domain.GrantStatusActive,
					ExpirationDate: &expDate,
				}},
				reqAppeal: &domain.Appeal{
					ID: appealID,
					Options: &domain.AppealOptions{
						Duration: "72h",
					},
				},
				existingAppeal: &domain.Appeal{
					ID:         appealID,
					CreatedBy:  "test-user",
					AccountID:  "test-user",
					ResourceID: "1",
					Role:       "test-role",
					Status:     domain.AppealStatusPending,
					Options: &domain.AppealOptions{
						Duration: "24h",
					},
				},
				policies: testPolicies,
				providers: []*domain.Provider{{
					ID:   "1",
					Type: testProvider.Type,
					URN:  testProvider.URN,
					Config: &domain.ProviderConfig{
						Appeal: &domain.AppealConfig{
							AllowActiveAccessExtensionIn: "23h",
						},
						Resources: testProvider.Config.Resources,
					},
				}},
				expectedError: appeal.ErrGrantNotEligibleForExtension,
			},
			{
				name: "invalid duration value",
				resource: &domain.Resource{
					ID:           "1",
					ProviderType: "provider_type",
					ProviderURN:  "provider_urn",
					Type:         "resource_type",
				},
				policies:                      testPolicies,
				providers:                     []*domain.Provider{testProvider},
				callMockValidateAppeal:        true,
				expectedAppealValidationError: provider.ErrAppealValidationInvalidDurationValue,
				existingAppeal: &domain.Appeal{
					ID:         appealID,
					ResourceID: "2",
					Options: &domain.AppealOptions{
						Duration: "24h",
					},
					Status: domain.AppealStatusPending,
				},
				reqAppeal: &domain.Appeal{
					ID:         appealID,
					ResourceID: "1",
					Options: &domain.AppealOptions{
						Duration: "invalid-duration",
					},
				},
				expectedError: provider.ErrAppealValidationInvalidDurationValue,
			},
			{
				name: "invalid role",
				resource: &domain.Resource{
					ID:           "1",
					ProviderType: "provider_type",
					ProviderURN:  "provider_urn",
					Type:         "resource_type",
				},
				policies:                      testPolicies,
				providers:                     []*domain.Provider{testProvider},
				callMockValidateAppeal:        true,
				expectedAppealValidationError: provider.ErrInvalidRole,
				existingAppeal: &domain.Appeal{
					ID:         appealID,
					ResourceID: "1",
					Role:       "viewer",
					Status:     domain.AppealStatusPending,
				},
				reqAppeal: &domain.Appeal{
					ID:   appealID,
					Role: "invalid_role",
				},
				expectedError: appeal.ErrInvalidRole,
			},
			{
				name: "resource type not found",
				resource: &domain.Resource{
					ID:           "1",
					ProviderType: "provider_type",
					ProviderURN:  "provider_urn",
					Type:         "invalid_resource_type",
				},
				policies:  testPolicies,
				providers: []*domain.Provider{testProvider},
				existingAppeal: &domain.Appeal{
					ID:         appealID,
					ResourceID: "1",
					Status:     domain.ApprovalStatusPending,
				},
				reqAppeal: &domain.Appeal{
					ID:         appealID,
					ResourceID: "2",
				},
				expectedError: appeal.ErrInvalidResourceType,
			},
			{
				name: "policy id not found",
				resource: &domain.Resource{
					ID:           "1",
					ProviderType: "provider_type",
					ProviderURN:  "provider_urn",
					Type:         "resource_type",
				},
				providers: []*domain.Provider{testProvider},
				existingAppeal: &domain.Appeal{
					ID:         appealID,
					ResourceID: "1",
					Role:       "role_1",
					Options: &domain.AppealOptions{
						Duration: "24h",
					},
					Status: domain.ApprovalStatusPending,
				},
				reqAppeal: &domain.Appeal{
					ID:         appealID,
					ResourceID: "2",
				},
				expectedError: appeal.ErrPolicyNotFound,
			},
			{
				name: "policy version not found",
				resource: &domain.Resource{
					ID:           "1",
					ProviderType: "provider_type",
					ProviderURN:  "provider_urn",
					Type:         "resource_type",
				},
				providers: []*domain.Provider{testProvider},
				policies: []*domain.Policy{{
					ID: "policy_id",
				}},
				existingAppeal: &domain.Appeal{
					ID:         appealID,
					ResourceID: "2",
					Role:       "role_1",
					Options: &domain.AppealOptions{
						Duration: "24h",
					},
					Status: domain.ApprovalStatusPending,
				},
				reqAppeal: &domain.Appeal{
					ID:         appealID,
					ResourceID: "1",
				},
				expectedError: appeal.ErrPolicyNotFound,
			},
			{
				name: "appeal duration not found in policy appeal config",
				resource: &domain.Resource{
					ID:           "1",
					ProviderType: "provider_type",
					ProviderURN:  "provider_urn",
					Type:         "resource_type",
				},
				providers: []*domain.Provider{testProvider},
				policies: []*domain.Policy{{
					ID:      "policy_id",
					Version: uint(1),
					AppealConfig: &domain.PolicyAppealConfig{
						DurationOptions: []domain.AppealDurationOption{
							{Name: "1 Day", Value: "24h"},
							{Name: "3 Days", Value: "72h"},
							{Name: "90 Days", Value: "2160h"},
						},
					},
				}},
				callMockValidateAppeal: true,
				callMockGetPermissions: true,
				existingAppeal: &domain.Appeal{
					ID:            appealID,
					ResourceID:    "2",
					PolicyID:      "policy_id",
					PolicyVersion: uint(1),
					Options: &domain.AppealOptions{
						Duration: "24h",
					},
					Status: domain.ApprovalStatusPending,
				},
				reqAppeal: &domain.Appeal{
					ID:         appealID,
					ResourceID: "1",
					Options: &domain.AppealOptions{
						Duration: "100h",
					},
				},
				expectedError: appeal.ErrDurationNotAllowed,
			},
		}

		for _, tc := range testCases {
			s.Run(tc.name, func() {
				h := newServiceTestHelper()
				h.mockRepository.EXPECT().GetByID(mock.Anything, tc.reqAppeal.ID).Return(tc.existingAppeal, nil).Once()
				h.mockResourceService.EXPECT().
					Get(mock.Anything, mock.Anything).
					Return(tc.resource, nil).Once()
				h.mockProviderService.EXPECT().
					Find(mock.Anything, mock.Anything).
					Return(tc.providers, nil).Once()
				h.mockPolicyService.EXPECT().
					Find(mock.Anything, mock.Anything).
					Return(tc.policies, nil).Once()
				// getPoliciesMap now loads only the latest version per policy id, so a
				// pinned non-latest version (or a missing id) falls back to GetOne. The
				// negative "policy (id|version) not found" cases exercise that fallback.
				h.mockPolicyService.EXPECT().
					GetOne(mock.Anything, mock.Anything, mock.Anything).
					Return(nil, policy.ErrPolicyNotFound).Maybe()
				h.mockRepository.EXPECT().
					Find(h.ctxMatcher, mock.Anything).
					Return(tc.pendingAppeals, nil).Once()
				h.mockGrantService.EXPECT().
					List(h.ctxMatcher, mock.AnythingOfType("domain.ListGrantsFilter")).
					Return(tc.activeGrants, nil)
				if tc.callMockValidateAppeal {
					h.mockProviderService.EXPECT().
						ValidateAppeal(mock.Anything, mock.Anything, mock.Anything, mock.Anything).
						Return(tc.expectedAppealValidationError).Once()
				}
				if tc.callMockGetPermissions {
					h.mockProviderService.EXPECT().
						GetPermissions(mock.Anything, mock.Anything, mock.Anything, mock.Anything).
						Return([]interface{}{}, nil).Once()
				}

				actualError := h.service.Patch(context.Background(), tc.reqAppeal)

				s.Contains(actualError.Error(), tc.expectedError.Error())
			})
		}
	})

	s.Run("should return error if got error from repository on updating appeal", func() {
		h := newServiceTestHelper()
		defer h.assertExpectations(s.T())
		expectedResource := &domain.Resource{
			ID:           "1",
			Type:         "test-resource-type",
			ProviderType: "test-provider-type",
			ProviderURN:  "test-provider-urn",
		}
		expectedProviders := []*domain.Provider{
			{
				Type: "test-provider-type",
				URN:  "test-provider-urn",
				Config: &domain.ProviderConfig{
					Resources: []*domain.ResourceConfig{
						{
							Type: "test-resource-type",
							Policy: &domain.PolicyConfig{
								ID:      "123",
								Version: 1,
							},
						},
					},
				},
			},
		}
		expectedPolicies := []*domain.Policy{
			{
				ID:      "123",
				Version: 1,
			},
		}
		activeGrants := []domain.Grant{}
		expectedPendingAppeals := []*domain.Appeal{}
		h.mockRepository.EXPECT().GetByID(mock.Anything, appealID).Return(&domain.Appeal{ID: appealID, Status: domain.ApprovalStatusPending, ResourceID: "1", Options: &domain.AppealOptions{Duration: "72h"}}, nil).Once()
		h.mockResourceService.EXPECT().
			Get(mock.Anything, mock.Anything).
			Return(expectedResource, nil).Once()
		h.mockProviderService.EXPECT().
			Find(mock.Anything, mock.Anything).
			Return(expectedProviders, nil).Once()
		h.mockPolicyService.EXPECT().
			Find(mock.Anything, mock.Anything).
			Return(expectedPolicies, nil).Once()
		h.mockRepository.EXPECT().
			Find(h.ctxMatcher, mock.Anything).
			Return(expectedPendingAppeals, nil).Once()
		h.mockGrantService.EXPECT().
			List(h.ctxMatcher, mock.AnythingOfType("domain.ListGrantsFilter")).
			Return(activeGrants, nil)
		h.mockProviderService.EXPECT().
			ValidateAppeal(mock.Anything, mock.Anything, mock.Anything, mock.Anything).
			Return(nil).Once()
		h.mockRepository.EXPECT().UpdateByID(h.ctxMatcher, mock.Anything).
			Return(assert.AnError).Once()

		h.mockProviderService.EXPECT().
			GetPermissions(mock.Anything, mock.Anything, mock.Anything, mock.Anything).
			Return([]interface{}{}, nil).Once()

		actualError := h.service.Patch(context.Background(), &domain.Appeal{ID: appealID, Options: &domain.AppealOptions{Duration: "24h"}})
		s.ErrorIs(actualError, assert.AnError)
	})

	s.Run("should update appeal successfully", func() {
		accountID := "test@email.com"
		resources := []*domain.Resource{
			{
				ID:           "1",
				Type:         "resource_type_1",
				ProviderType: "provider_type",
				ProviderURN:  "provider1",
				Details: map[string]interface{}{
					"owner": []string{"resource.owner@email.com"},
				},
			},
			{
				ID:           "2",
				Type:         "resource_type_2",
				ProviderType: "provider_type",
				ProviderURN:  "provider1",
				Details: map[string]interface{}{
					"owner": []string{"resource.owner@email.com"},
				},
			},
		}
		providers := []*domain.Provider{
			{
				ID:   "1",
				Type: "provider_type",
				URN:  "provider1",
				Config: &domain.ProviderConfig{
					Appeal: &domain.AppealConfig{
						AllowPermanentAccess:         true,
						AllowActiveAccessExtensionIn: "24h",
					},
					Resources: []*domain.ResourceConfig{
						{
							Type: "resource_type_1",
							Policy: &domain.PolicyConfig{
								ID:      "policy_1",
								Version: 1,
							},
							Roles: []*domain.Role{
								{
									ID:          "role_id",
									Permissions: []interface{}{"test-permission-1"},
								},
							},
						},
						{
							Type: "resource_type_2",
							Policy: &domain.PolicyConfig{
								ID:      "policy_2",
								Version: 1,
							},
							Roles: []*domain.Role{
								{
									ID:          "role_id",
									Permissions: []interface{}{"test-permission-1"},
								},
							},
						},
					},
				},
			},
		}
		expDate := timeNow.Add(23 * time.Hour)
		expectedPendingAppeals := []*domain.Appeal{}
		expectedActiveGrants := []domain.Grant{
			{
				ID:         "99",
				AccountID:  accountID,
				ResourceID: "2",
				Resource: &domain.Resource{
					ID:  "2",
					URN: "urn",
				},
				Role:           "role_id",
				Status:         domain.GrantStatusActive,
				ExpirationDate: &expDate,
			},
		}
		policies := []*domain.Policy{
			{
				ID:      "policy_1",
				Version: 1,
				Steps: []*domain.Step{
					{
						Name:     "step_1",
						Strategy: "manual",
						Approvers: []string{
							"$appeal.resource.details.owner",
						},
					},
					{
						Name:     "step_2",
						Strategy: "manual",
						Approvers: []string{
							"$appeal.creator.managers",
							"$appeal.creator.managers", // test duplicate approvers
						},
					},
				},
				IAM: &domain.IAMConfig{
					Provider: "http",
					Config: map[string]interface{}{
						"url": "http://localhost",
					},
					Schema: map[string]string{
						"managers": `managers`,
						"name":     "name",
						"role":     `$response.roles[0].name`,
						"roles":    `map($response.roles, {#.name})`,
					},
				},
				AppealConfig: &domain.PolicyAppealConfig{AllowOnBehalf: true},
			},
			{
				ID:      "policy_2",
				Version: 1,
				Steps: []*domain.Step{
					{
						Name:     "step_1",
						Strategy: "manual",
						Approvers: []string{
							"$appeal.resource.details.owner",
						},
					},
					{
						Name:     "step_2",
						Strategy: "manual",
						Approvers: []string{
							`$appeal.creator != nil ? $appeal.creator.managers : "approver@example.com"`,
						},
					},
				},
				IAM: &domain.IAMConfig{
					Provider: "http",
					Config: map[string]interface{}{
						"url": "http://localhost",
					},
					Schema: map[string]string{
						"managers": `managers`,
						"name":     "name",
						"role":     `$response.roles[0].name`,
						"roles":    `map($response.roles, {#.name})`,
					},
				},
				AppealConfig: &domain.PolicyAppealConfig{
					AllowOnBehalf:              true,
					AllowCreatorDetailsFailure: true,
				},
			},
		}

		expectedCreatorUser := map[string]interface{}{
			"managers": []interface{}{"user.approver@email.com"},
			"name":     "test-name",
			"role":     "test-role-1",
			"roles":    []interface{}{"test-role-1", "test-role-2"},
		}

		testCases := []struct {
			name            string
			mockGetResource bool
			reqAppeal       *domain.Appeal
			existingAppeal  *domain.Appeal
		}{
			{
				name:            "should update description",
				mockGetResource: false,
				reqAppeal:       &domain.Appeal{ID: appealID, Description: "update appeal description"},
				existingAppeal: &domain.Appeal{
					ID:            appealID,
					ResourceID:    resources[0].ID,
					Resource:      resources[0],
					PolicyID:      "policy_1",
					PolicyVersion: 1,
					Status:        domain.AppealStatusPending,
					AccountID:     accountID,
					AccountType:   domain.DefaultAppealAccountType,
					CreatedBy:     accountID,
					Creator:       expectedCreatorUser,
					Role:          "role_id",
					Permissions:   []string{"test-permission-1"},
					Approvals: []*domain.Approval{
						{
							Name:          "step_1",
							Index:         0,
							Status:        domain.ApprovalStatusPending,
							PolicyID:      "policy_1",
							PolicyVersion: 1,
							Approvers:     []string{"resource.owner@email.com"},
						},
						{
							Name:          "step_2",
							Index:         1,
							Status:        domain.ApprovalStatusBlocked,
							PolicyID:      "policy_1",
							PolicyVersion: 1,
							Approvers:     []string{"user.approver@email.com"},
						},
					},
					Description: "The answer is 42",
				},
			},
			{
				name:            "should update appeal duration",
				mockGetResource: false,
				reqAppeal:       &domain.Appeal{ID: appealID, Options: &domain.AppealOptions{Duration: "72h"}},
				existingAppeal: &domain.Appeal{
					ID:            appealID,
					ResourceID:    resources[0].ID,
					Resource:      resources[0],
					PolicyID:      "policy_1",
					PolicyVersion: 1,
					Status:        domain.AppealStatusPending,
					AccountID:     accountID,
					AccountType:   domain.DefaultAppealAccountType,
					CreatedBy:     accountID,
					Creator:       expectedCreatorUser,
					Role:          "role_id",
					Permissions:   []string{"test-permission-1"},
					Approvals: []*domain.Approval{
						{
							Name:          "step_1",
							Index:         0,
							Status:        domain.ApprovalStatusPending,
							PolicyID:      "policy_1",
							PolicyVersion: 1,
							Approvers:     []string{"resource.owner@email.com"},
						},
						{
							Name:          "step_2",
							Index:         1,
							Status:        domain.ApprovalStatusBlocked,
							PolicyID:      "policy_1",
							PolicyVersion: 1,
							Approvers:     []string{"user.approver@email.com"},
						},
					},
					Description: "The answer is 42",
					Options: &domain.AppealOptions{
						Duration: "24h",
					},
				},
			},
			{
				name:            "should update details",
				mockGetResource: false,
				reqAppeal:       &domain.Appeal{ID: appealID, Details: map[string]interface{}{domain.ReservedDetailsKeyPolicyQuestions: map[string]string{"dataRequirement": "test edit appeal"}}},
				existingAppeal: &domain.Appeal{
					ID:            appealID,
					ResourceID:    resources[0].ID,
					Resource:      resources[0],
					PolicyID:      "policy_1",
					PolicyVersion: 1,
					Status:        domain.AppealStatusPending,
					AccountID:     accountID,
					AccountType:   domain.DefaultAppealAccountType,
					CreatedBy:     accountID,
					Creator:       expectedCreatorUser,
					Role:          "role_id",
					Permissions:   []string{"test-permission-1"},
					Details: map[string]interface{}{
						domain.ReservedDetailsKeyPolicyQuestions: map[string]string{
							"dataRequirement": "test",
						},
						"__original_account": map[string]string{
							"account_id":   "1234",
							"account_type": "user",
						},
					},
					Approvals: []*domain.Approval{
						{
							Name:          "step_1",
							Index:         0,
							Status:        domain.ApprovalStatusPending,
							PolicyID:      "policy_1",
							PolicyVersion: 1,
							Approvers:     []string{"resource.owner@email.com"},
						},
						{
							Name:          "step_2",
							Index:         1,
							Status:        domain.ApprovalStatusBlocked,
							PolicyID:      "policy_1",
							PolicyVersion: 1,
							Approvers:     []string{"user.approver@email.com"},
						},
					},
					Options: &domain.AppealOptions{
						Duration: "24h",
					},
					Description: "The answer is 42",
				},
			},
			{
				name:            "should update resource",
				mockGetResource: true,
				reqAppeal:       &domain.Appeal{ID: appealID, ResourceID: "2"},
				existingAppeal: &domain.Appeal{
					ID:            appealID,
					ResourceID:    resources[0].ID,
					Resource:      resources[0],
					PolicyID:      "policy_1",
					PolicyVersion: 1,
					Status:        domain.AppealStatusPending,
					AccountID:     accountID,
					AccountType:   domain.DefaultAppealAccountType,
					CreatedBy:     accountID,
					Creator:       expectedCreatorUser,
					Role:          "role_id",
					Permissions:   []string{"test-permission-1"},
					Details: map[string]interface{}{
						domain.ReservedDetailsKeyPolicyQuestions: map[string]string{
							"dataRequirement": "test",
						},
					},
					Approvals: []*domain.Approval{
						{
							Name:          "step_1",
							Index:         0,
							Status:        domain.ApprovalStatusPending,
							PolicyID:      "policy_1",
							PolicyVersion: 1,
							Approvers:     []string{"resource.owner@email.com"},
						},
						{
							Name:          "step_2",
							Index:         1,
							Status:        domain.ApprovalStatusBlocked,
							PolicyID:      "policy_1",
							PolicyVersion: 1,
							Approvers:     []string{"user.approver@email.com"},
						},
					},
					Options: &domain.AppealOptions{
						Duration: "24h",
					},
					Description: "The answer is 42",
				},
			},
			{
				name:            "should update labels",
				mockGetResource: false,
				reqAppeal:       &domain.Appeal{ID: appealID, Labels: map[string]string{"label1": "value1", "label2": "value2"}},
				existingAppeal: &domain.Appeal{
					ID:            appealID,
					ResourceID:    resources[0].ID,
					Resource:      resources[0],
					PolicyID:      "policy_1",
					PolicyVersion: 1,
					Status:        domain.AppealStatusPending,
					AccountID:     accountID,
					AccountType:   domain.DefaultAppealAccountType,
					CreatedBy:     accountID,
					Creator:       expectedCreatorUser,
					Role:          "role_id",
					Permissions:   []string{"test-permission-1"},
					Details: map[string]interface{}{
						domain.ReservedDetailsKeyPolicyQuestions: map[string]string{
							"dataRequirement": "test",
						},
					},
					Approvals: []*domain.Approval{
						{
							Name:          "step_1",
							Index:         0,
							Status:        domain.ApprovalStatusPending,
							PolicyID:      "policy_1",
							PolicyVersion: 1,
							Approvers:     []string{"resource.owner@email.com"},
						},
						{
							Name:          "step_2",
							Index:         1,
							Status:        domain.ApprovalStatusBlocked,
							PolicyID:      "policy_1",
							PolicyVersion: 1,
							Approvers:     []string{"user.approver@email.com"},
						},
					},
					Labels: map[string]string{
						"label": "value",
					},
					Options: &domain.AppealOptions{
						Duration: "24h",
					},
					Description: "The answer is 42",
				},
			},
			{
				name:            "should update Role",
				mockGetResource: false,
				reqAppeal:       &domain.Appeal{ID: appealID, Role: "role_id"},
				existingAppeal: &domain.Appeal{
					ID:            appealID,
					ResourceID:    resources[0].ID,
					Resource:      resources[0],
					PolicyID:      "policy_1",
					PolicyVersion: 1,
					Status:        domain.AppealStatusPending,
					AccountID:     accountID,
					AccountType:   domain.DefaultAppealAccountType,
					CreatedBy:     accountID,
					Creator: map[string]interface{}{
						"managers": []interface{}{"updated-manager@email.com"},
						"name":     "test-name",
						"role":     "test-role-1",
						"roles":    []interface{}{"test-role-1", "test-role-2"},
					},
					Role:        "test-permission",
					Permissions: []string{"viewer"},
					Details: map[string]interface{}{
						domain.ReservedDetailsKeyPolicyQuestions: map[string]string{
							"dataRequirement": "test",
						},
					},
					Approvals: []*domain.Approval{
						{
							Name:          "step_1",
							Index:         0,
							Status:        domain.ApprovalStatusPending,
							PolicyID:      "policy_1",
							PolicyVersion: 1,
							Approvers:     []string{"resource.owner@email.com"},
						},
						{
							Name:          "step_2",
							Index:         1,
							Status:        domain.ApprovalStatusBlocked,
							PolicyID:      "policy_1",
							PolicyVersion: 1,
							Approvers:     []string{"user.approver@email.com"},
						},
					},
					Labels: map[string]string{
						"label": "value",
					},
					Options: &domain.AppealOptions{
						Duration: "24h",
					},
					Description: "The answer is 42",
				},
			},
		}

		for _, tc := range testCases {
			s.Run(tc.name, func() {
				h := newServiceTestHelper()
				h.mockRepository.EXPECT().GetByID(mock.Anything, tc.existingAppeal.ID).Return(tc.existingAppeal, nil).Once()
				if tc.mockGetResource {
					h.mockResourceService.EXPECT().Get(mock.Anything, mock.Anything).Return(resources[1], nil).Once()
				}
				h.mockProviderService.EXPECT().
					Find(mock.Anything, mock.Anything).
					Return(providers, nil).Once()
				h.mockPolicyService.EXPECT().
					Find(mock.Anything, mock.Anything).
					Return(policies, nil).Once()
				h.mockRepository.EXPECT().
					Find(h.ctxMatcher, mock.Anything).
					Return(expectedPendingAppeals, nil).Once()
				h.mockGrantService.EXPECT().
					List(h.ctxMatcher, mock.AnythingOfType("domain.ListGrantsFilter")).
					Return(expectedActiveGrants, nil)
				h.mockProviderService.EXPECT().
					ValidateAppeal(mock.Anything, mock.Anything, mock.Anything, mock.Anything).
					Return(nil).Once()
				h.mockProviderService.EXPECT().
					GetPermissions(mock.Anything, mock.Anything, mock.AnythingOfType("string"), "role_id").
					Return([]interface{}{"test-permission-1"}, nil)
				h.mockIAMManager.EXPECT().
					ParseConfig(mock.Anything).Return(nil, nil)
				h.mockIAMManager.EXPECT().
					GetClient(mock.Anything).Return(h.mockIAMClient, nil)
				expectedCreatorResponse := map[string]interface{}{
					"managers": []interface{}{"user.approver@email.com"},
					"name":     "test-name",
					"roles": []map[string]interface{}{
						{"name": "test-role-1"},
						{"name": "test-role-2"},
					},
				}
				h.mockIAMClient.EXPECT().
					GetUser(accountID).Return(expectedCreatorResponse, nil).Once()

				h.mockRepository.EXPECT().UpdateByID(mock.Anything, mock.Anything).Return(nil)
				h.mockAuditLogger.EXPECT().
					Log(mock.Anything, appeal.AuditKeyUpdate, mock.Anything).Return(nil).Once()

				h.mockNotifier.EXPECT().
					Notify(h.ctxMatcher, mock.Anything).Return(nil).Once()

				actualError := h.service.Patch(context.Background(), tc.reqAppeal)

				s.Nil(actualError)

				time.Sleep(time.Millisecond)
				h.assertExpectations(s.T())
			})
		}
	})

	s.Run("should allow updating appeal from ExpirationDate to Duration", func() {
		h := newServiceTestHelper()

		futureExpDate := timeNow.Add(48 * time.Hour)
		existingAppeal := &domain.Appeal{
			ID:         appealID,
			ResourceID: "1",
			Resource: &domain.Resource{
				ID:           "1",
				ProviderType: "provider_type",
				ProviderURN:  "provider_urn",
				Type:         "resource_type",
			},
			PolicyID:      "policy_1",
			PolicyVersion: 1,
			Status:        domain.AppealStatusPending,
			AccountID:     "test-user",
			AccountType:   domain.DefaultAppealAccountType,
			CreatedBy:     "test-user",
			Role:          "role_id",
			Options: &domain.AppealOptions{
				ExpirationDate: &futureExpDate,
			},
		}

		reqAppeal := &domain.Appeal{
			ID: appealID,
			Options: &domain.AppealOptions{
				Duration: "24h",
			},
		}

		provider := &domain.Provider{
			ID:   "1",
			Type: "provider_type",
			URN:  "provider_urn",
			Config: &domain.ProviderConfig{
				Resources: []*domain.ResourceConfig{
					{
						Type: "resource_type",
						Policy: &domain.PolicyConfig{
							ID:      "policy_1",
							Version: 1,
						},
						Roles: []*domain.Role{
							{
								ID:          "role_id",
								Permissions: []interface{}{"test-permission"},
							},
						},
					},
				},
			},
		}

		policy := &domain.Policy{
			ID:      "policy_1",
			Version: 1,
			AppealConfig: &domain.PolicyAppealConfig{
				DurationOptions: []domain.AppealDurationOption{
					{Name: "1 Day", Value: "24h"},
				},
			},
		}

		h.mockRepository.EXPECT().GetByID(mock.Anything, appealID).Return(existingAppeal, nil).Once()
		h.mockProviderService.EXPECT().Find(mock.Anything, mock.Anything).Return([]*domain.Provider{provider}, nil).Once()
		h.mockPolicyService.EXPECT().Find(mock.Anything, mock.Anything).Return([]*domain.Policy{policy}, nil).Once()
		h.mockRepository.EXPECT().Find(mock.Anything, mock.Anything).Return([]*domain.Appeal{}, nil).Once()
		h.mockGrantService.EXPECT().List(h.ctxMatcher, mock.AnythingOfType("domain.ListGrantsFilter")).Return([]domain.Grant{}, nil).Once()
		h.mockProviderService.EXPECT().ValidateAppeal(mock.Anything, mock.Anything, provider, policy).Return(nil).Once()
		h.mockProviderService.EXPECT().GetPermissions(mock.Anything, mock.Anything, "resource_type", "role_id").Return([]interface{}{"test-permission"}, nil).Once()
		h.mockRepository.EXPECT().UpdateByID(mock.Anything, mock.Anything).Return(nil).Once()
		h.mockAuditLogger.EXPECT().Log(mock.Anything, appeal.AuditKeyUpdate, mock.Anything).Return(nil).Once()

		err := h.service.Patch(context.Background(), reqAppeal)
		s.Nil(err)

		time.Sleep(time.Millisecond)
		h.assertExpectations(s.T())
	})

	s.Run("should allow updating appeal from Duration to ExpirationDate", func() {
		h := newServiceTestHelper()

		existingAppeal := &domain.Appeal{
			ID:         appealID,
			ResourceID: "1",
			Resource: &domain.Resource{
				ID:           "1",
				ProviderType: "provider_type",
				ProviderURN:  "provider_urn",
				Type:         "resource_type",
			},
			PolicyID:      "policy_1",
			PolicyVersion: 1,
			Status:        domain.AppealStatusPending,
			AccountID:     "test-user",
			AccountType:   domain.DefaultAppealAccountType,
			CreatedBy:     "test-user",
			Role:          "role_id",
			Options: &domain.AppealOptions{
				Duration: "24h",
			},
		}

		futureExpDate := timeNow.Add(48 * time.Hour)
		reqAppeal := &domain.Appeal{
			ID: appealID,
			Options: &domain.AppealOptions{
				ExpirationDate: &futureExpDate,
			},
		}

		provider := &domain.Provider{
			ID:   "1",
			Type: "provider_type",
			URN:  "provider_urn",
			Config: &domain.ProviderConfig{
				Resources: []*domain.ResourceConfig{
					{
						Type: "resource_type",
						Policy: &domain.PolicyConfig{
							ID:      "policy_1",
							Version: 1,
						},
						Roles: []*domain.Role{
							{
								ID:          "role_id",
								Permissions: []interface{}{"test-permission"},
							},
						},
					},
				},
			},
		}

		policy := &domain.Policy{
			ID:      "policy_1",
			Version: 1,
		}

		h.mockRepository.EXPECT().GetByID(mock.Anything, appealID).Return(existingAppeal, nil).Once()
		h.mockProviderService.EXPECT().Find(mock.Anything, mock.Anything).Return([]*domain.Provider{provider}, nil).Once()
		h.mockPolicyService.EXPECT().Find(mock.Anything, mock.Anything).Return([]*domain.Policy{policy}, nil).Once()
		h.mockRepository.EXPECT().Find(mock.Anything, mock.Anything).Return([]*domain.Appeal{}, nil).Once()
		h.mockGrantService.EXPECT().List(h.ctxMatcher, mock.AnythingOfType("domain.ListGrantsFilter")).Return([]domain.Grant{}, nil).Once()
		h.mockProviderService.EXPECT().ValidateAppeal(mock.Anything, mock.Anything, provider, policy).Return(nil).Once()
		h.mockProviderService.EXPECT().GetPermissions(mock.Anything, mock.Anything, "resource_type", "role_id").Return([]interface{}{"test-permission"}, nil).Once()
		h.mockRepository.EXPECT().UpdateByID(mock.Anything, mock.Anything).Return(nil).Once()
		h.mockAuditLogger.EXPECT().Log(mock.Anything, appeal.AuditKeyUpdate, mock.Anything).Return(nil).Once()

		err := h.service.Patch(context.Background(), reqAppeal)
		s.Nil(err)

		time.Sleep(time.Millisecond)
		h.assertExpectations(s.T())
	})

	s.Run("should allow updating appeal from Duration to ExpirationDate with empty duration in request", func() {
		h := newServiceTestHelper()

		existingAppeal := &domain.Appeal{
			ID:         appealID,
			ResourceID: "1",
			Resource: &domain.Resource{
				ID:           "1",
				ProviderType: "provider_type",
				ProviderURN:  "provider_urn",
				Type:         "resource_type",
			},
			PolicyID:      "policy_1",
			PolicyVersion: 1,
			Status:        domain.AppealStatusPending,
			AccountID:     "test-user",
			AccountType:   domain.DefaultAppealAccountType,
			CreatedBy:     "test-user",
			Role:          "role_id",
			Options: &domain.AppealOptions{
				Duration: "0h",
			},
		}

		futureExpDate := timeNow.Add(48 * time.Hour)
		reqAppeal := &domain.Appeal{
			ID: appealID,
			Options: &domain.AppealOptions{
				ExpirationDate: &futureExpDate,
			},
		}

		provider := &domain.Provider{
			ID:   "1",
			Type: "provider_type",
			URN:  "provider_urn",
			Config: &domain.ProviderConfig{
				Resources: []*domain.ResourceConfig{
					{
						Type: "resource_type",
						Policy: &domain.PolicyConfig{
							ID:      "policy_1",
							Version: 1,
						},
						Roles: []*domain.Role{
							{
								ID:          "role_id",
								Permissions: []interface{}{"test-permission"},
							},
						},
					},
				},
			},
		}

		policy := &domain.Policy{
			ID:      "policy_1",
			Version: 1,
		}

		h.mockRepository.EXPECT().GetByID(mock.Anything, appealID).Return(existingAppeal, nil).Once()
		h.mockProviderService.EXPECT().Find(mock.Anything, mock.Anything).Return([]*domain.Provider{provider}, nil).Once()
		h.mockPolicyService.EXPECT().Find(mock.Anything, mock.Anything).Return([]*domain.Policy{policy}, nil).Once()
		h.mockRepository.EXPECT().Find(mock.Anything, mock.Anything).Return([]*domain.Appeal{}, nil).Once()
		h.mockGrantService.EXPECT().List(h.ctxMatcher, mock.AnythingOfType("domain.ListGrantsFilter")).Return([]domain.Grant{}, nil).Once()
		h.mockProviderService.EXPECT().ValidateAppeal(mock.Anything, mock.Anything, provider, policy).Return(nil).Once()
		h.mockProviderService.EXPECT().GetPermissions(mock.Anything, mock.Anything, "resource_type", "role_id").Return([]interface{}{"test-permission"}, nil).Once()
		h.mockRepository.EXPECT().UpdateByID(mock.Anything, mock.Anything).Return(nil).Once()
		h.mockAuditLogger.EXPECT().Log(mock.Anything, appeal.AuditKeyUpdate, mock.Anything).Return(nil).Once()

		err := h.service.Patch(context.Background(), reqAppeal)
		s.Nil(err)

		time.Sleep(time.Millisecond)
		h.assertExpectations(s.T())
	})

	s.Run("should allow updating ExpirationDate to a new ExpirationDate", func() {
		h := newServiceTestHelper()

		oldExpDate := timeNow.Add(24 * time.Hour)
		existingAppeal := &domain.Appeal{
			ID:         appealID,
			ResourceID: "1",
			Resource: &domain.Resource{
				ID:           "1",
				ProviderType: "provider_type",
				ProviderURN:  "provider_urn",
				Type:         "resource_type",
			},
			PolicyID:      "policy_1",
			PolicyVersion: 1,
			Status:        domain.AppealStatusPending,
			AccountID:     "test-user",
			AccountType:   domain.DefaultAppealAccountType,
			CreatedBy:     "test-user",
			Role:          "role_id",
			Options: &domain.AppealOptions{
				ExpirationDate: &oldExpDate,
			},
		}

		newExpDate := timeNow.Add(72 * time.Hour)
		reqAppeal := &domain.Appeal{
			ID: appealID,
			Options: &domain.AppealOptions{
				ExpirationDate: &newExpDate,
			},
		}

		provider := &domain.Provider{
			ID:   "1",
			Type: "provider_type",
			URN:  "provider_urn",
			Config: &domain.ProviderConfig{
				Resources: []*domain.ResourceConfig{
					{
						Type: "resource_type",
						Policy: &domain.PolicyConfig{
							ID:      "policy_1",
							Version: 1,
						},
						Roles: []*domain.Role{
							{
								ID:          "role_id",
								Permissions: []interface{}{"test-permission"},
							},
						},
					},
				},
			},
		}

		policy := &domain.Policy{
			ID:      "policy_1",
			Version: 1,
		}

		h.mockRepository.EXPECT().GetByID(mock.Anything, appealID).Return(existingAppeal, nil).Once()
		h.mockProviderService.EXPECT().Find(mock.Anything, mock.Anything).Return([]*domain.Provider{provider}, nil).Once()
		h.mockPolicyService.EXPECT().Find(mock.Anything, mock.Anything).Return([]*domain.Policy{policy}, nil).Once()
		h.mockRepository.EXPECT().Find(mock.Anything, mock.Anything).Return([]*domain.Appeal{}, nil).Once()
		h.mockGrantService.EXPECT().List(h.ctxMatcher, mock.AnythingOfType("domain.ListGrantsFilter")).Return([]domain.Grant{}, nil).Once()
		h.mockProviderService.EXPECT().ValidateAppeal(mock.Anything, mock.Anything, provider, policy).Return(nil).Once()
		h.mockProviderService.EXPECT().GetPermissions(mock.Anything, mock.Anything, "resource_type", "role_id").Return([]interface{}{"test-permission"}, nil).Once()
		h.mockRepository.EXPECT().UpdateByID(mock.Anything, mock.Anything).Return(nil).Once()
		h.mockAuditLogger.EXPECT().Log(mock.Anything, appeal.AuditKeyUpdate, mock.Anything).Return(nil).Once()

		err := h.service.Patch(context.Background(), reqAppeal)
		s.Nil(err)

		time.Sleep(time.Millisecond)
		h.assertExpectations(s.T())
	})
}

func (s *ServiceTestSuite) TestUpdateApproval() {
	appealID := uuid.New().String()
	appeal.TimeNow = func() time.Time {
		return timeNow
	}
	s.Run("should return error if approval action parameter is invalid", func() {
		h := newServiceTestHelper()
		defer h.assertExpectations(s.T())
		invalidApprovalActionParameters := []domain.ApprovalAction{
			{
				ApprovalName: "approval_1",
				Actor:        "user@email.com",
				Action:       "name",
			},
			{
				AppealID: appealID,
				Actor:    "user@email.com",
				Action:   "name",
			},
			{
				AppealID:     appealID,
				ApprovalName: "approval_1",
				Actor:        "invalidemail",
				Action:       "name",
			},
			{
				AppealID:     appealID,
				ApprovalName: "approval_1",
				Action:       "name",
			},
			{
				AppealID:     appealID,
				ApprovalName: "approval_1",
				Actor:        "user@email.com",
			},
		}

		for _, param := range invalidApprovalActionParameters {
			actualResult, actualError := h.service.UpdateApproval(context.Background(), param)

			s.Nil(actualResult)
			s.Error(actualError)
		}
	})

	validApprovalActionParam := domain.ApprovalAction{
		AppealID:     appealID,
		ApprovalName: "approval_1",
		Actor:        "user@email.com",
		Action:       "approve",
	}

	s.Run("should return error if got any from repository while getting appeal details", func() {
		h := newServiceTestHelper()
		defer h.assertExpectations(s.T())
		expectedError := errors.New("repository error")
		h.mockRepository.EXPECT().GetByID(h.ctxMatcher, mock.Anything).Return(nil, expectedError).Once()

		actualResult, actualError := h.service.UpdateApproval(context.Background(), validApprovalActionParam)

		s.Nil(actualResult)
		s.ErrorIs(actualError, expectedError)
	})

	s.Run("should return error if appeal not found", func() {
		h := newServiceTestHelper()
		defer h.assertExpectations(s.T())
		expectedError := appeal.ErrAppealNotFound
		h.mockRepository.EXPECT().GetByID(h.ctxMatcher, mock.Anything).Return(nil, expectedError).Once()

		actualResult, actualError := h.service.UpdateApproval(context.Background(), validApprovalActionParam)

		s.Nil(actualResult)
		s.ErrorIs(actualError, appeal.ErrAppealNotFound)
	})

	s.Run("should return error based on statuses conditions", func() {
		h := newServiceTestHelper()
		defer h.assertExpectations(s.T())
		testCases := []struct {
			name          string
			appealStatus  string
			approvals     []*domain.Approval
			expectedError error
			needsLockMock bool
		}{
			{
				name:          "appeal not eligible, status: canceled",
				appealStatus:  domain.AppealStatusCanceled,
				expectedError: appeal.ErrAppealNotEligibleForApproval,
			},
			{
				name:          "appeal not eligible, status: approved",
				appealStatus:  domain.AppealStatusApproved,
				expectedError: appeal.ErrAppealNotEligibleForApproval,
			},
			{
				name:          "appeal not eligible, status: rejected",
				appealStatus:  domain.AppealStatusRejected,
				expectedError: appeal.ErrAppealNotEligibleForApproval,
			},
			{
				name:          "invalid appeal status",
				appealStatus:  "invalidstatus",
				expectedError: appeal.ErrAppealStatusUnrecognized,
			},
			{
				name:         "previous approval step still on pending",
				appealStatus: domain.AppealStatusPending,
				approvals: []*domain.Approval{
					{
						Name:    "approval_0",
						Status:  domain.ApprovalStatusPending,
						Index:   0,
						IsStale: true,
					},
					{
						Name:   "approval_0",
						Status: domain.ApprovalStatusPending,
						Index:  0,
					},
					{
						Name:    "approval_1",
						Status:  domain.ApprovalStatusPending,
						Index:   1,
						IsStale: true,
					},
					{
						Name:   "approval_1",
						Status: domain.ApprovalStatusPending,
						Index:  1,
					},
				},
				expectedError: appeal.ErrApprovalNotEligibleForAction,
				needsLockMock: true,
			},
			{
				name:         "found one previous approval is reject",
				appealStatus: domain.AppealStatusPending,
				approvals: []*domain.Approval{
					{
						Name:    "approval_0",
						Status:  domain.ApprovalStatusRejected,
						Index:   0,
						IsStale: true,
					},
					{
						Name:   "approval_0",
						Status: domain.ApprovalStatusRejected,
						Index:  0,
					},
					{
						Name:    "approval_1",
						Status:  domain.ApprovalStatusPending,
						Index:   1,
						IsStale: true,
					},
					{
						Name:   "approval_1",
						Status: domain.ApprovalStatusPending,
						Index:  1,
					},
				},
				expectedError: appeal.ErrApprovalNotEligibleForAction,
				needsLockMock: true,
			},
			{
				name:         "invalid approval status",
				appealStatus: domain.AppealStatusPending,
				approvals: []*domain.Approval{
					{
						Name:   "approval_0",
						Status: "invalidstatus",
						Index:  0,
					},
					{
						Name:   "approval_1",
						Status: domain.ApprovalStatusPending,
						Index:  1,
					},
				},
				expectedError: appeal.ErrApprovalStatusUnrecognized,
				needsLockMock: true,
			},
			{
				name:         "approval step already approved",
				appealStatus: domain.AppealStatusPending,
				approvals: []*domain.Approval{
					{
						Name:   "approval_0",
						Status: domain.ApprovalStatusApproved,
						Index:  0,
					},
					{
						Name:   "approval_1",
						Status: domain.ApprovalStatusApproved,
						Index:  1,
					},
				},
				expectedError: appeal.ErrApprovalNotEligibleForAction,
				needsLockMock: true,
			},
			{
				name:         "approval step already rejected",
				appealStatus: domain.AppealStatusPending,
				approvals: []*domain.Approval{
					{
						Name:   "approval_0",
						Status: domain.ApprovalStatusApproved,
						Index:  0,
					},
					{
						Name:   "approval_1",
						Status: domain.ApprovalStatusRejected,
						Index:  1,
					},
				},
				expectedError: appeal.ErrApprovalNotEligibleForAction,
				needsLockMock: true,
			},
			{
				name:         "approval step already skipped",
				appealStatus: domain.AppealStatusPending,
				approvals: []*domain.Approval{
					{
						Name:   "approval_0",
						Status: domain.ApprovalStatusApproved,
						Index:  0,
					},
					{
						Name:   "approval_1",
						Status: domain.ApprovalStatusSkipped,
						Index:  1,
					},
				},
				expectedError: appeal.ErrApprovalNotEligibleForAction,
				needsLockMock: true,
			},
			{
				name:         "invalid approval status",
				appealStatus: domain.AppealStatusPending,
				approvals: []*domain.Approval{
					{
						Name:   "approval_0",
						Status: domain.ApprovalStatusApproved,
						Index:  0,
					},
					{
						Name:   "approval_1",
						Status: "invalidstatus",
						Index:  1,
					},
				},
				expectedError: appeal.ErrApprovalStatusUnrecognized,
				needsLockMock: true,
			},
			{
				name:         "user doesn't have permission",
				appealStatus: domain.AppealStatusPending,
				approvals: []*domain.Approval{
					{
						Name:   "approval_0",
						Status: domain.ApprovalStatusApproved,
						Index:  0,
					},
					{
						Name:      "approval_1",
						Status:    domain.ApprovalStatusPending,
						Index:     1,
						Approvers: []string{"another.user@email.com"},
					},
				},
				expectedError: appeal.ErrActionForbidden,
				needsLockMock: true,
			},
			{
				name:         "approval step not found",
				appealStatus: domain.AppealStatusPending,
				approvals: []*domain.Approval{
					{
						Name:   "approval_0",
						Status: domain.ApprovalStatusApproved,
						Index:  0,
					},
					{
						Name:   "approval_x",
						Status: domain.ApprovalStatusApproved,
						Index:  1,
					},
				},
				expectedError: appeal.ErrApprovalNotFound,
			},
		}

		for _, tc := range testCases {
			s.Run(tc.name, func() {
				expectedAppeal := &domain.Appeal{
					ID:        validApprovalActionParam.AppealID,
					Status:    tc.appealStatus,
					Approvals: tc.approvals,
				}
				h.mockRepository.EXPECT().
					GetByID(h.ctxMatcher, validApprovalActionParam.AppealID).
					Return(expectedAppeal, nil).Once()

				if tc.needsLockMock {
					// In the restored flow, all approval-state validation runs in phase 2 on the
					// snapshot returned by GetByID, before the locked commit. The locked tx is
					// never reached for these failure cases, so only the policy load needs mocking.
					h.mockPolicyService.EXPECT().
						GetOne(mock.Anything, mock.Anything, mock.Anything).
						Return(&domain.Policy{Steps: []*domain.Step{}}, nil).Once()
				}

				actualResult, actualError := h.service.UpdateApproval(context.Background(), validApprovalActionParam)

				s.Nil(actualResult)
				s.ErrorIs(actualError, tc.expectedError)
			})
		}
	})

	expectedAppeal := &domain.Appeal{
		ID:     validApprovalActionParam.AppealID,
		Status: domain.AppealStatusPending,
		Approvals: []*domain.Approval{
			{
				Name:   "approval_0",
				Status: domain.ApprovalStatusApproved,
			},
			{
				Name:      "approval_1",
				Status:    domain.ApprovalStatusPending,
				Approvers: []string{"user@email.com"},
			},
			{
				Name:      "approval_2",
				Status:    domain.ApprovalStatusBlocked,
				Approvers: []string{"user@email.com"},
			},
		},
		PolicyID:      "policy-test",
		PolicyVersion: 1,
	}

	s.Run("should return error if got any from approvalService.AdvanceApproval", func() {
		h := newServiceTestHelper()
		defer h.assertExpectations(s.T())
		h.mockRepository.EXPECT().
			GetByID(h.ctxMatcher, mock.Anything).
			Return(expectedAppeal, nil).Once()
		expectedError := errors.New("unexpected error")

		h.mockPolicyService.EXPECT().GetOne(mock.Anything, mock.Anything, mock.Anything).Return(nil, expectedError).Once()

		actualResult, actualError := h.service.UpdateApproval(context.Background(), validApprovalActionParam)

		s.ErrorIs(actualError, expectedError)
		s.Nil(actualResult)
	})

	s.Run("should terminate existing active grant if present", func() {
		h := newServiceTestHelper()
		action := domain.ApprovalAction{
			AppealID:     appealID,
			ApprovalName: "test-approval-step",
			Action:       "approve",
			Actor:        "approver@example.com",
		}
		dummyPolicy := &domain.Policy{
			Steps: []*domain.Step{
				{
					Name:      "test-approval-step",
					Strategy:  "manual",
					Approvers: []string{"approver@example.com"},
				},
			},
		}
		appealDetails := &domain.Appeal{
			ID:         appealID,
			AccountID:  "user@example.com",
			ResourceID: "1",
			Role:       "test-role",
			Status:     domain.AppealStatusPending,
			Approvals: []*domain.Approval{
				{
					Name:      "test-approval-step",
					Status:    domain.ApprovalStatusPending,
					Approvers: []string{"approver@example.com"},
				},
			},
			Resource: &domain.Resource{
				ID: "1",
			},
		}
		existingGrants := []domain.Grant{
			{
				ID:         "2",
				Status:     domain.GrantStatusActive,
				AccountID:  "user@example.com",
				ResourceID: "1",
				Role:       "test-role",
			},
		}
		expectedRevokedGrant := &domain.Grant{}
		*expectedRevokedGrant = existingGrants[0]
		expectedRevokedGrant.Status = domain.GrantStatusInactive

		h.mockRepository.EXPECT().
			GetByID(h.ctxMatcher, mock.Anything).
			Return(appealDetails, nil).Once()

		h.mockProviderService.EXPECT().
			IsExclusiveRoleAssignment(mock.Anything, mock.Anything, mock.Anything).
			Return(false).Once()
		h.mockGrantService.EXPECT().
			List(mock.Anything, mock.Anything).Return(existingGrants, nil).Once()
		expectedNewGrant := &domain.Grant{
			Status:     domain.GrantStatusActive,
			AccountID:  appealDetails.AccountID,
			ResourceID: appealDetails.ResourceID,
		}
		h.mockGrantService.EXPECT().
			Prepare(mock.Anything, mock.Anything).Return(expectedNewGrant, nil).Once()
		// Previous grant revocation is now persisted inside UpdateWithLock in the same
		// transaction as the appeal status flip, so grantService.Revoke is no longer called
		// separately.
		h.mockPolicyService.EXPECT().GetOne(mock.Anything, mock.Anything, mock.Anything).Return(dummyPolicy, nil).Once()
		h.mockProviderService.EXPECT().GetDependencyGrants(mock.Anything, mock.AnythingOfType("domain.Grant")).Return(nil, nil).Once()
		h.mockProviderService.EXPECT().GrantAccess(mock.Anything, mock.Anything).Return(nil).Once()
		h.mockRepository.EXPECT().
			UpdateWithLock(h.ctxMatcher, appealDetails.ID, mock.Anything, mock.Anything).
			RunAndReturn(func(ctx context.Context, id string, prevGrant *domain.Grant, fn func(*domain.Appeal) error) (*domain.Appeal, error) {
				freshAppeal := cloneAppealForLockCallback(appealDetails)
				if err := fn(freshAppeal); err != nil {
					return nil, err
				}
				return freshAppeal, nil
			}).Once()
		h.mockNotifier.EXPECT().Notify(h.ctxMatcher, mock.Anything).Return(nil).Once()
		h.mockAuditLogger.EXPECT().Log(h.ctxMatcher, mock.Anything, mock.Anything).
			Return(nil).Once()

		_, actualError := h.service.UpdateApproval(context.Background(), action)
		time.Sleep(time.Millisecond)

		s.Nil(actualError)

		time.Sleep(time.Millisecond)
		h.assertExpectations(s.T())
	})

	s.Run("should return updated appeal on success", func() {
		creator := "creator@email.com"
		user := "user@email.com"
		dummyResource := &domain.Resource{
			ID:           "1",
			URN:          "urn",
			Name:         "test-resource-name",
			ProviderType: "test-provider",
		}
		testCases := []struct {
			name                   string
			expectedApprovalAction domain.ApprovalAction
			expectedAppealDetails  *domain.Appeal
			expectedResult         *domain.Appeal
			expectedNotifications  []domain.Notification
			expectedGrant          *domain.Grant
		}{
			{
				name:                   "approve",
				expectedApprovalAction: validApprovalActionParam,
				expectedAppealDetails: &domain.Appeal{
					ID:            validApprovalActionParam.AppealID,
					AccountID:     "user@email.com",
					CreatedBy:     creator,
					ResourceID:    "1",
					Role:          "test-role",
					PolicyID:      "test-policy-id",
					PolicyVersion: 1,
					Resource: &domain.Resource{
						ID:           "1",
						URN:          "urn",
						Name:         "test-resource-name",
						ProviderType: "test-provider",
					},
					Status: domain.AppealStatusPending,
					Approvals: []*domain.Approval{
						{
							Name:    "approval_0",
							Status:  domain.ApprovalStatusApproved,
							Index:   0,
							IsStale: true,
						},
						{
							Name:   "approval_0",
							Status: domain.ApprovalStatusApproved,
							Index:  0,
						},
						{
							Name:      "approval_1",
							Status:    domain.ApprovalStatusPending,
							IsStale:   true,
							Index:     1,
							Approvers: []string{"user@email.com"},
						},
						{
							Name:      "approval_1",
							Status:    domain.ApprovalStatusPending,
							Index:     1,
							Approvers: []string{"user@email.com"},
						},
					},
				},
				expectedResult: &domain.Appeal{
					ID:            validApprovalActionParam.AppealID,
					AccountID:     "user@email.com",
					CreatedBy:     creator,
					ResourceID:    "1",
					Role:          "test-role",
					PolicyID:      "test-policy-id",
					PolicyVersion: 1,
					Resource:      dummyResource,
					Status:        domain.AppealStatusApproved,
					Approvals: []*domain.Approval{
						{
							Name:    "approval_0",
							Index:   0,
							Status:  domain.ApprovalStatusApproved,
							IsStale: true,
						},
						{
							Name:   "approval_0",
							Index:  0,
							Status: domain.ApprovalStatusApproved,
						},
						{
							Name:      "approval_1",
							Index:     1,
							Status:    domain.ApprovalStatusPending,
							IsStale:   true,
							Approvers: []string{"user@email.com"},
						},
						{
							Name:      "approval_1",
							Index:     1,
							Status:    domain.ApprovalStatusApproved,
							Approvers: []string{"user@email.com"},
							Actor:     &user,
							UpdatedAt: timeNow,
						},
					},
					Grant: &domain.Grant{
						Status:      domain.GrantStatusActive,
						AccountID:   "user@email.com",
						AccountType: domain.DefaultAppealAccountType,
						ResourceID:  "1",
						Resource:    dummyResource,
						Role:        "test-role",
						IsPermanent: true,
					},
				},
				expectedGrant: &domain.Grant{
					Status:      domain.GrantStatusActive,
					AccountID:   "user@email.com",
					AccountType: domain.DefaultAppealAccountType,
					ResourceID:  "1",
					Resource:    dummyResource,
					Role:        "test-role",
					IsPermanent: true,
				},
				expectedNotifications: []domain.Notification{
					{
						User: creator,
						Message: domain.NotificationMessage{
							Type: domain.NotificationTypeAppealApproved,
							Variables: map[string]interface{}{
								"resource_name": "test-resource-name (test-provider: urn)",
								"role":          "test-role",
							},
						},
					},
				},
			},
			{
				name: "reject",
				expectedApprovalAction: domain.ApprovalAction{
					AppealID:     appealID,
					ApprovalName: "approval_1",
					Actor:        "user@email.com",
					Action:       domain.AppealActionNameReject,
					Reason:       "test-reason",
				},
				expectedAppealDetails: &domain.Appeal{
					ID:            validApprovalActionParam.AppealID,
					AccountID:     "user@email.com",
					CreatedBy:     creator,
					ResourceID:    "1",
					Role:          "test-role",
					PolicyID:      "test-policy-id",
					PolicyVersion: 1,
					Resource: &domain.Resource{
						ID:           "1",
						URN:          "urn",
						Name:         "test-resource-name",
						ProviderType: "test-provider",
					},
					Status: domain.AppealStatusPending,
					Approvals: []*domain.Approval{
						{
							Name:   "approval_0",
							Index:  0,
							Status: domain.ApprovalStatusApproved,
						},
						{
							Name:      "approval_1",
							Index:     1,
							Status:    domain.ApprovalStatusPending,
							Approvers: []string{"user@email.com"},
						},
					},
				},
				expectedResult: &domain.Appeal{
					ID:            validApprovalActionParam.AppealID,
					AccountID:     "user@email.com",
					CreatedBy:     creator,
					ResourceID:    "1",
					Role:          "test-role",
					PolicyID:      "test-policy-id",
					PolicyVersion: 1,
					Resource: &domain.Resource{
						ID:           "1",
						URN:          "urn",
						Name:         "test-resource-name",
						ProviderType: "test-provider",
					},
					Status: domain.AppealStatusRejected,
					Approvals: []*domain.Approval{
						{
							Name:   "approval_0",
							Index:  0,
							Status: domain.ApprovalStatusApproved,
						},
						{
							Name:      "approval_1",
							Index:     1,
							Status:    domain.ApprovalStatusRejected,
							Approvers: []string{"user@email.com"},
							Actor:     &user,
							Reason:    "test-reason",
							UpdatedAt: timeNow,
						},
					},
				},
				expectedNotifications: []domain.Notification{
					{
						User: creator,
						Message: domain.NotificationMessage{
							Type: domain.NotificationTypeAppealRejected,
							Variables: map[string]interface{}{
								"resource_name": "test-resource-name (test-provider: urn)",
								"role":          "test-role",
							},
						},
					},
				},
			},
			{
				name: "reject in the middle step",
				expectedApprovalAction: domain.ApprovalAction{
					AppealID:     appealID,
					ApprovalName: "approval_1",
					Actor:        user,
					Action:       domain.AppealActionNameReject,
				},
				expectedAppealDetails: &domain.Appeal{
					ID:            validApprovalActionParam.AppealID,
					AccountID:     "user@email.com",
					CreatedBy:     creator,
					ResourceID:    "1",
					Role:          "test-role",
					PolicyID:      "test-policy-id",
					PolicyVersion: 1,
					Resource: &domain.Resource{
						ID:           "1",
						URN:          "urn",
						Name:         "test-resource-name",
						ProviderType: "test-provider",
					},
					Status: domain.AppealStatusPending,
					Approvals: []*domain.Approval{
						{
							Name:   "approval_0",
							Status: domain.ApprovalStatusApproved,
							Index:  0,
						},
						{
							Name:      "approval_1",
							Status:    domain.ApprovalStatusPending,
							Index:     1,
							Approvers: []string{"user@email.com"},
						},
						{
							Name:   "approval_2",
							Index:  2,
							Status: domain.ApprovalStatusPending,
						},
					},
				},
				expectedResult: &domain.Appeal{
					ID:            validApprovalActionParam.AppealID,
					AccountID:     "user@email.com",
					CreatedBy:     creator,
					ResourceID:    "1",
					Role:          "test-role",
					PolicyID:      "test-policy-id",
					PolicyVersion: 1,
					Resource: &domain.Resource{
						ID:           "1",
						URN:          "urn",
						Name:         "test-resource-name",
						ProviderType: "test-provider",
					},
					Status: domain.AppealStatusRejected,
					Approvals: []*domain.Approval{
						{
							Name:   "approval_0",
							Status: domain.ApprovalStatusApproved,
							Index:  0,
						},
						{
							Name:      "approval_1",
							Status:    domain.ApprovalStatusRejected,
							Index:     1,
							Approvers: []string{"user@email.com"},
							Actor:     &user,
							UpdatedAt: timeNow,
						},
						{
							Name:      "approval_2",
							Status:    domain.ApprovalStatusSkipped,
							Index:     2,
							UpdatedAt: timeNow,
						},
					},
				},
				expectedNotifications: []domain.Notification{
					{
						User: creator,
						Message: domain.NotificationMessage{
							Type: domain.NotificationTypeAppealRejected,
							Variables: map[string]interface{}{
								"resource_name": "test-resource-name (test-provider: urn)",
								"role":          "test-role",
							},
						},
					},
				},
			},
			{
				name: "should notify the next approvers if there's still manual approvals remaining ahead after approved",
				expectedApprovalAction: domain.ApprovalAction{
					AppealID:     validApprovalActionParam.AppealID,
					ApprovalName: "approval_0",
					Actor:        user,
					Action:       domain.AppealActionNameApprove,
				},
				expectedAppealDetails: &domain.Appeal{
					ID:         validApprovalActionParam.AppealID,
					AccountID:  "user@email.com",
					CreatedBy:  creator,
					ResourceID: "1",
					Role:       "test-role",
					Resource: &domain.Resource{
						ID:           "1",
						URN:          "urn",
						Name:         "test-resource-name",
						ProviderType: "test-provider",
					},
					Status: domain.AppealStatusPending,
					Approvals: []*domain.Approval{
						{
							Name:      "approval_0",
							Status:    domain.ApprovalStatusPending,
							Index:     0,
							Approvers: []string{user},
						},
						{
							Name:   "approval_1",
							Status: domain.ApprovalStatusBlocked,
							Index:  1,
							Approvers: []string{
								"nextapprover1@email.com",
								"nextapprover2@email.com",
							},
						},
					},
				},
				expectedResult: &domain.Appeal{
					ID:         validApprovalActionParam.AppealID,
					AccountID:  "user@email.com",
					CreatedBy:  creator,
					ResourceID: "1",
					Role:       "test-role",
					Resource: &domain.Resource{
						ID:           "1",
						URN:          "urn",
						Name:         "test-resource-name",
						ProviderType: "test-provider",
					},
					Status: domain.AppealStatusPending,
					Approvals: []*domain.Approval{
						{
							Name:      "approval_0",
							Status:    domain.ApprovalStatusApproved,
							Index:     0,
							Approvers: []string{user},
							Actor:     &user,
							UpdatedAt: timeNow,
						},
						{
							Name:   "approval_1",
							Status: domain.ApprovalStatusPending,
							Index:  1,
							Approvers: []string{
								"nextapprover1@email.com",
								"nextapprover2@email.com",
							},
						},
					},
				},
				expectedNotifications: []domain.Notification{
					{
						User: "nextapprover1@email.com",
						Message: domain.NotificationMessage{
							Type: domain.NotificationTypeApproverNotification,
							Variables: map[string]interface{}{
								"resource_name": "test-resource-name (test-provider: urn)",
								"role":          "test-role",
								"requestor":     creator,
								"appeal_id":     validApprovalActionParam.AppealID,
							},
						},
					},
					{
						User: "nextapprover2@email.com",
						Message: domain.NotificationMessage{
							Type: domain.NotificationTypeApproverNotification,
							Variables: map[string]interface{}{
								"resource_name": "test-resource-name (test-provider: urn)",
								"role":          "test-role",
								"requestor":     creator,
								"appeal_id":     validApprovalActionParam.AppealID,
							},
						},
					},
				},
			},
		}
		for _, tc := range testCases {
			s.Run(tc.name, func() {
				h := newServiceTestHelper()

				h.mockRepository.EXPECT().
					GetByID(h.ctxMatcher, validApprovalActionParam.AppealID).
					Return(tc.expectedAppealDetails, nil).Once()

				if tc.expectedAppealDetails.Policy == nil && tc.expectedApprovalAction.Action == domain.AppealActionNameApprove {
					mockPolicy := &domain.Policy{
						ID:      tc.expectedAppealDetails.PolicyID,
						Version: tc.expectedAppealDetails.PolicyVersion,
						Steps: []*domain.Step{
							{Name: "approval_0"},
							{Name: "approval_1"},
						},
					}
					h.mockPolicyService.EXPECT().
						GetOne(mock.Anything, tc.expectedAppealDetails.PolicyID, tc.expectedAppealDetails.PolicyVersion).
						Return(mockPolicy, nil).Once()
					tc.expectedResult.Policy = mockPolicy
				}

				if tc.expectedGrant != nil {
					h.mockProviderService.EXPECT().
						IsExclusiveRoleAssignment(mock.Anything, mock.Anything, mock.Anything).
						Return(false).Once()
					h.mockGrantService.EXPECT().
						List(mock.Anything, domain.ListGrantsFilter{
							AccountIDs:  []string{tc.expectedAppealDetails.AccountID},
							ResourceIDs: []string{tc.expectedAppealDetails.ResourceID},
							Statuses:    []string{string(domain.GrantStatusActive)},
							Roles:       []string{tc.expectedAppealDetails.Role},
							Permissions: tc.expectedAppealDetails.Permissions,
						}).Return([]domain.Grant{}, nil).Once()
					h.mockGrantService.EXPECT().
						Prepare(mock.Anything, mock.Anything).Return(tc.expectedGrant, nil).Once()

					h.mockProviderService.EXPECT().GetDependencyGrants(mock.Anything, mock.AnythingOfType("domain.Grant")).Return(nil, nil).Once()
					h.mockProviderService.EXPECT().GrantAccess(mock.Anything, grantArgMatcher(*tc.expectedGrant)).Return(nil).Once()
				}

				h.mockRepository.EXPECT().
					UpdateWithLock(h.ctxMatcher, tc.expectedApprovalAction.AppealID, mock.Anything, mock.Anything).
					RunAndReturn(func(ctx context.Context, id string, prevGrant *domain.Grant, fn func(*domain.Appeal) error) (*domain.Appeal, error) {
						freshAppeal := cloneAppealForLockCallback(tc.expectedAppealDetails)
						if err := fn(freshAppeal); err != nil {
							return nil, err
						}
						return freshAppeal, nil
					}).Once()

				h.mockNotifier.EXPECT().Notify(h.ctxMatcher, mock.Anything).Return(nil).Once()
				h.mockAuditLogger.EXPECT().Log(h.ctxMatcher, mock.Anything, mock.Anything).
					Return(nil).Once()

				actualResult, actualError := h.service.UpdateApproval(context.Background(), tc.expectedApprovalAction)
				s.NoError(actualError)
				tc.expectedResult.Policy = actualResult.Policy
				// The lock callback now returns a freshly cloned appeal, so identity comparison
				// no longer applies — assert on the fields we care about instead.
				s.Equal(tc.expectedResult.ID, actualResult.ID)
				s.Equal(tc.expectedResult.Status, actualResult.Status)

				time.Sleep(time.Millisecond)
				h.assertExpectations(s.T())
			})
		}
	})
	s.Run("should check reject for DontAllowSelfApproval flag", func() {
		creator := "creator@email.com"
		user := "user@email.com"
		testCases := []struct {
			name                   string
			expectedApprovalAction domain.ApprovalAction
			expectedAppealDetails  *domain.Appeal
			expectedResult         *domain.Appeal
			expectedNotifications  []domain.Notification
			expectedGrant          *domain.Grant
		}{
			{
				name: "rejected even when no self approval is allowed in policy step",
				expectedApprovalAction: domain.ApprovalAction{
					AppealID:     appealID,
					ApprovalName: "approval_1",
					Actor:        "user@email.com",
					Action:       domain.AppealActionNameReject,
					Reason:       "test-reason",
				},
				expectedAppealDetails: &domain.Appeal{
					ID:         validApprovalActionParam.AppealID,
					AccountID:  "user@email.com",
					CreatedBy:  creator,
					ResourceID: "1",
					Role:       "test-role",
					Resource: &domain.Resource{
						ID:           "1",
						URN:          "urn",
						Name:         "test-resource-name",
						ProviderType: "test-provider",
					},
					Status: domain.AppealStatusPending,
					Approvals: []*domain.Approval{
						{
							Name:   "approval_0",
							Index:  0,
							Status: domain.ApprovalStatusApproved,
						},
						{
							Name:      "approval_1",
							Index:     1,
							Status:    domain.ApprovalStatusPending,
							Approvers: []string{"user@email.com"},
						},
					},
					Policy: &domain.Policy{
						Steps: []*domain.Step{
							{Name: "approval_0"},
							{Name: "approval_1", DontAllowSelfApproval: true},
						},
					},
				},
				expectedResult: &domain.Appeal{
					ID:         validApprovalActionParam.AppealID,
					AccountID:  "user@email.com",
					CreatedBy:  creator,
					ResourceID: "1",
					Role:       "test-role",
					Resource: &domain.Resource{
						ID:           "1",
						URN:          "urn",
						Name:         "test-resource-name",
						ProviderType: "test-provider",
					},
					Status: domain.AppealStatusRejected,
					Approvals: []*domain.Approval{
						{
							Name:   "approval_0",
							Index:  0,
							Status: domain.ApprovalStatusApproved,
						},
						{
							Name:      "approval_1",
							Index:     1,
							Status:    domain.ApprovalStatusRejected,
							Approvers: []string{"user@email.com"},
							Actor:     &user,
							Reason:    "test-reason",
							UpdatedAt: timeNow,
						},
					},
					Policy: &domain.Policy{
						Steps: []*domain.Step{
							{Name: "approval_0"},
							{Name: "approval_1", DontAllowSelfApproval: true},
						},
					},
				},
				expectedNotifications: []domain.Notification{
					{
						User: creator,
						Message: domain.NotificationMessage{
							Type: domain.NotificationTypeAppealRejected,
							Variables: map[string]interface{}{
								"resource_name": "test-resource-name (test-provider: urn)",
								"role":          "test-role",
							},
						},
					},
				},
			},
		}
		for _, tc := range testCases {
			s.Run(tc.name, func() {
				h := newServiceTestHelper()

				h.mockRepository.EXPECT().
					GetByID(h.ctxMatcher, validApprovalActionParam.AppealID).
					Return(tc.expectedAppealDetails, nil).Once()

				if tc.expectedAppealDetails.Policy == nil && tc.expectedApprovalAction.Action == domain.AppealActionNameApprove {
					mockPolicy := &domain.Policy{
						ID:      tc.expectedAppealDetails.PolicyID,
						Version: tc.expectedAppealDetails.PolicyVersion,
						Steps: []*domain.Step{
							{Name: "approval_0"},
							{Name: "approval_1"},
						},
					}
					h.mockPolicyService.EXPECT().
						GetOne(mock.Anything, tc.expectedAppealDetails.PolicyID, tc.expectedAppealDetails.PolicyVersion).
						Return(mockPolicy, nil).Once()
					tc.expectedResult.Policy = mockPolicy
				}

				if tc.expectedGrant != nil {
					h.mockProviderService.EXPECT().
						IsExclusiveRoleAssignment(mock.Anything, mock.Anything, mock.Anything).
						Return(false).Once()
					h.mockGrantService.EXPECT().
						List(mock.Anything, domain.ListGrantsFilter{
							AccountIDs:  []string{tc.expectedAppealDetails.AccountID},
							ResourceIDs: []string{tc.expectedAppealDetails.ResourceID},
							Statuses:    []string{string(domain.GrantStatusActive)},
							Roles:       []string{tc.expectedAppealDetails.Role},
							Permissions: tc.expectedAppealDetails.Permissions,
						}).Return([]domain.Grant{}, nil).Once()
					h.mockGrantService.EXPECT().
						Prepare(mock.Anything, mock.Anything).Return(tc.expectedGrant, nil).Once()

					h.mockProviderService.EXPECT().GetDependencyGrants(mock.Anything, mock.AnythingOfType("domain.Grant")).Return(nil, nil).Once()
					h.mockProviderService.EXPECT().GrantAccess(mock.Anything, grantArgMatcher(*tc.expectedGrant)).Return(nil).Once()
				}

				h.mockRepository.EXPECT().
					UpdateWithLock(h.ctxMatcher, tc.expectedApprovalAction.AppealID, mock.Anything, mock.Anything).
					RunAndReturn(func(ctx context.Context, id string, prevGrant *domain.Grant, fn func(*domain.Appeal) error) (*domain.Appeal, error) {
						freshAppeal := cloneAppealForLockCallback(tc.expectedAppealDetails)
						if err := fn(freshAppeal); err != nil {
							return nil, err
						}
						return freshAppeal, nil
					}).Once()

				h.mockNotifier.EXPECT().Notify(h.ctxMatcher, mock.Anything).Return(nil).Once()
				h.mockAuditLogger.EXPECT().Log(h.ctxMatcher, mock.Anything, mock.Anything).
					Return(nil).Once()

				actualResult, actualError := h.service.UpdateApproval(context.Background(), tc.expectedApprovalAction)
				s.NoError(actualError)
				tc.expectedResult.Policy = actualResult.Policy
				// The lock callback now returns a freshly cloned appeal, so identity comparison
				// no longer applies — assert on the fields we care about instead.
				s.Equal(tc.expectedResult.ID, actualResult.ID)
				s.Equal(tc.expectedResult.Status, actualResult.Status)

				time.Sleep(time.Millisecond)
				h.assertExpectations(s.T())
			})
		}
	})

	s.Run("should check approve for DontAllowSelfApproval flag", func() {
		creator := "user@email.com"
		testCases := []struct {
			name                   string
			expectedApprovalAction domain.ApprovalAction
			expectedAppealDetails  *domain.Appeal
			expectedResult         *domain.Appeal
			expectedNotifications  []domain.Notification
			expectedGrant          *domain.Grant
			expectedError          error
		}{
			{
				name:                   "not approved when no self approval is allowed in policy step",
				expectedApprovalAction: validApprovalActionParam,
				expectedAppealDetails: &domain.Appeal{
					ID:         validApprovalActionParam.AppealID,
					AccountID:  "user@email.com",
					CreatedBy:  creator,
					ResourceID: "1",
					Role:       "test-role",
					Resource: &domain.Resource{
						ID:           "1",
						URN:          "urn",
						Name:         "test-resource-name",
						ProviderType: "test-provider",
					},
					Status: domain.AppealStatusPending,
					Approvals: []*domain.Approval{
						{
							Name:   "approval_0",
							Status: domain.ApprovalStatusApproved,
							Index:  0,
						},
						{
							Name:      "approval_1",
							Status:    domain.ApprovalStatusPending,
							Index:     1,
							Approvers: []string{"user@email.com"},
						},
					},
				},
				expectedResult: nil,
				expectedError:  appeal.ErrSelfApprovalNotAllowed,
			},
		}
		for _, tc := range testCases {
			s.Run(tc.name, func() {
				h := newServiceTestHelper()

				h.mockRepository.EXPECT().
					GetByID(h.ctxMatcher, validApprovalActionParam.AppealID).
					Return(tc.expectedAppealDetails, nil).Once()

				if tc.expectedApprovalAction.Action == domain.AppealActionNameApprove &&
					tc.expectedAppealDetails.Policy == nil {
					mockPolicy := &domain.Policy{
						ID:      tc.expectedAppealDetails.PolicyID,
						Version: tc.expectedAppealDetails.PolicyVersion,
						Steps: []*domain.Step{
							{Name: "approval_0"},
							{Name: "approval_1", DontAllowSelfApproval: true},
						},
					}
					h.mockPolicyService.EXPECT().
						GetOne(mock.Anything, tc.expectedAppealDetails.PolicyID, tc.expectedAppealDetails.PolicyVersion).
						Return(mockPolicy, nil).Once()
					tc.expectedAppealDetails.Policy = mockPolicy
				}

				// Self-approval check now runs in phase 2 on the snapshot — the locked
				// commit path is never reached, so no UpdateWithLock mock is needed.

				actualResult, actualError := h.service.UpdateApproval(context.Background(), tc.expectedApprovalAction)
				s.Nil(actualResult)
				s.ErrorIs(actualError, tc.expectedError)
			})
		}
	})

	s.Run("should handle custom steps with self-approval check", func() {
		h := newServiceTestHelper()
		defer h.assertExpectations(s.T())

		appealID := uuid.New().String()
		userActor := "user@example.com"

		testAppeal := &domain.Appeal{
			ID:            appealID,
			CreatedBy:     userActor,
			Status:        domain.AppealStatusPending,
			PolicyID:      "policy-1",
			PolicyVersion: 1,
			ResourceID:    "resource-1",
			Resource: &domain.Resource{
				ID:           "resource-1",
				URN:          "test:resource:1",
				Name:         "Test Resource",
				ProviderType: "test-provider",
			},
			Policy: &domain.Policy{
				ID:      "policy-1",
				Version: 1,
				CustomSteps: &domain.CustomSteps{
					Type: "custom",
				},
			},
			Approvals: []*domain.Approval{
				{
					ID:                    "approval-1",
					Name:                  "custom_approval",
					Index:                 0,
					Status:                domain.ApprovalStatusPending,
					DontAllowSelfApproval: true,
					Approvers:             []string{userActor},
				},
			},
		}

		action := domain.ApprovalAction{
			AppealID:     appealID,
			ApprovalName: "custom_approval",
			Actor:        userActor,
			Action:       "approve",
		}

		h.mockRepository.EXPECT().GetByID(h.ctxMatcher, appealID).Return(testAppeal, nil).Once()
		// Self-approval check now runs in phase 2 on the snapshot — UpdateWithLock
		// is never reached for this failure case.

		actualResult, actualError := h.service.UpdateApproval(context.Background(), action)

		s.Nil(actualResult)
		s.ErrorIs(actualError, appeal.ErrSelfApprovalNotAllowed)
	})

	s.Run("should allow custom step approval when self-approval is allowed", func() {
		h := newServiceTestHelper()
		defer h.assertExpectations(s.T())

		appealID := uuid.New().String()
		userActor := "user@example.com"

		testAppeal := &domain.Appeal{
			ID:            appealID,
			CreatedBy:     userActor,
			Status:        domain.AppealStatusPending,
			PolicyID:      "policy-1",
			PolicyVersion: 1,
			ResourceID:    "resource-1",
			Resource: &domain.Resource{
				ID:           "resource-1",
				URN:          "test:resource:1",
				Name:         "Test Resource",
				ProviderType: "test-provider",
			},
			Policy: &domain.Policy{
				ID:      "policy-1",
				Version: 1,
				CustomSteps: &domain.CustomSteps{
					Type: "custom",
				},
			},
			Approvals: []*domain.Approval{
				{
					ID:                    "approval-1",
					Name:                  "custom_approval",
					Index:                 0,
					Status:                domain.ApprovalStatusPending,
					DontAllowSelfApproval: false,
					Approvers:             []string{userActor},
				},
			},
		}

		action := domain.ApprovalAction{
			AppealID:     appealID,
			ApprovalName: "custom_approval",
			Actor:        userActor,
			Action:       "approve",
			Reason:       "approved",
		}

		h.mockRepository.EXPECT().GetByID(h.ctxMatcher, appealID).Return(testAppeal, nil).Once()
		h.mockProviderService.EXPECT().
			IsExclusiveRoleAssignment(mock.Anything, mock.Anything, mock.Anything).
			Return(false).Once()
		h.mockGrantService.EXPECT().
			List(h.ctxMatcher, domain.ListGrantsFilter{
				AccountIDs:  []string{testAppeal.AccountID},
				ResourceIDs: []string{testAppeal.ResourceID},
				Statuses:    []string{string(domain.GrantStatusActive)},
				Roles:       []string{testAppeal.Role},
				Permissions: testAppeal.Permissions,
			}).Return([]domain.Grant{}, nil).Once()
		h.mockGrantService.EXPECT().
			Prepare(mock.Anything, mock.Anything).Return(&domain.Grant{
			Status:      domain.GrantStatusActive,
			AccountID:   userActor,
			AccountType: domain.DefaultAppealAccountType,
			ResourceID:  "resource-1",
			Role:        "test-role",
			IsPermanent: true,
		}, nil).Once()
		h.mockProviderService.EXPECT().GetDependencyGrants(mock.Anything, mock.AnythingOfType("domain.Grant")).Return(nil, nil).Once()
		h.mockProviderService.EXPECT().GrantAccess(mock.Anything, mock.Anything).Return(nil).Once()
		h.mockRepository.EXPECT().
			UpdateWithLock(h.ctxMatcher, appealID, mock.Anything, mock.Anything).
			RunAndReturn(func(ctx context.Context, id string, prevGrant *domain.Grant, fn func(*domain.Appeal) error) (*domain.Appeal, error) {
				freshAppeal := cloneAppealForLockCallback(testAppeal)
				if err := fn(freshAppeal); err != nil {
					return nil, err
				}
				return freshAppeal, nil
			}).Once()
		h.mockNotifier.EXPECT().Notify(h.ctxMatcher, mock.Anything).Return(nil).Once()
		h.mockAuditLogger.EXPECT().Log(h.ctxMatcher, mock.Anything, mock.Anything).Return(nil).Once()

		actualResult, actualError := h.service.UpdateApproval(context.Background(), action)

		s.NoError(actualError)
		s.NotNil(actualResult)
	})

	s.Run("should reject the second concurrent approval when two approvers submit simultaneously", func() {
		sharedAppealID := uuid.New().String()
		actor1 := "approver1@example.com"
		actor2 := "approver2@example.com"
		policy := &domain.Policy{
			Steps: []*domain.Step{
				{Name: "step1", Approvers: []string{actor1, actor2}},
			},
		}

		newPendingAppeal := func() *domain.Appeal {
			return &domain.Appeal{
				ID:            sharedAppealID,
				Status:        domain.AppealStatusPending,
				PolicyID:      "policy-1",
				PolicyVersion: 1,
				AccountID:     "user@example.com",
				CreatedBy:     "user@example.com",
				ResourceID:    "resource-1",
				Role:          "viewer",
				Resource: &domain.Resource{
					ID:           "resource-1",
					URN:          "urn:resource:1",
					Name:         "Resource One",
					ProviderType: "bigquery",
				},
				Approvals: []*domain.Approval{
					{
						Name:      "step1",
						Index:     0,
						Status:    domain.ApprovalStatusPending,
						Approvers: []string{actor1, actor2},
					},
				},
			}
		}

		// Each goroutine gets its own independent copy — no shared pointer mutation.
		appeal1 := newPendingAppeal()
		appeal2 := newPendingAppeal()

		// The appeal as it looks after actor1 has already approved (inside the lock).
		// Status is approved so checkIfAppealStatusStillPending fires correctly.
		alreadyApprovedAppeal := &domain.Appeal{
			ID:            sharedAppealID,
			Status:        domain.AppealStatusApproved,
			PolicyID:      "policy-1",
			PolicyVersion: 1,
			AccountID:     "user@example.com",
			CreatedBy:     "user@example.com",
			ResourceID:    "resource-1",
			Role:          "viewer",
			Resource: &domain.Resource{
				ID:           "resource-1",
				URN:          "urn:resource:1",
				Name:         "Resource One",
				ProviderType: "bigquery",
			},
			Approvals: []*domain.Approval{
				{
					Name:      "step1",
					Index:     0,
					Status:    domain.ApprovalStatusApproved,
					Approvers: []string{actor1, actor2},
				},
			},
		}

		action1 := domain.ApprovalAction{
			AppealID:     sharedAppealID,
			ApprovalName: "step1",
			Actor:        actor1,
			Action:       domain.AppealActionNameApprove,
		}
		action2 := domain.ApprovalAction{
			AppealID:     sharedAppealID,
			ApprovalName: "step1",
			Actor:        actor2,
			Action:       domain.AppealActionNameApprove,
		}

		h1 := newServiceTestHelper()
		h2 := newServiceTestHelper()

		// Each goroutine reads its own independent pending snapshot.
		h1.mockRepository.EXPECT().GetByID(h1.ctxMatcher, sharedAppealID).Return(appeal1, nil).Once()
		h2.mockRepository.EXPECT().GetByID(h2.ctxMatcher, sharedAppealID).Return(appeal2, nil).Once()

		h1.mockPolicyService.EXPECT().GetOne(mock.Anything, "policy-1", uint(1)).Return(policy, nil).Once()
		h2.mockPolicyService.EXPECT().GetOne(mock.Anything, "policy-1", uint(1)).Return(policy, nil).Once()

		// Actor 1 pre-lock: prepares the grant and grants upstream access while the appeal is
		// still pending. With the restored flow, all side effects happen before the locked commit.
		h1.mockProviderService.EXPECT().IsExclusiveRoleAssignment(mock.Anything, mock.Anything, mock.Anything).Return(false).Once()
		h1.mockGrantService.EXPECT().List(mock.Anything, mock.Anything).Return([]domain.Grant{}, nil).Once()
		h1.mockGrantService.EXPECT().Prepare(mock.Anything, mock.Anything).Return(&domain.Grant{
			Status:     domain.GrantStatusActive,
			AccountID:  appeal1.AccountID,
			ResourceID: appeal1.ResourceID,
			Role:       appeal1.Role,
		}, nil).Once()
		h1.mockProviderService.EXPECT().GetDependencyGrants(mock.Anything, mock.AnythingOfType("domain.Grant")).Return(nil, nil).Once()
		h1.mockProviderService.EXPECT().GrantAccess(mock.Anything, mock.Anything).Return(nil).Once()

		// Actor 1 wins the lock: callback runs against a fresh pending appeal and succeeds.
		h1.mockRepository.EXPECT().
			UpdateWithLock(h1.ctxMatcher, sharedAppealID, mock.Anything, mock.Anything).
			RunAndReturn(func(ctx context.Context, id string, prevGrant *domain.Grant, fn func(*domain.Appeal) error) (*domain.Appeal, error) {
				freshAppeal := cloneAppealForLockCallback(appeal1)
				if err := fn(freshAppeal); err != nil {
					return nil, err
				}
				return freshAppeal, nil
			}).Once()
		h1.mockNotifier.EXPECT().Notify(h1.ctxMatcher, mock.Anything).Return(nil).Once()
		h1.mockAuditLogger.EXPECT().Log(h1.ctxMatcher, mock.Anything, mock.Anything).Return(nil).Once()

		// Actor 2 also runs side effects pre-lock — its snapshot still looks pending. The
		// upstream GrantAccess for actor 2 is effectively a duplicate of actor 1's, which the
		// provider treats as idempotent (no real harm).
		h2.mockProviderService.EXPECT().IsExclusiveRoleAssignment(mock.Anything, mock.Anything, mock.Anything).Return(false).Once()
		h2.mockGrantService.EXPECT().List(mock.Anything, mock.Anything).Return([]domain.Grant{}, nil).Once()
		h2.mockGrantService.EXPECT().Prepare(mock.Anything, mock.Anything).Return(&domain.Grant{
			Status:     domain.GrantStatusActive,
			AccountID:  appeal2.AccountID,
			ResourceID: appeal2.ResourceID,
			Role:       appeal2.Role,
		}, nil).Once()
		h2.mockProviderService.EXPECT().GetDependencyGrants(mock.Anything, mock.AnythingOfType("domain.Grant")).Return(nil, nil).Once()
		h2.mockProviderService.EXPECT().GrantAccess(mock.Anything, mock.Anything).Return(nil).Once()

		// Actor 2 attempts the locked commit after actor 1 has committed: the re-read sees the
		// already-approved state and the callback returns ErrAppealNotEligibleForApproval.
		// shouldRevokeOnCommitFailure recognises this as a race-loss error and skips compensation
		// — revoking would undo actor 1's just-granted access.
		h2.mockRepository.EXPECT().
			UpdateWithLock(h2.ctxMatcher, sharedAppealID, mock.Anything, mock.Anything).
			RunAndReturn(func(ctx context.Context, id string, prevGrant *domain.Grant, fn func(*domain.Appeal) error) (*domain.Appeal, error) {
				return nil, fn(alreadyApprovedAppeal)
			}).Once()

		var wg sync.WaitGroup
		var result1 *domain.Appeal
		var err1, err2 error

		wg.Add(2)
		go func() {
			defer wg.Done()
			result1, err1 = h1.service.UpdateApproval(context.Background(), action1)
		}()
		go func() {
			defer wg.Done()
			_, err2 = h2.service.UpdateApproval(context.Background(), action2)
		}()
		wg.Wait()

		time.Sleep(200 * time.Millisecond)

		s.NoError(err1)
		s.NotNil(result1)

		s.ErrorIs(err2, appeal.ErrAppealNotEligibleForApproval,
			"second concurrent approval must be rejected because the appeal is already approved")

		h1.assertExpectations(s.T())
		h2.assertExpectations(s.T())
	})
}

func (s *ServiceTestSuite) TestGrantAccessToProvider() {
	s.Run("should return error when policy is not found", func() {
		h := newServiceTestHelper()
		defer h.assertExpectations(s.T())
		expectedError := errors.New("retrieving policy: not found")

		h.mockPolicyService.EXPECT().GetOne(mock.Anything, "policy_1", uint(1)).Return(nil, errors.New("not found")).Once()

		actualError := h.service.GrantAccessToProvider(context.Background(), &domain.Appeal{
			PolicyID:      "policy_1",
			PolicyVersion: 1,
		})

		s.EqualError(actualError, expectedError.Error())
	})

	s.Run("handle appeal requirements", func() {
		s.Run("reuse permanent membership and grant the requested group", func() {
			h := newServiceTestHelper()
			defer h.assertExpectations(s.T())

			membership := &domain.Resource{ID: "membership", Type: "portal_user", ProviderType: "custom_http", ProviderURN: "portal"}
			target := &domain.ResourceIdentifier{ID: membership.ID}
			providerConfig := &domain.ProviderConfig{}
			h.mockResourceService.EXPECT().Get(mock.Anything, target).Return(membership, nil).Once()
			h.mockProviderService.EXPECT().Find(mock.Anything, domain.ListProvidersFilter{
				Types: []string{"custom_http"}, URNs: []string{"portal"},
			}).Return([]*domain.Provider{{Config: providerConfig}}, nil).Once()
			h.mockProviderService.EXPECT().GetPermissions(mock.Anything, providerConfig, "portal_user", "member").
				Return([]interface{}{"member"}, nil).Once()
			h.mockGrantService.EXPECT().List(mock.Anything, mock.Anything).
				Return([]domain.Grant{{AccountID: "user@example.test", Permissions: []string{"member"}, IsPermanent: true}}, nil).Once()
			h.mockProviderService.EXPECT().GetDependencyGrants(mock.Anything, mock.Anything).Return(nil, nil).Once()
			h.mockProviderService.EXPECT().GrantAccess(mock.Anything, mock.MatchedBy(func(grant domain.Grant) bool {
				return grant.ResourceID == "group"
			})).Return(nil).Once()

			err := h.service.GrantAccessToProvider(context.Background(), &domain.Appeal{
				AccountID:   "user@example.test",
				AccountType: domain.DefaultAppealAccountType,
				Resource:    &domain.Resource{ID: "group", Type: "group", ProviderType: "custom_http"},
				Grant:       &domain.Grant{ResourceID: "group"},
				Policy: &domain.Policy{Requirements: []*domain.Requirement{{
					On: &domain.RequirementTrigger{ResourceType: "group"},
					Appeals: []*domain.AdditionalAppeal{{
						Resource: target, Role: "member", ReuseActiveGrant: true,
						Options: &domain.AppealOptions{Duration: "0h"},
					}},
				}}},
			})
			s.Require().NoError(err)
			h.mockRepository.AssertNotCalled(s.T(), "BulkUpsert", mock.Anything, mock.Anything)
		})

		s.Run("matching error", func() {
			h := newServiceTestHelper()
			defer h.assertExpectations(s.T())
			expectedError := errors.New("handling appeal requirements: evaluating requirements[1]: error parsing regexp: missing closing ]: `[InvalidRegex`")

			h.mockPolicyService.
				On("GetOne", mock.Anything, "policy_1", uint(1)).
				Return(&domain.Policy{
					ID:      "policy_1",
					Version: 1,
					Requirements: []*domain.Requirement{
						{
							On: &domain.RequirementTrigger{
								ProviderType: "not-matching",
							},
						},
						{
							On: &domain.RequirementTrigger{
								ProviderType: "[InvalidRegex",
							},
						},
					},
				}, nil).Once()

			actualError := h.service.GrantAccessToProvider(context.Background(), &domain.Appeal{
				PolicyID:      "policy_1",
				PolicyVersion: 1,
				Resource: &domain.Resource{
					ProviderType: "example-provider",
				},
			})
			s.EqualError(actualError, expectedError.Error())
		})
	})

	s.Run("should return error when grant access to provider fails", func() {
		h := newServiceTestHelper()
		defer h.assertExpectations(s.T())
		expectedError := errors.New("granting access: error")

		h.mockPolicyService.
			On("GetOne", mock.Anything, "policy_1", uint(1)).
			Return(&domain.Policy{
				ID:      "policy_1",
				Version: 1,
			}, nil).Once()

		h.mockProviderService.EXPECT().GetDependencyGrants(mock.Anything, mock.AnythingOfType("domain.Grant")).Return(nil, nil).Once()
		h.mockProviderService.EXPECT().GrantAccess(mock.Anything, mock.Anything).Return(fmt.Errorf("error")).Once()

		actualError := h.service.GrantAccessToProvider(context.Background(), &domain.Appeal{
			PolicyID:      "policy_1",
			PolicyVersion: 1,
			Grant:         &domain.Grant{},
		})
		s.EqualError(actualError, expectedError.Error())
	})

	s.Run("should be able to grant access", func() {
		h := newServiceTestHelper()
		defer h.assertExpectations(s.T())
		h.mockPolicyService.
			On("GetOne", mock.Anything, "policy_1", uint(1)).
			Return(&domain.Policy{
				ID:      "policy_1",
				Version: 1,
			}, nil).Once()

		h.mockProviderService.EXPECT().GetDependencyGrants(mock.Anything, mock.AnythingOfType("domain.Grant")).Return(nil, nil).Once()
		h.mockProviderService.EXPECT().GrantAccess(mock.Anything, mock.Anything).Return(nil).Once()

		actualError := h.service.GrantAccessToProvider(context.Background(), &domain.Appeal{
			PolicyID:      "policy_1",
			PolicyVersion: 1,
			Grant:         &domain.Grant{},
		})
		s.Nil(actualError, actualError)
	})
}

func (s *ServiceTestSuite) TestCancel() {
	s.Run("should return error if appeal id is empty", func() {
		h := newServiceTestHelper()
		defer h.assertExpectations(s.T())
		id := ""
		expectedErr := appeal.ErrAppealIDEmptyParam

		actualResult, actualErr := h.service.Cancel(context.Background(), id)
		s.Nil(actualResult)
		s.EqualError(actualErr, expectedErr.Error())
	})

	s.Run("should return error if appeal id is invalid", func() {
		h := newServiceTestHelper()
		defer h.assertExpectations(s.T())
		id := "abc"
		expectedErr := appeal.InvalidError{AppealID: id}

		actualResult, actualErr := h.service.Cancel(context.Background(), id)
		s.Nil(actualResult)
		s.EqualError(actualErr, expectedErr.Error())
	})
}

func (s *ServiceTestSuite) TestAddApprover() {
	s.Run("should return appeal on success", func() {
		appealID := uuid.New().String()
		approvalID := uuid.New().String()
		approvalName := "test-approval-name"
		newApprover := "user@example.com"

		testCases := []struct {
			name, appealID, approvalID, newApprover string
		}{
			{
				name:     "with approval ID",
				appealID: appealID, approvalID: approvalID, newApprover: newApprover,
			},
			{
				name:     "with approval name",
				appealID: appealID, approvalID: approvalName, newApprover: newApprover,
			},
		}

		for _, tc := range testCases {
			s.Run(tc.name, func() {
				h := newServiceTestHelper()
				expectedAppeal := &domain.Appeal{
					ID:     appealID,
					Status: domain.AppealStatusPending,
					Approvals: []*domain.Approval{
						{
							ID:       approvalID,
							AppealID: appealID,
							Name:     approvalName,
							Status:   domain.ApprovalStatusPending,
							Approvers: []string{
								"existing.approver@example.com",
							},
						},
					},
					Resource: &domain.Resource{},
				}
				expectedApproval := &domain.Approval{
					ID:       approvalID,
					AppealID: appealID,
					Name:     approvalName,
					Status:   domain.ApprovalStatusPending,
					Approvers: []string{
						"existing.approver@example.com",
						tc.newApprover,
					},
				}
				h.mockRepository.EXPECT().
					GetByID(h.ctxMatcher, appealID).
					Return(expectedAppeal, nil).Once()
				h.mockApprovalService.EXPECT().
					AddApprover(h.ctxMatcher, approvalID, newApprover).
					Return(nil).Once()
				h.mockAuditLogger.EXPECT().
					Log(h.ctxMatcher, appeal.AuditKeyAddApprover, mock.MatchedBy(func(arg any) bool {
						auditData := arg.(map[string]any)
						return (auditData["id"] == approvalID || auditData["name"] == approvalID) &&
							auditData["appeal_id"] == appealID &&
							auditData["affected_approver"] == newApprover
					})).Return(nil).Once()
				h.mockNotifier.EXPECT().
					Notify(h.ctxMatcher, mock.Anything).
					Run(func(ctx context.Context, notifications []domain.Notification) {
						assert.Equal(s.T(), len(notifications), 1)
						n := notifications[0]
						assert.Equal(s.T(), tc.newApprover, n.User)
						assert.Equal(s.T(), domain.NotificationTypeApproverNotification, n.Message.Type)
					}).
					Return(nil).Once()

				actualAppeal, actualError := h.service.AddApprover(context.Background(), appealID, approvalID, newApprover)
				time.Sleep(time.Millisecond)

				s.NoError(actualError)
				s.Equal(expectedApproval, actualAppeal.Approvals[0])

				time.Sleep(time.Millisecond)
				h.assertExpectations(s.T())
			})
		}
	})

	s.Run("params validation", func() {
		h := newServiceTestHelper()
		defer h.assertExpectations(s.T())
		testCases := []struct {
			name, appealID, approvalID, email string
		}{
			{
				name:       "empty appealID",
				approvalID: uuid.New().String(),
				email:      "user@example.com",
			},
			{
				name:     "empty approvalID",
				appealID: uuid.New().String(),
				email:    "user@example.com",
			},
			{
				name:       "empty email",
				appealID:   uuid.New().String(),
				approvalID: uuid.New().String(),
			},
			{
				name:       "invalid email",
				appealID:   uuid.New().String(),
				approvalID: uuid.New().String(),
				email:      "invalid email",
			},
		}

		for _, tc := range testCases {
			s.Run(tc.name, func() {
				appeal, err := h.service.AddApprover(context.Background(), tc.appealID, tc.approvalID, tc.email)

				s.Nil(appeal)
				s.Error(err)
			})
		}
	})

	s.Run("should return error if getting appeal details returns an error", func() {
		h := newServiceTestHelper()
		defer h.assertExpectations(s.T())
		expectedError := errors.New("unexpected error")
		h.mockRepository.EXPECT().
			GetByID(h.ctxMatcher, mock.Anything).
			Return(nil, expectedError).Once()

		appeal, err := h.service.AddApprover(context.Background(), uuid.New().String(), uuid.New().String(), "user@example.com")

		s.Nil(appeal)
		s.ErrorIs(err, expectedError)
	})

	s.Run("should return error if appeal status is not pending", func() {
		h := newServiceTestHelper()
		defer h.assertExpectations(s.T())
		approvalID := uuid.New().String()
		expectedError := appeal.ErrUnableToAddApprover
		expectedAppeal := &domain.Appeal{
			Status: domain.AppealStatusApproved,
			Approvals: []*domain.Approval{
				{
					ID: approvalID,
				},
			},
		}
		h.mockRepository.EXPECT().
			GetByID(h.ctxMatcher, mock.Anything).
			Return(expectedAppeal, nil).Once()

		appeal, err := h.service.AddApprover(context.Background(), uuid.New().String(), approvalID, "user@example.com")

		s.Nil(appeal)
		s.ErrorIs(err, expectedError)
	})

	s.Run("should return error if approval is stale", func() {
		h := newServiceTestHelper()
		defer h.assertExpectations(s.T())
		dummyAppealID := uuid.New().String()
		approvalID := uuid.New().String()
		expectedError := appeal.ErrUnableToAddApprover
		expectedAppeal := &domain.Appeal{
			Status: domain.AppealStatusPending,
			Approvals: []*domain.Approval{
				{
					ID:      approvalID,
					IsStale: true,
				},
				{
					ID:      uuid.New().String(),
					IsStale: false,
				},
			},
		}
		h.mockRepository.EXPECT().
			GetByID(h.ctxMatcher, mock.Anything).
			Return(expectedAppeal, nil).Once()

		appeal, err := h.service.AddApprover(context.Background(), dummyAppealID, approvalID, "user@example.com")

		s.Nil(appeal)
		s.ErrorIs(err, expectedError)
		s.EqualError(err, "unable to add a new approver: can't add new approver to a stale approval")
	})

	s.Run("should return error if approval not found", func() {
		h := newServiceTestHelper()
		defer h.assertExpectations(s.T())
		expectedError := appeal.ErrApprovalNotFound
		expectedAppeal := &domain.Appeal{
			Status: domain.AppealStatusPending,
			Approvals: []*domain.Approval{
				{
					ID: "foobar",
				},
			},
		}
		h.mockRepository.EXPECT().
			GetByID(h.ctxMatcher, mock.Anything).
			Return(expectedAppeal, nil).Once()

		appeal, err := h.service.AddApprover(context.Background(), uuid.New().String(), uuid.New().String(), "user@example.com")

		s.Nil(appeal)
		s.ErrorIs(err, expectedError)
	})

	s.Run("should return error if approval status is not pending or blocked", func() {
		h := newServiceTestHelper()
		defer h.assertExpectations(s.T())
		expectedError := appeal.ErrUnableToAddApprover
		approvalID := uuid.New().String()
		expectedAppeal := &domain.Appeal{
			Status: domain.AppealStatusPending,
			Approvals: []*domain.Approval{
				{
					ID:     approvalID,
					Status: domain.ApprovalStatusApproved,
				},
			},
		}
		h.mockRepository.EXPECT().
			GetByID(h.ctxMatcher, mock.Anything).
			Return(expectedAppeal, nil).Once()

		appeal, err := h.service.AddApprover(context.Background(), uuid.New().String(), approvalID, "user@example.com")

		s.Nil(appeal)
		s.ErrorIs(err, expectedError)
	})

	s.Run("should return error if approval is a manual step", func() {
		h := newServiceTestHelper()
		defer h.assertExpectations(s.T())
		expectedError := appeal.ErrUnableToAddApprover
		approvalID := uuid.New().String()
		expectedAppeal := &domain.Appeal{
			Status: domain.AppealStatusPending,
			Approvals: []*domain.Approval{
				{
					ID:        approvalID,
					Status:    domain.ApprovalStatusBlocked,
					Approvers: nil,
				},
			},
		}
		h.mockRepository.EXPECT().
			GetByID(h.ctxMatcher, mock.Anything).
			Return(expectedAppeal, nil).Once()

		appeal, err := h.service.AddApprover(context.Background(), uuid.New().String(), approvalID, "user@example.com")

		s.Nil(appeal)
		s.ErrorIs(err, expectedError)
	})

	s.Run("should return error if approval service returns an error when adding the new approver", func() {
		h := newServiceTestHelper()
		defer h.assertExpectations(s.T())
		expectedError := errors.New("unexpected error")
		approvalID := uuid.New().String()
		expectedAppeal := &domain.Appeal{
			Status: domain.AppealStatusPending,
			Approvals: []*domain.Approval{
				{
					ID:        approvalID,
					Status:    domain.ApprovalStatusPending,
					Approvers: []string{"approver1@example.com"},
				},
			},
		}
		h.mockRepository.EXPECT().
			GetByID(h.ctxMatcher, mock.Anything).
			Return(expectedAppeal, nil).Once()
		h.mockApprovalService.EXPECT().AddApprover(mock.Anything, mock.Anything, mock.Anything).Return(expectedError).Once()

		appeal, err := h.service.AddApprover(context.Background(), uuid.New().String(), approvalID, "user@example.com")

		s.Nil(appeal)
		s.ErrorIs(err, expectedError)
	})

	s.Run("should return error if the new approver is already exist on the current approval", func() {
		h := newServiceTestHelper()
		defer h.assertExpectations(s.T())
		expectedError := appeal.ErrUnableToAddApprover
		approvalID := uuid.New().String()
		expectedAppeal := &domain.Appeal{
			Status: domain.AppealStatusPending,
			Approvals: []*domain.Approval{
				{
					ID:        approvalID,
					Status:    domain.ApprovalStatusPending,
					Approvers: []string{"existing.approver@example.com"},
				},
			},
		}
		h.mockRepository.EXPECT().
			GetByID(h.ctxMatcher, mock.Anything).
			Return(expectedAppeal, nil).Once()

		appeal, err := h.service.AddApprover(context.Background(), uuid.New().String(), approvalID, "existing.approver@example.com")

		s.Nil(appeal)
		s.ErrorIs(err, expectedError)
	})
}

func (s *ServiceTestSuite) TestDeleteApprover() {
	s.Run("should return nil error on success", func() {
		h := newServiceTestHelper()
		defer h.assertExpectations(s.T())
		appealID := uuid.New().String()
		approvalID := uuid.New().String()
		approvalName := "test-approval-name"
		approverEmail := "user@example.com"

		testCases := []struct {
			name, appealID, approvalID, newApprover string
		}{
			{
				name:     "with approval ID",
				appealID: appealID, approvalID: approvalID, newApprover: approverEmail,
			},
			{
				name:     "with approval name",
				appealID: appealID, approvalID: approvalName, newApprover: approverEmail,
			},
		}

		for _, tc := range testCases {
			s.Run(tc.name, func() {
				expectedAppeal := &domain.Appeal{
					ID:     appealID,
					Status: domain.AppealStatusPending,
					Approvals: []*domain.Approval{
						{
							ID:       approvalID,
							AppealID: appealID,
							Name:     approvalName,
							Status:   domain.ApprovalStatusPending,
							Approvers: []string{
								"approver1@example.com",
								tc.newApprover,
							},
						},
					},
					Resource: &domain.Resource{},
				}
				expectedApproval := &domain.Approval{
					ID:       approvalID,
					AppealID: appealID,
					Name:     approvalName,
					Status:   domain.ApprovalStatusPending,
					Approvers: []string{
						"approver1@example.com",
					},
				}
				h.mockRepository.EXPECT().
					GetByID(h.ctxMatcher, appealID).
					Return(expectedAppeal, nil).Once()
				h.mockApprovalService.EXPECT().
					DeleteApprover(h.ctxMatcher, approvalID, approverEmail).
					Return(nil).Once()
				h.mockAuditLogger.EXPECT().
					Log(h.ctxMatcher, appeal.AuditKeyDeleteApprover, mock.MatchedBy(func(arg any) bool {
						auditData := arg.(map[string]any)
						return (auditData["id"] == approvalID || auditData["name"] == approvalID) &&
							auditData["appeal_id"] == appealID &&
							auditData["affected_approver"] == approverEmail
					})).Return(nil).Once()

				actualAppeal, actualError := h.service.DeleteApprover(context.Background(), appealID, approvalID, approverEmail)
				time.Sleep(time.Millisecond)

				s.NoError(actualError)
				s.Equal(expectedApproval, actualAppeal.Approvals[0])
			})
		}
	})

	s.Run("params validation", func() {
		h := newServiceTestHelper()
		defer h.assertExpectations(s.T())
		testCases := []struct {
			name, appealID, approvalID, email string
		}{
			{
				name:       "empty appealID",
				approvalID: uuid.New().String(),
				email:      "user@example.com",
			},
			{
				name:     "empty approvalID",
				appealID: uuid.New().String(),
				email:    "user@example.com",
			},
			{
				name:       "empty email",
				appealID:   uuid.New().String(),
				approvalID: uuid.New().String(),
			},
			{
				name:       "invalid email",
				appealID:   uuid.New().String(),
				approvalID: uuid.New().String(),
				email:      "invalid email",
			},
		}

		for _, tc := range testCases {
			s.Run(tc.name, func() {
				appeal, err := h.service.DeleteApprover(context.Background(), tc.appealID, tc.approvalID, tc.email)

				s.Nil(appeal)
				s.Error(err)
			})
		}
	})

	s.Run("should return error if getting appeal details returns an error", func() {
		h := newServiceTestHelper()
		defer h.assertExpectations(s.T())
		expectedError := errors.New("unexpected error")
		h.mockRepository.EXPECT().
			GetByID(h.ctxMatcher, mock.Anything).
			Return(nil, expectedError).Once()

		appeal, err := h.service.DeleteApprover(context.Background(), uuid.New().String(), uuid.New().String(), "user@example.com")

		s.Nil(appeal)
		s.ErrorIs(err, expectedError)
	})

	s.Run("should return error if appeal status is not pending", func() {
		h := newServiceTestHelper()
		defer h.assertExpectations(s.T())
		approvalID := uuid.New().String()
		expectedError := appeal.ErrUnableToDeleteApprover
		expectedAppeal := &domain.Appeal{
			Status: domain.AppealStatusApproved,
			Approvals: []*domain.Approval{
				{
					ID: approvalID,
				},
			},
		}
		h.mockRepository.EXPECT().
			GetByID(h.ctxMatcher, mock.Anything).
			Return(expectedAppeal, nil).Once()

		appeal, err := h.service.DeleteApprover(context.Background(), uuid.New().String(), approvalID, "user@example.com")

		s.Nil(appeal)
		s.ErrorIs(err, expectedError)
	})

	s.Run("should return error if approval is stale", func() {
		h := newServiceTestHelper()
		defer h.assertExpectations(s.T())
		dummyAppealID := uuid.New().String()
		approvalID := uuid.New().String()
		expectedError := appeal.ErrUnableToDeleteApprover
		expectedAppeal := &domain.Appeal{
			Status: domain.AppealStatusPending,
			Approvals: []*domain.Approval{
				{
					ID:      approvalID,
					IsStale: true,
				},
				{
					ID:      uuid.New().String(),
					IsStale: false,
				},
			},
		}
		h.mockRepository.EXPECT().
			GetByID(h.ctxMatcher, mock.Anything).
			Return(expectedAppeal, nil).Once()

		appeal, err := h.service.DeleteApprover(context.Background(), dummyAppealID, approvalID, "user@example.com")

		s.Nil(appeal)
		s.ErrorIs(err, expectedError)
		s.EqualError(err, "unable to remove approver: can't delete approver in a stale approval")
	})

	s.Run("should return error if approval status is not pending or blocked", func() {
		h := newServiceTestHelper()
		defer h.assertExpectations(s.T())
		expectedError := appeal.ErrUnableToDeleteApprover
		approvalID := uuid.New().String()
		expectedAppeal := &domain.Appeal{
			Status: domain.AppealStatusPending,
			Approvals: []*domain.Approval{
				{
					ID:     approvalID,
					Status: domain.ApprovalStatusApproved,
				},
			},
		}
		h.mockRepository.EXPECT().
			GetByID(h.ctxMatcher, mock.Anything).
			Return(expectedAppeal, nil).Once()

		appeal, err := h.service.DeleteApprover(context.Background(), uuid.New().String(), approvalID, "user@example.com")

		s.Nil(appeal)
		s.ErrorIs(err, expectedError)
	})

	s.Run("should return error if approval is a manual step", func() {
		h := newServiceTestHelper()
		defer h.assertExpectations(s.T())
		expectedError := appeal.ErrUnableToDeleteApprover
		approvalID := uuid.New().String()
		expectedAppeal := &domain.Appeal{
			Status: domain.AppealStatusPending,
			Approvals: []*domain.Approval{
				{
					ID:        approvalID,
					Status:    domain.ApprovalStatusBlocked,
					Approvers: nil,
				},
			},
		}
		h.mockRepository.EXPECT().
			GetByID(h.ctxMatcher, mock.Anything).
			Return(expectedAppeal, nil).Once()

		appeal, err := h.service.DeleteApprover(context.Background(), uuid.New().String(), approvalID, "user@example.com")

		s.Nil(appeal)
		s.ErrorIs(err, expectedError)
	})

	s.Run("should return error if there's only one approver", func() {
		h := newServiceTestHelper()
		defer h.assertExpectations(s.T())
		expectedError := appeal.ErrUnableToDeleteApprover
		approvalID := uuid.New().String()
		expectedAppeal := &domain.Appeal{
			Status: domain.AppealStatusPending,
			Approvals: []*domain.Approval{
				{
					ID:        approvalID,
					Status:    domain.ApprovalStatusBlocked,
					Approvers: []string{"approver1@example.com"},
				},
			},
		}
		h.mockRepository.EXPECT().
			GetByID(h.ctxMatcher, mock.Anything).
			Return(expectedAppeal, nil).Once()

		appeal, err := h.service.DeleteApprover(context.Background(), uuid.New().String(), approvalID, "user@example.com")

		s.Nil(appeal)
		s.ErrorIs(err, expectedError)
	})

	s.Run("should return error if approval service returns an error when deleting the new approver", func() {
		h := newServiceTestHelper()
		defer h.assertExpectations(s.T())
		expectedError := appeal.ErrUnableToDeleteApprover
		approvalID := uuid.New().String()
		approverEmail := "user@example.com"
		expectedAppeal := &domain.Appeal{
			Status: domain.AppealStatusPending,
			Approvals: []*domain.Approval{
				{
					ID:        approvalID,
					Status:    domain.ApprovalStatusPending,
					Approvers: []string{"another.approver@example.com", approverEmail},
				},
			},
		}
		h.mockRepository.EXPECT().
			GetByID(h.ctxMatcher, mock.Anything).
			Return(expectedAppeal, nil).Once()
		h.mockApprovalService.EXPECT().
			DeleteApprover(h.ctxMatcher, mock.Anything, mock.Anything).
			Return(expectedError).Once()

		appeal, err := h.service.DeleteApprover(context.Background(), uuid.New().String(), approvalID, approverEmail)

		s.Nil(appeal)
		s.ErrorIs(err, expectedError)
	})
}

func (s *ServiceTestSuite) TestGetAppealsTotalCount() {
	s.Run("should return error if got error from repository", func() {
		h := newServiceTestHelper()
		defer h.assertExpectations(s.T())
		expectedError := errors.New("repository error")
		h.mockRepository.EXPECT().
			GetAppealsTotalCount(h.ctxMatcher, mock.Anything).
			Return(0, expectedError).Once()

		actualCount, actualError := h.service.GetAppealsTotalCount(context.Background(), &domain.ListAppealsFilter{})

		s.Zero(actualCount)
		s.EqualError(actualError, expectedError.Error())
	})

	s.Run("should return appeals count from repository", func() {
		h := newServiceTestHelper()
		defer h.assertExpectations(s.T())
		expectedCount := int64(1)
		h.mockRepository.EXPECT().
			GetAppealsTotalCount(h.ctxMatcher, mock.Anything).
			Return(expectedCount, nil).Once()

		actualCount, actualError := h.service.GetAppealsTotalCount(context.Background(), &domain.ListAppealsFilter{})

		s.Equal(expectedCount, actualCount)
		s.NoError(actualError)
	})
}

func grantArgMatcher(expected domain.Grant) any {
	return mock.MatchedBy(func(actual domain.Grant) bool {
		return cmp.Equal(
			expected,
			actual,
			cmpopts.EquateApproxTime(time.Millisecond),
			cmpopts.IgnoreFields(domain.Grant{}, "Appeal"),
		)
	})
}

func (s *ServiceTestSuite) TestCreate__WithLabeling() {
	s.Run("should return error if labeling config present but service is nil", func() {
		h := newServiceTestHelper()
		defer h.assertExpectations(s.T())

		resources := []*domain.Resource{
			{
				ID:           "1",
				Type:         "resource_type_1",
				ProviderType: "provider_type",
				ProviderURN:  "provider1",
			},
		}
		providers := []*domain.Provider{
			{
				ID:   "1",
				Type: "provider_type",
				URN:  "provider1",
				Config: &domain.ProviderConfig{
					Appeal: &domain.AppealConfig{
						AllowPermanentAccess: true,
					},
					Resources: []*domain.ResourceConfig{
						{
							Type: "resource_type_1",
							Policy: &domain.PolicyConfig{
								ID:      "policy_1",
								Version: 1,
							},
							Roles: []*domain.Role{
								{
									ID:          "role_id",
									Permissions: []interface{}{"test-permission-1"},
								},
							},
						},
					},
				},
			},
		}
		policies := []*domain.Policy{
			{
				ID:      "policy_1",
				Version: 1,
				Steps: []*domain.Step{
					{
						Name:      "step_1",
						Strategy:  "auto",
						ApproveIf: "true",
					},
				},
				AppealConfig: &domain.PolicyAppealConfig{
					LabelingRules: []domain.LabelingRule{
						{
							RuleName: "test_rule",
							When:     "true",
							Labels: map[string]string{
								"environment": "production",
							},
						},
					},
				},
			},
		}

		accountID := "test@email.com"
		appeals := []*domain.Appeal{
			{
				ResourceID:  resources[0].ID,
				AccountID:   accountID,
				Role:        "role_id",
				AccountType: domain.DefaultAppealAccountType,
				CreatedBy:   accountID,
			},
		}

		h.mockResourceService.EXPECT().
			Find(h.ctxMatcher, mock.Anything).
			Return(resources, nil).Once()
		h.mockProviderService.EXPECT().
			Find(h.ctxMatcher, mock.Anything).
			Return(providers, nil).Once()
		h.mockPolicyService.EXPECT().
			Find(h.ctxMatcher, mock.Anything).
			Return(policies, nil).Once()
		h.mockRepository.EXPECT().
			Find(h.ctxMatcher, mock.Anything).
			Return([]*domain.Appeal{}, nil).Once()
		h.mockGrantService.EXPECT().
			List(h.ctxMatcher, mock.Anything).
			Return([]domain.Grant{}, nil).Once()
		h.mockProviderService.EXPECT().
			ValidateAppeal(h.ctxMatcher, mock.Anything, mock.Anything, mock.Anything).
			Return(nil).Once()
		h.mockProviderService.EXPECT().
			GetPermissions(h.ctxMatcher, mock.Anything, mock.Anything, mock.Anything).
			Return([]interface{}{"test-permission-1"}, nil).Once()

		actualError := h.service.Create(context.Background(), appeals)

		s.Error(actualError)
		s.Contains(actualError.Error(), "labeling service is required but not configured")
	})

	s.Run("should skip labeling if policy has no labeling config", func() {
		h := newServiceTestHelper()
		defer h.assertExpectations(s.T())

		resources := []*domain.Resource{
			{
				ID:           "1",
				Type:         "resource_type_1",
				ProviderType: "provider_type",
				ProviderURN:  "provider1",
			},
		}
		providers := []*domain.Provider{
			{
				ID:   "1",
				Type: "provider_type",
				URN:  "provider1",
				Config: &domain.ProviderConfig{
					Appeal: &domain.AppealConfig{
						AllowPermanentAccess: true,
					},
					Resources: []*domain.ResourceConfig{
						{
							Type: "resource_type_1",
							Policy: &domain.PolicyConfig{
								ID:      "policy_1",
								Version: 1,
							},
							Roles: []*domain.Role{
								{
									ID:          "role_id",
									Permissions: []interface{}{"test-permission-1"},
								},
							},
						},
					},
				},
			},
		}
		policies := []*domain.Policy{
			{
				ID:      "policy_1",
				Version: 1,
				Steps: []*domain.Step{
					{
						Name:      "step_1",
						Strategy:  "manual",
						Approvers: []string{"approver@email.com"},
					},
				},
				// No AppealConfig or LabelingRules
			},
		}

		accountID := "test@email.com"
		appeals := []*domain.Appeal{
			{
				ResourceID:  resources[0].ID,
				AccountID:   accountID,
				Role:        "role_id",
				AccountType: domain.DefaultAppealAccountType,
				CreatedBy:   accountID,
			},
		}

		h.mockResourceService.EXPECT().
			Find(h.ctxMatcher, mock.Anything).
			Return(resources, nil).Once()
		h.mockProviderService.EXPECT().
			Find(h.ctxMatcher, mock.Anything).
			Return(providers, nil).Once()
		h.mockPolicyService.EXPECT().
			Find(h.ctxMatcher, mock.Anything).
			Return(policies, nil).Once()
		h.mockRepository.EXPECT().
			Find(h.ctxMatcher, mock.Anything).
			Return([]*domain.Appeal{}, nil).Once()
		h.mockGrantService.EXPECT().
			List(h.ctxMatcher, mock.Anything).
			Return([]domain.Grant{}, nil).Once()
		h.mockProviderService.EXPECT().
			ValidateAppeal(h.ctxMatcher, mock.Anything, mock.Anything, mock.Anything).
			Return(nil).Once()
		h.mockProviderService.EXPECT().
			GetPermissions(h.ctxMatcher, mock.Anything, mock.Anything, mock.Anything).
			Return([]interface{}{"test-permission-1"}, nil).Once()
		h.mockRepository.EXPECT().
			BulkUpsert(h.ctxMatcher, mock.MatchedBy(func(appeals []*domain.Appeal) bool {
				// Verify no labels were set
				return appeals[0].Labels == nil && appeals[0].LabelsMetadata == nil
			})).
			Return(nil).Once()
		h.mockAuditLogger.EXPECT().
			Log(mock.Anything, appeal.AuditKeyBulkInsert, mock.Anything).
			Return(nil).Maybe()
		h.mockNotifier.EXPECT().
			Notify(mock.Anything, mock.Anything).
			Return(nil).Maybe()

		actualError := h.service.Create(context.Background(), appeals)

		s.NoError(actualError)
	})

	s.Run("should apply policy-based labels successfully", func() {
		h := newServiceTestHelper()
		defer h.assertExpectations(s.T())

		// Create a manual mock for labeling service
		mockLabelingService := labelingmocks.NewLabelingService(s.T())

		resources := []*domain.Resource{
			{
				ID:           "1",
				Type:         "resource_type_1",
				ProviderType: "provider_type",
				ProviderURN:  "provider1",
				Details: map[string]interface{}{
					"owner": "resource.owner@email.com",
				},
			},
		}
		providers := []*domain.Provider{
			{
				ID:   "1",
				Type: "provider_type",
				URN:  "provider1",
				Config: &domain.ProviderConfig{
					Appeal: &domain.AppealConfig{
						AllowPermanentAccess: true,
					},
					Resources: []*domain.ResourceConfig{
						{
							Type: "resource_type_1",
							Policy: &domain.PolicyConfig{
								ID:      "policy_1",
								Version: 1,
							},
							Roles: []*domain.Role{
								{
									ID:          "role_id",
									Permissions: []interface{}{"test-permission-1"},
								},
							},
						},
					},
				},
			},
		}
		policies := []*domain.Policy{
			{
				ID:      "policy_1",
				Version: 1,
				Steps: []*domain.Step{
					{
						Name:      "step_1",
						Strategy:  "manual",
						Approvers: []string{"approver@email.com"},
					},
				},
				AppealConfig: &domain.PolicyAppealConfig{
					LabelingRules: []domain.LabelingRule{
						{
							RuleName: "classify_environment",
							When:     "true",
							Labels: map[string]string{
								"environment": "production",
								"team":        "platform",
							},
						},
					},
				},
			},
		}

		accountID := "test@email.com"
		appeals := []*domain.Appeal{
			{
				ResourceID:  resources[0].ID,
				AccountID:   accountID,
				Role:        "role_id",
				AccountType: domain.DefaultAppealAccountType,
				CreatedBy:   accountID,
			},
		}

		expectedPolicyLabels := map[string]*domain.LabelMetadata{
			"environment": {
				Value:  "production",
				Source: domain.LabelSourcePolicyRule,
			},
			"team": {
				Value:  "platform",
				Source: domain.LabelSourcePolicyRule,
			},
		}

		h.mockResourceService.EXPECT().
			Find(h.ctxMatcher, mock.Anything).
			Return(resources, nil).Once()
		h.mockProviderService.EXPECT().
			Find(h.ctxMatcher, mock.Anything).
			Return(providers, nil).Once()
		h.mockPolicyService.EXPECT().
			Find(h.ctxMatcher, mock.Anything).
			Return(policies, nil).Once()
		h.mockRepository.EXPECT().
			Find(h.ctxMatcher, mock.Anything).
			Return([]*domain.Appeal{}, nil).Once()
		h.mockGrantService.EXPECT().
			List(h.ctxMatcher, mock.Anything).
			Return([]domain.Grant{}, nil).Once()
		h.mockProviderService.EXPECT().
			ValidateAppeal(h.ctxMatcher, mock.Anything, mock.Anything, mock.Anything).
			Return(nil).Once()
		h.mockProviderService.EXPECT().
			GetPermissions(h.ctxMatcher, mock.Anything, mock.Anything, mock.Anything).
			Return([]interface{}{"test-permission-1"}, nil).Once()

		// Mock labeling service calls
		mockLabelingService.EXPECT().
			ApplyLabels(h.ctxMatcher, mock.Anything, mock.Anything, mock.Anything).
			Return(expectedPolicyLabels, nil).Once()
		mockLabelingService.EXPECT().
			MergeLabels(expectedPolicyLabels, mock.Anything, false).
			Return(expectedPolicyLabels).Once()

		h.mockRepository.EXPECT().
			BulkUpsert(h.ctxMatcher, mock.MatchedBy(func(appeals []*domain.Appeal) bool {
				// Verify policy labels were set correctly
				if appeals[0].Labels == nil || appeals[0].LabelsMetadata == nil {
					return false
				}
				return appeals[0].Labels["environment"] == "production" &&
					appeals[0].Labels["team"] == "platform" &&
					appeals[0].LabelsMetadata["environment"].Source == domain.LabelSourcePolicyRule &&
					appeals[0].LabelsMetadata["team"].Source == domain.LabelSourcePolicyRule
			})).
			Return(nil).Once()
		h.mockAuditLogger.EXPECT().
			Log(mock.Anything, appeal.AuditKeyBulkInsert, mock.Anything).
			Return(nil).Maybe()
		h.mockNotifier.EXPECT().
			Notify(mock.Anything, mock.Anything).
			Return(nil).Maybe()

		// Inject mock labeling service
		h.service = appeal.NewService(appeal.ServiceDeps{
			Repository:      h.mockRepository,
			ApprovalService: h.mockApprovalService,
			ResourceService: h.mockResourceService,
			ProviderService: h.mockProviderService,
			PolicyService:   h.mockPolicyService,
			GrantService:    h.mockGrantService,
			CommentService: comment.NewService(comment.ServiceDeps{
				Repository:  h.mockCommentRepo,
				Logger:      log.NewNoop(),
				AuditLogger: h.mockAuditLogger,
			}),
			EventService:    event.NewService(h.mockAuditLogRepo, log.NewNoop()),
			IAMManager:      h.mockIAMManager,
			LabelingService: mockLabelingService,
			Notifier:        h.mockNotifier,
			Validator:       validator.New(),
			Logger:          log.NewNoop(),
			AuditLogger:     h.mockAuditLogger,
		})
		h.service.TimeNow = func() time.Time {
			return h.now
		}

		actualError := h.service.Create(context.Background(), appeals)

		s.NoError(actualError)
		mockLabelingService.AssertExpectations(s.T())
	})

	s.Run("should apply and validate user-provided labels", func() {
		h := newServiceTestHelper()
		defer h.assertExpectations(s.T())

		mockLabelingService := labelingmocks.NewLabelingService(s.T())

		resources := []*domain.Resource{
			{
				ID:           "1",
				Type:         "resource_type_1",
				ProviderType: "provider_type",
				ProviderURN:  "provider1",
			},
		}
		providers := []*domain.Provider{
			{
				ID:   "1",
				Type: "provider_type",
				URN:  "provider1",
				Config: &domain.ProviderConfig{
					Appeal: &domain.AppealConfig{
						AllowPermanentAccess: true,
					},
					Resources: []*domain.ResourceConfig{
						{
							Type: "resource_type_1",
							Policy: &domain.PolicyConfig{
								ID:      "policy_1",
								Version: 1,
							},
							Roles: []*domain.Role{
								{
									ID:          "role_id",
									Permissions: []interface{}{"test-permission-1"},
								},
							},
						},
					},
				},
			},
		}
		policies := []*domain.Policy{
			{
				ID:      "policy_1",
				Version: 1,
				Steps: []*domain.Step{
					{
						Name:      "step_1",
						Strategy:  "manual",
						Approvers: []string{"approver@email.com"},
					},
				},
				AppealConfig: &domain.PolicyAppealConfig{
					UserLabelConfig: &domain.UserLabelConfig{
						AllowUserLabels: true,
						AllowedKeys:     []string{"project", "cost_center"},
						MaxLabels:       5,
					},
				},
			},
		}

		accountID := "test@email.com"
		userLabels := map[string]string{
			"project":     "alpha",
			"cost_center": "engineering",
		}
		appeals := []*domain.Appeal{
			{
				ResourceID:  resources[0].ID,
				AccountID:   accountID,
				Role:        "role_id",
				AccountType: domain.DefaultAppealAccountType,
				CreatedBy:   accountID,
				UserLabels:  userLabels,
			},
		}

		expectedUserLabels := map[string]*domain.LabelMetadata{
			"project": {
				Value:  "alpha",
				Source: domain.LabelSourceUser,
			},
			"cost_center": {
				Value:  "engineering",
				Source: domain.LabelSourceUser,
			},
		}

		h.mockResourceService.EXPECT().
			Find(h.ctxMatcher, mock.Anything).
			Return(resources, nil).Once()
		h.mockProviderService.EXPECT().
			Find(h.ctxMatcher, mock.Anything).
			Return(providers, nil).Once()
		h.mockPolicyService.EXPECT().
			Find(h.ctxMatcher, mock.Anything).
			Return(policies, nil).Once()
		h.mockRepository.EXPECT().
			Find(h.ctxMatcher, mock.Anything).
			Return([]*domain.Appeal{}, nil).Once()
		h.mockGrantService.EXPECT().
			List(h.ctxMatcher, mock.Anything).
			Return([]domain.Grant{}, nil).Once()
		h.mockProviderService.EXPECT().
			ValidateAppeal(h.ctxMatcher, mock.Anything, mock.Anything, mock.Anything).
			Return(nil).Once()
		h.mockProviderService.EXPECT().
			GetPermissions(h.ctxMatcher, mock.Anything, mock.Anything, mock.Anything).
			Return([]interface{}{"test-permission-1"}, nil).Once()

		// Mock labeling service calls
		mockLabelingService.EXPECT().
			ValidateUserLabels(h.ctxMatcher, userLabels, policies[0].AppealConfig.UserLabelConfig).
			Return(nil).Once()
		mockLabelingService.EXPECT().
			ApplyLabels(h.ctxMatcher, mock.Anything, mock.Anything, mock.Anything).
			Return(map[string]*domain.LabelMetadata{}, nil).Once()
		mockLabelingService.EXPECT().
			MergeLabels(mock.Anything, mock.Anything, false).
			Return(expectedUserLabels).Once()

		h.mockRepository.EXPECT().
			BulkUpsert(h.ctxMatcher, mock.MatchedBy(func(appeals []*domain.Appeal) bool {
				// Verify user labels were set correctly
				if appeals[0].Labels == nil || appeals[0].LabelsMetadata == nil {
					return false
				}
				return appeals[0].Labels["project"] == "alpha" &&
					appeals[0].Labels["cost_center"] == "engineering" &&
					appeals[0].LabelsMetadata["project"].Source == domain.LabelSourceUser &&
					appeals[0].LabelsMetadata["cost_center"].Source == domain.LabelSourceUser
			})).
			Return(nil).Once()
		h.mockAuditLogger.EXPECT().
			Log(mock.Anything, appeal.AuditKeyBulkInsert, mock.Anything).
			Return(nil).Maybe()
		h.mockNotifier.EXPECT().
			Notify(mock.Anything, mock.Anything).
			Return(nil).Maybe()

		// Inject mock labeling service
		h.service = appeal.NewService(appeal.ServiceDeps{
			Repository:      h.mockRepository,
			ApprovalService: h.mockApprovalService,
			ResourceService: h.mockResourceService,
			ProviderService: h.mockProviderService,
			PolicyService:   h.mockPolicyService,
			GrantService:    h.mockGrantService,
			CommentService: comment.NewService(comment.ServiceDeps{
				Repository:  h.mockCommentRepo,
				Logger:      log.NewNoop(),
				AuditLogger: h.mockAuditLogger,
			}),
			EventService:    event.NewService(h.mockAuditLogRepo, log.NewNoop()),
			IAMManager:      h.mockIAMManager,
			LabelingService: mockLabelingService,
			Notifier:        h.mockNotifier,
			Validator:       validator.New(),
			Logger:          log.NewNoop(),
			AuditLogger:     h.mockAuditLogger,
		})
		h.service.TimeNow = func() time.Time {
			return h.now
		}

		actualError := h.service.Create(context.Background(), appeals)

		s.NoError(actualError)
		mockLabelingService.AssertExpectations(s.T())
	})

	s.Run("should merge policy and user labels correctly", func() {
		h := newServiceTestHelper()
		defer h.assertExpectations(s.T())

		mockLabelingService := labelingmocks.NewLabelingService(s.T())

		resources := []*domain.Resource{
			{
				ID:           "1",
				Type:         "resource_type_1",
				ProviderType: "provider_type",
				ProviderURN:  "provider1",
			},
		}
		providers := []*domain.Provider{
			{
				ID:   "1",
				Type: "provider_type",
				URN:  "provider1",
				Config: &domain.ProviderConfig{
					Appeal: &domain.AppealConfig{
						AllowPermanentAccess: true,
					},
					Resources: []*domain.ResourceConfig{
						{
							Type: "resource_type_1",
							Policy: &domain.PolicyConfig{
								ID:      "policy_1",
								Version: 1,
							},
							Roles: []*domain.Role{
								{
									ID:          "role_id",
									Permissions: []interface{}{"test-permission-1"},
								},
							},
						},
					},
				},
			},
		}
		policies := []*domain.Policy{
			{
				ID:      "policy_1",
				Version: 1,
				Steps: []*domain.Step{
					{
						Name:      "step_1",
						Strategy:  "manual",
						Approvers: []string{"approver@email.com"},
					},
				},
				AppealConfig: &domain.PolicyAppealConfig{
					LabelingRules: []domain.LabelingRule{
						{
							RuleName: "classify_environment",
							When:     "true",
							Labels: map[string]string{
								"environment": "production",
								"compliance":  "required",
							},
						},
					},
					UserLabelConfig: &domain.UserLabelConfig{
						AllowUserLabels: true,
						AllowedKeys:     []string{"project", "owner"},
						AllowOverride:   false,
					},
				},
			},
		}

		accountID := "test@email.com"
		userLabels := map[string]string{
			"project": "alpha",
			"owner":   "team-a",
		}
		appeals := []*domain.Appeal{
			{
				ResourceID:  resources[0].ID,
				AccountID:   accountID,
				Role:        "role_id",
				AccountType: domain.DefaultAppealAccountType,
				CreatedBy:   accountID,
				UserLabels:  userLabels,
			},
		}

		expectedPolicyLabels := map[string]*domain.LabelMetadata{
			"environment": {
				Value:  "production",
				Source: domain.LabelSourcePolicyRule,
			},
			"compliance": {
				Value:  "required",
				Source: domain.LabelSourcePolicyRule,
			},
		}

		expectedMergedLabels := map[string]*domain.LabelMetadata{
			"environment": {
				Value:  "production",
				Source: domain.LabelSourcePolicyRule,
			},
			"compliance": {
				Value:  "required",
				Source: domain.LabelSourcePolicyRule,
			},
			"project": {
				Value:  "alpha",
				Source: domain.LabelSourceUser,
			},
			"owner": {
				Value:  "team-a",
				Source: domain.LabelSourceUser,
			},
		}

		h.mockResourceService.EXPECT().
			Find(h.ctxMatcher, mock.Anything).
			Return(resources, nil).Once()
		h.mockProviderService.EXPECT().
			Find(h.ctxMatcher, mock.Anything).
			Return(providers, nil).Once()
		h.mockPolicyService.EXPECT().
			Find(h.ctxMatcher, mock.Anything).
			Return(policies, nil).Once()
		h.mockRepository.EXPECT().
			Find(h.ctxMatcher, mock.Anything).
			Return([]*domain.Appeal{}, nil).Once()
		h.mockGrantService.EXPECT().
			List(h.ctxMatcher, mock.Anything).
			Return([]domain.Grant{}, nil).Once()
		h.mockProviderService.EXPECT().
			ValidateAppeal(h.ctxMatcher, mock.Anything, mock.Anything, mock.Anything).
			Return(nil).Once()
		h.mockProviderService.EXPECT().
			GetPermissions(h.ctxMatcher, mock.Anything, mock.Anything, mock.Anything).
			Return([]interface{}{"test-permission-1"}, nil).Once()

		// Mock labeling service calls
		mockLabelingService.EXPECT().
			ValidateUserLabels(h.ctxMatcher, userLabels, policies[0].AppealConfig.UserLabelConfig).
			Return(nil).Once()
		mockLabelingService.EXPECT().
			ApplyLabels(h.ctxMatcher, mock.Anything, mock.Anything, mock.Anything).
			Return(expectedPolicyLabels, nil).Once()
		mockLabelingService.EXPECT().
			MergeLabels(expectedPolicyLabels, mock.Anything, false).
			Return(expectedMergedLabels).Once()

		h.mockRepository.EXPECT().
			BulkUpsert(h.ctxMatcher, mock.MatchedBy(func(appeals []*domain.Appeal) bool {
				// Verify merged labels were set correctly
				if appeals[0].Labels == nil || appeals[0].LabelsMetadata == nil {
					return false
				}
				if len(appeals[0].Labels) != 4 || len(appeals[0].LabelsMetadata) != 4 {
					return false
				}
				// Check policy labels
				if appeals[0].Labels["environment"] != "production" ||
					appeals[0].LabelsMetadata["environment"].Source != domain.LabelSourcePolicyRule {
					return false
				}
				if appeals[0].Labels["compliance"] != "required" ||
					appeals[0].LabelsMetadata["compliance"].Source != domain.LabelSourcePolicyRule {
					return false
				}
				// Check user labels
				if appeals[0].Labels["project"] != "alpha" ||
					appeals[0].LabelsMetadata["project"].Source != domain.LabelSourceUser {
					return false
				}
				if appeals[0].Labels["owner"] != "team-a" ||
					appeals[0].LabelsMetadata["owner"].Source != domain.LabelSourceUser {
					return false
				}
				return true
			})).
			Return(nil).Once()
		h.mockAuditLogger.EXPECT().
			Log(mock.Anything, appeal.AuditKeyBulkInsert, mock.Anything).
			Return(nil).Maybe()
		h.mockNotifier.EXPECT().
			Notify(mock.Anything, mock.Anything).
			Return(nil).Maybe()

		// Inject mock labeling service
		h.service = appeal.NewService(appeal.ServiceDeps{
			Repository:      h.mockRepository,
			ApprovalService: h.mockApprovalService,
			ResourceService: h.mockResourceService,
			ProviderService: h.mockProviderService,
			PolicyService:   h.mockPolicyService,
			GrantService:    h.mockGrantService,
			CommentService: comment.NewService(comment.ServiceDeps{
				Repository:  h.mockCommentRepo,
				Logger:      log.NewNoop(),
				AuditLogger: h.mockAuditLogger,
			}),
			EventService:    event.NewService(h.mockAuditLogRepo, log.NewNoop()),
			IAMManager:      h.mockIAMManager,
			LabelingService: mockLabelingService,
			Notifier:        h.mockNotifier,
			Validator:       validator.New(),
			Logger:          log.NewNoop(),
			AuditLogger:     h.mockAuditLogger,
		})
		h.service.TimeNow = func() time.Time {
			return h.now
		}

		actualError := h.service.Create(context.Background(), appeals)

		s.NoError(actualError)
		mockLabelingService.AssertExpectations(s.T())
	})

	s.Run("should return error when user label validation fails", func() {
		h := newServiceTestHelper()
		defer h.assertExpectations(s.T())

		mockLabelingService := labelingmocks.NewLabelingService(s.T())

		resources := []*domain.Resource{
			{
				ID:           "1",
				Type:         "resource_type_1",
				ProviderType: "provider_type",
				ProviderURN:  "provider1",
			},
		}
		providers := []*domain.Provider{
			{
				ID:   "1",
				Type: "provider_type",
				URN:  "provider1",
				Config: &domain.ProviderConfig{
					Appeal: &domain.AppealConfig{
						AllowPermanentAccess: true,
					},
					Resources: []*domain.ResourceConfig{
						{
							Type: "resource_type_1",
							Policy: &domain.PolicyConfig{
								ID:      "policy_1",
								Version: 1,
							},
							Roles: []*domain.Role{
								{
									ID:          "role_id",
									Permissions: []interface{}{"test-permission-1"},
								},
							},
						},
					},
				},
			},
		}
		policies := []*domain.Policy{
			{
				ID:      "policy_1",
				Version: 1,
				Steps: []*domain.Step{
					{
						Name:      "step_1",
						Strategy:  "manual",
						Approvers: []string{"approver@email.com"},
					},
				},
				AppealConfig: &domain.PolicyAppealConfig{
					UserLabelConfig: &domain.UserLabelConfig{
						AllowUserLabels: true,
						AllowedKeys:     []string{"project"},
						MaxLabels:       2,
					},
				},
			},
		}

		accountID := "test@email.com"
		userLabels := map[string]string{
			"invalid_key": "value",
		}
		appeals := []*domain.Appeal{
			{
				ResourceID:  resources[0].ID,
				AccountID:   accountID,
				Role:        "role_id",
				AccountType: domain.DefaultAppealAccountType,
				CreatedBy:   accountID,
				UserLabels:  userLabels,
			},
		}

		h.mockResourceService.EXPECT().
			Find(h.ctxMatcher, mock.Anything).
			Return(resources, nil).Once()
		h.mockProviderService.EXPECT().
			Find(h.ctxMatcher, mock.Anything).
			Return(providers, nil).Once()
		h.mockPolicyService.EXPECT().
			Find(h.ctxMatcher, mock.Anything).
			Return(policies, nil).Once()
		h.mockRepository.EXPECT().
			Find(h.ctxMatcher, mock.Anything).
			Return([]*domain.Appeal{}, nil).Once()
		h.mockGrantService.EXPECT().
			List(h.ctxMatcher, mock.Anything).
			Return([]domain.Grant{}, nil).Once()
		h.mockProviderService.EXPECT().
			ValidateAppeal(h.ctxMatcher, mock.Anything, mock.Anything, mock.Anything).
			Return(nil).Once()
		h.mockProviderService.EXPECT().
			GetPermissions(h.ctxMatcher, mock.Anything, mock.Anything, mock.Anything).
			Return([]interface{}{"test-permission-1"}, nil).Once()

		// Mock labeling service to return validation error
		expectedError := errors.New("label key 'invalid_key' is not allowed")
		mockLabelingService.EXPECT().
			ValidateUserLabels(h.ctxMatcher, userLabels, policies[0].AppealConfig.UserLabelConfig).
			Return(expectedError).Once()

		// Inject mock labeling service
		h.service = appeal.NewService(appeal.ServiceDeps{
			Repository:      h.mockRepository,
			ApprovalService: h.mockApprovalService,
			ResourceService: h.mockResourceService,
			ProviderService: h.mockProviderService,
			PolicyService:   h.mockPolicyService,
			GrantService:    h.mockGrantService,
			CommentService: comment.NewService(comment.ServiceDeps{
				Repository:  h.mockCommentRepo,
				Logger:      log.NewNoop(),
				AuditLogger: h.mockAuditLogger,
			}),
			EventService:    event.NewService(h.mockAuditLogRepo, log.NewNoop()),
			IAMManager:      h.mockIAMManager,
			LabelingService: mockLabelingService,
			Notifier:        h.mockNotifier,
			Validator:       validator.New(),
			Logger:          log.NewNoop(),
			AuditLogger:     h.mockAuditLogger,
		})
		h.service.TimeNow = func() time.Time {
			return h.now
		}

		actualError := h.service.Create(context.Background(), appeals)

		s.Error(actualError)
		s.Contains(actualError.Error(), "validating user labels")
		mockLabelingService.AssertExpectations(s.T())
	})

	s.Run("should_resolve_complex_when_condition_and_apply_labels_conditionally", func() {
		h := newServiceTestHelper()
		defer h.assertExpectations(s.T())

		mockLabelingService := labelingmocks.NewLabelingService(s.T())

		resources := []*domain.Resource{
			{
				ID:           "1",
				Type:         "resource_type_1",
				ProviderType: "provider_type",
				ProviderURN:  "provider1",
				Details: map[string]interface{}{
					"owner":       "resource.owner@email.com",
					"environment": "production",
				},
			},
		}
		providers := []*domain.Provider{
			{
				ID:   "1",
				Type: "provider_type",
				URN:  "provider1",
				Config: &domain.ProviderConfig{
					Appeal: &domain.AppealConfig{
						AllowPermanentAccess: true,
					},
					Resources: []*domain.ResourceConfig{
						{
							Type: "resource_type_1",
							Policy: &domain.PolicyConfig{
								ID:      "policy_1",
								Version: 1,
							},
							Roles: []*domain.Role{
								{
									ID:          "role_id",
									Permissions: []interface{}{"test-permission-1"},
								},
							},
						},
					},
				},
			},
		}
		policies := []*domain.Policy{
			{
				ID:      "policy_1",
				Version: 1,
				Steps: []*domain.Step{
					{
						Name:      "step_1",
						Strategy:  "manual",
						Approvers: []string{"approver@email.com"},
					},
				},
				AppealConfig: &domain.PolicyAppealConfig{
					LabelingRules: []domain.LabelingRule{
						{
							RuleName: "critical_access",
							When:     "$resource.Details.environment == 'production' && $appeal.Role == 'role_id'",
							Labels: map[string]string{
								"criticality": "high",
								"alert":       "yes",
							},
						},
					},
				},
			},
		}

		appeals := []*domain.Appeal{
			{
				ResourceID:    "1",
				PolicyID:      "policy_1",
				PolicyVersion: 1,
				AccountID:     "user@email.com",
				Role:          "role_id",
				AccountType:   domain.DefaultAppealAccountType,
				CreatedBy:     "user@email.com",
			},
		}

		expectedLabelsMetadata := map[string]*domain.LabelMetadata{
			"criticality": {
				Value:  "high",
				Source: domain.LabelSourcePolicyRule,
			},
			"alert": {
				Value:  "yes",
				Source: domain.LabelSourcePolicyRule,
			},
		}

		h.mockResourceService.EXPECT().
			Find(h.ctxMatcher, mock.Anything).
			Return(resources, nil).Once()
		h.mockProviderService.EXPECT().
			Find(h.ctxMatcher, mock.Anything).
			Return(providers, nil).Once()
		h.mockPolicyService.EXPECT().
			Find(h.ctxMatcher, mock.Anything).
			Return(policies, nil).Once()
		h.mockRepository.EXPECT().
			Find(h.ctxMatcher, mock.Anything).
			Return([]*domain.Appeal{}, nil).Once()
		h.mockGrantService.EXPECT().
			List(h.ctxMatcher, mock.Anything).
			Return([]domain.Grant{}, nil).Once()
		h.mockProviderService.EXPECT().
			ValidateAppeal(h.ctxMatcher, mock.Anything, mock.Anything, mock.Anything).
			Return(nil).Once()
		h.mockProviderService.EXPECT().
			GetPermissions(h.ctxMatcher, mock.Anything, mock.Anything, mock.Anything).
			Return([]interface{}{"test-permission-1"}, nil).Once()

		mockLabelingService.EXPECT().
			ApplyLabels(h.ctxMatcher, mock.Anything, mock.Anything, mock.Anything).
			Return(expectedLabelsMetadata, nil).Once()
		mockLabelingService.EXPECT().
			MergeLabels(expectedLabelsMetadata, mock.Anything, false).
			Return(expectedLabelsMetadata).Once()

		h.mockRepository.EXPECT().
			BulkUpsert(h.ctxMatcher, mock.MatchedBy(func(appeals []*domain.Appeal) bool {
				if appeals[0].Labels == nil || appeals[0].LabelsMetadata == nil {
					return false
				}
				return appeals[0].Labels["criticality"] == "high" &&
					appeals[0].Labels["alert"] == "yes" &&
					appeals[0].LabelsMetadata["criticality"].Source == domain.LabelSourcePolicyRule &&
					appeals[0].LabelsMetadata["alert"].Source == domain.LabelSourcePolicyRule
			})).
			Return(nil).Once()
		h.mockAuditLogger.EXPECT().
			Log(mock.Anything, appeal.AuditKeyBulkInsert, mock.Anything).
			Return(nil).Maybe()
		h.mockNotifier.EXPECT().
			Notify(mock.Anything, mock.Anything).
			Return(nil).Maybe()

		h.service = appeal.NewService(appeal.ServiceDeps{
			Repository:      h.mockRepository,
			ApprovalService: h.mockApprovalService,
			ResourceService: h.mockResourceService,
			ProviderService: h.mockProviderService,
			PolicyService:   h.mockPolicyService,
			GrantService:    h.mockGrantService,
			CommentService: comment.NewService(comment.ServiceDeps{
				Repository:  h.mockCommentRepo,
				Logger:      log.NewNoop(),
				AuditLogger: h.mockAuditLogger,
			}),
			EventService:    event.NewService(h.mockAuditLogRepo, log.NewNoop()),
			IAMManager:      h.mockIAMManager,
			LabelingService: mockLabelingService,
			Notifier:        h.mockNotifier,
			Validator:       validator.New(),
			Logger:          log.NewNoop(),
			AuditLogger:     h.mockAuditLogger,
		})
		h.service.TimeNow = func() time.Time {
			return h.now
		}

		actualError := h.service.Create(context.Background(), appeals)

		s.NoError(actualError)
		mockLabelingService.AssertExpectations(s.T())
	})

	s.Run("should_resolve_dynamic_label_values_with_expressions", func() {
		h := newServiceTestHelper()
		defer h.assertExpectations(s.T())

		mockLabelingService := labelingmocks.NewLabelingService(s.T())

		resources := []*domain.Resource{
			{
				ID:           "1",
				Type:         "resource_type_1",
				ProviderType: "provider_type",
				ProviderURN:  "provider1",
				Details: map[string]interface{}{
					"owner":       "john.doe@company.com",
					"project":     "web-platform",
					"cost_center": "eng-123",
				},
			},
		}
		providers := []*domain.Provider{
			{
				ID:   "1",
				Type: "provider_type",
				URN:  "provider1",
				Config: &domain.ProviderConfig{
					Appeal: &domain.AppealConfig{
						AllowPermanentAccess: true,
					},
					Resources: []*domain.ResourceConfig{
						{
							Type: "resource_type_1",
							Policy: &domain.PolicyConfig{
								ID:      "policy_1",
								Version: 1,
							},
							Roles: []*domain.Role{
								{
									ID:          "viewer",
									Permissions: []interface{}{"read"},
								},
							},
						},
					},
				},
			},
		}
		policies := []*domain.Policy{
			{
				ID:      "policy_1",
				Version: 1,
				Steps: []*domain.Step{
					{
						Name:      "step_1",
						Strategy:  "manual",
						Approvers: []string{"approver@email.com"},
					},
				},
				AppealConfig: &domain.PolicyAppealConfig{
					LabelingRules: []domain.LabelingRule{
						{
							RuleName: "extract_metadata",
							When:     "true",
							Labels: map[string]string{
								"owner":       "$resource.Details.owner",
								"project":     "$resource.Details.project",
								"cost_center": "$resource.Details.cost_center",
								"requester":   "$appeal.AccountID",
								"role":        "$appeal.Role",
							},
						},
					},
				},
			},
		}

		appeals := []*domain.Appeal{
			{
				ResourceID:    "1",
				PolicyID:      "policy_1",
				PolicyVersion: 1,
				AccountID:     "requester@company.com",
				Role:          "viewer",
				AccountType:   domain.DefaultAppealAccountType,
				CreatedBy:     "requester@company.com",
			},
		}

		expectedLabelsMetadata := map[string]*domain.LabelMetadata{
			"owner": {
				Value:  "john.doe@company.com",
				Source: domain.LabelSourcePolicyRule,
			},
			"project": {
				Value:  "web-platform",
				Source: domain.LabelSourcePolicyRule,
			},
			"cost_center": {
				Value:  "eng-123",
				Source: domain.LabelSourcePolicyRule,
			},
			"requester": {
				Value:  "requester@company.com",
				Source: domain.LabelSourcePolicyRule,
			},
			"role": {
				Value:  "viewer",
				Source: domain.LabelSourcePolicyRule,
			},
		}

		h.mockResourceService.EXPECT().
			Find(h.ctxMatcher, mock.Anything).
			Return(resources, nil).Once()
		h.mockProviderService.EXPECT().
			Find(h.ctxMatcher, mock.Anything).
			Return(providers, nil).Once()
		h.mockPolicyService.EXPECT().
			Find(h.ctxMatcher, mock.Anything).
			Return(policies, nil).Once()
		h.mockRepository.EXPECT().
			Find(h.ctxMatcher, mock.Anything).
			Return([]*domain.Appeal{}, nil).Once()
		h.mockGrantService.EXPECT().
			List(h.ctxMatcher, mock.Anything).
			Return([]domain.Grant{}, nil).Once()
		h.mockProviderService.EXPECT().
			ValidateAppeal(h.ctxMatcher, mock.Anything, mock.Anything, mock.Anything).
			Return(nil).Once()
		h.mockProviderService.EXPECT().
			GetPermissions(h.ctxMatcher, mock.Anything, mock.Anything, mock.Anything).
			Return([]interface{}{"read"}, nil).Once()

		mockLabelingService.EXPECT().
			ApplyLabels(h.ctxMatcher, mock.Anything, mock.Anything, mock.Anything).
			Return(expectedLabelsMetadata, nil).Once()
		mockLabelingService.EXPECT().
			MergeLabels(expectedLabelsMetadata, mock.Anything, false).
			Return(expectedLabelsMetadata).Once()

		h.mockRepository.EXPECT().
			BulkUpsert(mock.Anything, mock.MatchedBy(func(appeals []*domain.Appeal) bool {
				if appeals[0].Labels == nil || appeals[0].LabelsMetadata == nil {
					return false
				}
				return len(appeals[0].Labels) == 5 &&
					appeals[0].Labels["owner"] == "john.doe@company.com" &&
					appeals[0].Labels["project"] == "web-platform" &&
					appeals[0].Labels["cost_center"] == "eng-123" &&
					appeals[0].Labels["requester"] == "requester@company.com" &&
					appeals[0].Labels["role"] == "viewer" &&
					appeals[0].LabelsMetadata["owner"].Source == domain.LabelSourcePolicyRule
			})).
			Return(nil).Once()
		h.mockNotifier.EXPECT().
			Notify(mock.Anything, mock.Anything).
			Return(nil).Maybe()
		h.mockAuditLogger.EXPECT().
			Log(mock.Anything, appeal.AuditKeyBulkInsert, mock.Anything).
			Return(nil).Maybe()

		h.service = appeal.NewService(appeal.ServiceDeps{
			Repository:      h.mockRepository,
			ApprovalService: h.mockApprovalService,
			ResourceService: h.mockResourceService,
			ProviderService: h.mockProviderService,
			PolicyService:   h.mockPolicyService,
			GrantService:    h.mockGrantService,
			CommentService: comment.NewService(comment.ServiceDeps{
				Repository:  h.mockCommentRepo,
				Logger:      log.NewNoop(),
				AuditLogger: h.mockAuditLogger,
			}),
			EventService:    event.NewService(h.mockAuditLogRepo, log.NewNoop()),
			IAMManager:      h.mockIAMManager,
			LabelingService: mockLabelingService,
			Notifier:        h.mockNotifier,
			Validator:       validator.New(),
			Logger:          log.NewNoop(),
			AuditLogger:     h.mockAuditLogger,
		})
		h.service.TimeNow = func() time.Time {
			return h.now
		}

		actualError := h.service.Create(context.Background(), appeals)

		s.NoError(actualError)
		mockLabelingService.AssertExpectations(s.T())
	})

	s.Run("should_handle_multiple_rules_with_different_when_conditions", func() {
		h := newServiceTestHelper()
		defer h.assertExpectations(s.T())

		mockLabelingService := labelingmocks.NewLabelingService(s.T())

		resources := []*domain.Resource{
			{
				ID:           "1",
				Type:         "database",
				ProviderType: "provider_type",
				ProviderURN:  "provider1",
				Details: map[string]interface{}{
					"tier":        "premium",
					"environment": "production",
					"region":      "us-east-1",
				},
			},
		}
		providers := []*domain.Provider{
			{
				ID:   "1",
				Type: "provider_type",
				URN:  "provider1",
				Config: &domain.ProviderConfig{
					Appeal: &domain.AppealConfig{
						AllowPermanentAccess: true,
					},
					Resources: []*domain.ResourceConfig{
						{
							Type: "database",
							Policy: &domain.PolicyConfig{
								ID:      "policy_1",
								Version: 1,
							},
							Roles: []*domain.Role{
								{
									ID:          "admin",
									Permissions: []interface{}{"full-access"},
								},
							},
						},
					},
				},
			},
		}
		policies := []*domain.Policy{
			{
				ID:      "policy_1",
				Version: 1,
				Steps: []*domain.Step{
					{
						Name:      "step_1",
						Strategy:  "manual",
						Approvers: []string{"approver@email.com"},
					},
				},
				AppealConfig: &domain.PolicyAppealConfig{
					LabelingRules: []domain.LabelingRule{
						{
							RuleName: "production_tag",
							When:     "$resource.Details.environment == 'production'",
							Labels: map[string]string{
								"env": "prod",
							},
						},
						{
							RuleName: "premium_tier",
							When:     "$resource.Details.tier == 'premium'",
							Labels: map[string]string{
								"billing": "premium",
								"sla":     "99.99",
							},
						},
						{
							RuleName: "admin_role_tag",
							When:     "$appeal.Role == 'admin'",
							Labels: map[string]string{
								"access_level": "privileged",
							},
						},
						{
							RuleName: "never_match",
							When:     "$resource.Type == 'non-existent'",
							Labels: map[string]string{
								"should_not": "appear",
							},
						},
					},
				},
			},
		}

		appeals := []*domain.Appeal{
			{
				ResourceID:    "1",
				PolicyID:      "policy_1",
				PolicyVersion: 1,
				AccountID:     "admin@company.com",
				Role:          "admin",
				AccountType:   domain.DefaultAppealAccountType,
				CreatedBy:     "admin@company.com",
			},
		}

		// Only labels from matching conditions should be present
		expectedLabelsMetadata := map[string]*domain.LabelMetadata{
			"env": {
				Value:  "prod",
				Source: domain.LabelSourcePolicyRule,
			},
			"billing": {
				Value:  "premium",
				Source: domain.LabelSourcePolicyRule,
			},
			"sla": {
				Value:  "99.99",
				Source: domain.LabelSourcePolicyRule,
			},
			"access_level": {
				Value:  "privileged",
				Source: domain.LabelSourcePolicyRule,
			},
		}

		h.mockResourceService.EXPECT().
			Find(h.ctxMatcher, mock.Anything).
			Return(resources, nil).Once()
		h.mockProviderService.EXPECT().
			Find(h.ctxMatcher, mock.Anything).
			Return(providers, nil).Once()
		h.mockPolicyService.EXPECT().
			Find(h.ctxMatcher, mock.Anything).
			Return(policies, nil).Once()
		h.mockRepository.EXPECT().
			Find(h.ctxMatcher, mock.Anything).
			Return([]*domain.Appeal{}, nil).Once()
		h.mockGrantService.EXPECT().
			List(h.ctxMatcher, mock.Anything).
			Return([]domain.Grant{}, nil).Once()
		h.mockProviderService.EXPECT().
			ValidateAppeal(h.ctxMatcher, mock.Anything, mock.Anything, mock.Anything).
			Return(nil).Once()
		h.mockProviderService.EXPECT().
			GetPermissions(h.ctxMatcher, mock.Anything, mock.Anything, mock.Anything).
			Return([]interface{}{"full-access"}, nil).Once()

		mockLabelingService.EXPECT().
			ApplyLabels(h.ctxMatcher, mock.Anything, mock.Anything, mock.Anything).
			Return(expectedLabelsMetadata, nil).Once()
		mockLabelingService.EXPECT().
			MergeLabels(expectedLabelsMetadata, mock.Anything, false).
			Return(expectedLabelsMetadata).Once()

		h.mockRepository.EXPECT().
			BulkUpsert(h.ctxMatcher, mock.MatchedBy(func(appeals []*domain.Appeal) bool {
				if appeals[0].Labels == nil || appeals[0].LabelsMetadata == nil {
					return false
				}
				// Verify matching conditions applied, non-matching did not
				return len(appeals[0].Labels) == 4 &&
					appeals[0].Labels["env"] == "prod" &&
					appeals[0].Labels["billing"] == "premium" &&
					appeals[0].Labels["access_level"] == "privileged" &&
					appeals[0].Labels["should_not"] == "" // should not exist
			})).
			Return(nil).Once()
		h.mockAuditLogger.EXPECT().
			Log(mock.Anything, appeal.AuditKeyBulkInsert, mock.Anything).
			Return(nil).Maybe()
		h.mockNotifier.EXPECT().
			Notify(mock.Anything, mock.Anything).
			Return(nil).Maybe()

		h.service = appeal.NewService(appeal.ServiceDeps{
			Repository:      h.mockRepository,
			ApprovalService: h.mockApprovalService,
			ResourceService: h.mockResourceService,
			ProviderService: h.mockProviderService,
			PolicyService:   h.mockPolicyService,
			GrantService:    h.mockGrantService,
			CommentService: comment.NewService(comment.ServiceDeps{
				Repository:  h.mockCommentRepo,
				Logger:      log.NewNoop(),
				AuditLogger: h.mockAuditLogger,
			}),
			EventService:    event.NewService(h.mockAuditLogRepo, log.NewNoop()),
			IAMManager:      h.mockIAMManager,
			LabelingService: mockLabelingService,
			Notifier:        h.mockNotifier,
			Validator:       validator.New(),
			Logger:          log.NewNoop(),
			AuditLogger:     h.mockAuditLogger,
		})
		h.service.TimeNow = func() time.Time {
			return h.now
		}

		actualError := h.service.Create(context.Background(), appeals)

		s.NoError(actualError)
		mockLabelingService.AssertExpectations(s.T())
	})
}
