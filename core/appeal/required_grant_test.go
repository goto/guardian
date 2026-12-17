package appeal

import (
	"context"
	"testing"

	"github.com/goto/guardian/core/appeal/mocks"
	"github.com/goto/guardian/domain"
	"github.com/stretchr/testify/require"
)

func TestReuseOrCreateAdditionalAppeal(t *testing.T) {
	active := []domain.Grant{{AccountID: "member@example.test", Permissions: []string{"member", "login"}}}
	tests := []struct {
		name       string
		first      []domain.Grant
		afterLock  []domain.Grant
		wantReuse  bool
		wantLock   bool
		wantCreate bool
	}{
		{name: "active membership", first: active, wantReuse: true},
		{name: "created by concurrent approval", afterLock: active, wantReuse: true, wantLock: true},
		{name: "missing membership", wantLock: true, wantCreate: true},
		{name: "different group scope", first: []domain.Grant{{AccountID: "member@example.test", GroupID: "other", Permissions: []string{"member", "login"}}}, wantLock: true, wantCreate: true},
		{name: "different permissions", first: []domain.Grant{{AccountID: "member@example.test", Permissions: []string{"member", "login", "admin"}}}, wantLock: true, wantCreate: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ctx := context.Background()
			providers := mocks.NewProviderService(t)
			grants := mocks.NewGrantService(t)
			config := &domain.ProviderConfig{}
			resource := &domain.Resource{ID: "membership-resource", Type: "portal_user", ProviderType: "custom_http", ProviderURN: "portal"}
			child := &domain.Appeal{
				AccountID: "Member@example.test", ResourceID: resource.ID, Role: "member",
				Options: &domain.AppealOptions{Duration: "0h"},
			}
			providers.EXPECT().Find(ctx, domain.ListProvidersFilter{Types: []string{"custom_http"}, URNs: []string{"portal"}}).
				Return([]*domain.Provider{{Config: config}}, nil).Once()
			providers.EXPECT().GetPermissions(ctx, config, "portal_user", "member").Return([]interface{}{"member", "login"}, nil).Once()
			permanent := true
			filter := domain.ListGrantsFilter{
				Statuses: []string{string(domain.GrantStatusActive)}, AccountIDs: []string{child.AccountID},
				AccountTypes: []string{domain.DefaultAppealAccountType}, ResourceIDs: []string{resource.ID},
				Roles: []string{"member"}, Permissions: []string{"login", "member"}, IsPermanent: &permanent,
			}
			grants.EXPECT().List(ctx, filter).Return(tt.first, nil).Once()
			if tt.wantLock {
				grants.EXPECT().List(ctx, filter).Return(tt.afterLock, nil).Once()
			}
			locked, created := false, false
			s := &Service{
				providerService: providers,
				grantService:    grants,
				grantReuseLock: func(_ context.Context, key string, run func() error) error {
					require.Contains(t, key, `"member@example.test"`)
					locked = true
					return run()
				},
			}
			reused, err := s.reuseOrCreateAdditionalAppeal(ctx, resource, child, func() error {
				require.True(t, locked)
				created = true
				return nil
			})
			require.NoError(t, err)
			require.Equal(t, tt.wantReuse, reused)
			require.Equal(t, tt.wantLock, locked)
			require.Equal(t, tt.wantCreate, created)
		})
	}

	t.Run("temporary appeals follow the existing creation path", func(t *testing.T) {
		s := &Service{}
		child := &domain.Appeal{Options: &domain.AppealOptions{Duration: "1h"}}
		created := false
		reused, err := s.reuseOrCreateAdditionalAppeal(context.Background(), nil, child, func() error {
			created = true
			return nil
		})
		require.NoError(t, err)
		require.True(t, created)
		require.False(t, reused)
	})
}
