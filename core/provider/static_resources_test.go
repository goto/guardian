package provider_test

import (
	"context"
	"testing"

	"github.com/goto/guardian/core/provider"
	"github.com/goto/guardian/core/provider/mocks"
	"github.com/goto/guardian/domain"
	"github.com/goto/guardian/pkg/log"
	guardianprovider "github.com/goto/guardian/plugins/providers/guardian"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
)

func TestStaticPackageAdoptsExistingRowWithoutDiscovery(t *testing.T) {
	ctx := context.Background()
	repo := mocks.NewRepository(t)
	resources := mocks.NewResourceService(t)
	logger := log.NewNoop()
	client := guardianprovider.NewProvider("guardian", resources, logger)
	service := provider.NewService(provider.ServiceDeps{
		Repository: repo, ResourceService: resources, Clients: []provider.Client{client}, Logger: logger,
	})
	p := &domain.Provider{Type: "guardian", URN: "example", Config: &domain.ProviderConfig{
		Resources: []*domain.ResourceConfig{{Type: "package-create", StaticResources: []domain.StaticResourceConfig{
			{URN: "bootstrap", Name: "Package approval"},
		}}},
	}}
	repo.EXPECT().Find(ctx, domain.ListProvidersFilter{}).Return([]*domain.Provider{p}, nil)
	row := &domain.Resource{
		ID: "existing-id", ProviderType: p.Type, ProviderURN: p.URN, Type: "package-create", URN: "bootstrap",
		Name: "Previous name", GlobalURN: "existing-global-urn", Details: map[string]interface{}{"created_by": "owner@example.test", "preserve": true},
	}
	unrelated := &domain.Resource{ID: "other-id", Type: "package", URN: "other"}
	resources.EXPECT().Find(ctx, domain.ListResourcesFilter{ProviderType: p.Type, ProviderURN: p.URN}).Return([]*domain.Resource{row, unrelated}, nil).Twice()
	resources.EXPECT().SyncCatalog(ctx, mock.Anything, mock.Anything).Run(func(_ context.Context, discovered, changes []*domain.Resource) {
		require.Empty(t, discovered)
		require.Len(t, changes, 1)
		next := changes[0]
		require.Equal(t, row.ID, next.ID)
		require.Equal(t, row.GlobalURN, next.GlobalURN)
		require.Equal(t, "Package approval", next.Name)
		require.Empty(t, next.Details)
		row.Name = next.Name
	}).Return(nil).Once()
	require.NoError(t, service.FetchResources(ctx))
	require.NoError(t, service.FetchResources(ctx))
}

func TestDiscoveryOnlyProviderRetiresRowsOfRemovedTypes(t *testing.T) {
	ctx := context.Background()
	repo := mocks.NewRepository(t)
	resources := mocks.NewResourceService(t)
	client := mocks.NewCompleteClient(t)
	client.EXPECT().GetType().Return("custom_http").Once()
	service := provider.NewService(provider.ServiceDeps{
		Repository: repo, ResourceService: resources, Clients: []provider.Client{client}, Logger: log.NewNoop(),
	})
	p := &domain.Provider{Type: "custom_http", URN: "legacy", Config: &domain.ProviderConfig{
		Resources: []*domain.ResourceConfig{{Type: "group"}},
	}}
	missing := &domain.Resource{Type: "group", URN: "group:old", GlobalURN: "test:group:old"}
	removedType := &domain.Resource{Type: "project", URN: "project:old", GlobalURN: "test:project:old"}
	repo.EXPECT().Find(ctx, domain.ListProvidersFilter{}).Return([]*domain.Provider{p}, nil).Once()
	resources.EXPECT().Find(ctx, domain.ListResourcesFilter{ProviderType: p.Type, ProviderURN: p.URN}).
		Return([]*domain.Resource{missing, removedType}, nil).Once()
	client.EXPECT().GetResources(mock.Anything, p.Config).
		Return([]*domain.Resource{{Type: "group", URN: "group:new", GlobalURN: "test:group:new"}}, nil).Once()
	resources.EXPECT().BulkUpsert(ctx, mock.Anything).Run(func(_ context.Context, rows []*domain.Resource) {
		require.Contains(t, rows, missing)
		require.Contains(t, rows, removedType)
		require.True(t, missing.IsDeleted)
		require.True(t, removedType.IsDeleted)
	}).Return(nil).Once()

	require.NoError(t, service.FetchResources(ctx))
}
