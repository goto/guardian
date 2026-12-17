package v1beta1_test

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"reflect"
	"testing"
	"time"

	"github.com/go-playground/validator/v10"
	v1beta1 "github.com/goto/guardian/api/handler/v1beta1"
	pb "github.com/goto/guardian/api/proto/gotocompany/guardian/v1beta1"
	"github.com/goto/guardian/core/provider"
	"github.com/goto/guardian/core/resource"
	"github.com/goto/guardian/domain"
	"github.com/goto/guardian/internal/store/postgres"
	"github.com/goto/guardian/pkg/log"
	"github.com/goto/guardian/pkg/postgrestest"
	"github.com/goto/guardian/plugins/providers/custom_http"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/types/known/structpb"
)

type staticResourceTestAudit struct{}

func (staticResourceTestAudit) Log(context.Context, string, interface{}) error { return nil }

func TestStaticResourceCatalogWithPostgres(t *testing.T) {
	if testing.Short() {
		t.Skip("requires disposable PostgreSQL")
	}
	ctx := context.Background()
	logger := log.NewNoop()
	store, pool, container, err := postgrestest.NewTestStore(logger)
	require.NoError(t, err)
	t.Cleanup(func() {
		db, err := store.DB().DB()
		require.NoError(t, err)
		require.NoError(t, db.Close())
		require.NoError(t, postgrestest.PurgeTestDocker(pool, container))
	})

	source := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.URL.Path != "/groups" {
			t.Errorf("unexpected discovery request: %s %s", r.Method, r.URL.Path)
			http.NotFound(w, r)
			return
		}
		fmt.Fprint(w, `[{"id":"ops","name":"Operations"}]`)
	}))
	defer source.Close()
	resources := resource.NewService(resource.ServiceDeps{Repository: postgres.NewResourceRepository(store.DB()), Logger: logger, AuditLogger: staticResourceTestAudit{}})
	providers := provider.NewService(provider.ServiceDeps{
		Repository: postgres.NewProviderRepository(store.DB()), ResourceService: resources,
		Clients:   []provider.Client{custom_http.NewProvider("custom_http", logger)},
		Validator: validator.New(), Logger: logger, AuditLogger: staticResourceTestAudit{},
	})
	server := v1beta1.NewGRPCServer(resources, nil, providers, nil, nil, nil, nil, v1beta1.NewAdapter(), nil, logger)
	var cfg pb.ProviderConfig
	require.NoError(t, protojson.Unmarshal([]byte(fmt.Sprintf(`{
	  "type":"custom_http","urn":"example","allowed_account_types":["user"],
	  "credentials":{"base_url":%q,"resource_routes":{
	    "group":{"api":{"resources":{"method":"GET","path":"/groups"},"grant":{"method":"PUT","path":"/groups"},"revoke":{"method":"DELETE","path":"/groups"}},"resource_mapping":{"id":"id","name":"name"}},
	    "portal_user":{"api":{"grant":{"method":"POST","path":"/users"},"revoke":{"method":"DELETE","path":"/users"}}}
	  }},
	  "resources":[{"type":"group"},{"type":"portal_user","static_resources":[
	    {"urn":"portal_user:shared","name":"Membership","details":{"tier":"test","owners":{"primary":"ops"}}},
	    {"urn":"portal_user:second","name":"Second"}
	  ]}]
	}`, source.URL)), &cfg))

	created, err := server.CreateProvider(ctx, &pb.CreateProviderRequest{Config: &cfg})
	require.NoError(t, err)
	id := created.GetProvider().GetId()
	read, err := server.GetProvider(ctx, &pb.GetProviderRequest{Id: id})
	require.NoError(t, err)
	declarations := read.GetProvider().GetConfig().GetResources()[1].GetStaticResources()
	require.Len(t, declarations, 2)
	require.Equal(t, "portal_user:shared", declarations[0].GetUrn())
	require.Equal(t, "test", declarations[0].GetDetails().AsMap()["tier"])

	filter := domain.ListResourcesFilter{ProviderType: cfg.Type, ProviderURN: cfg.Urn}
	var sharedID string
	require.Eventually(t, func() bool {
		rows, err := resources.Find(ctx, filter)
		if err != nil || len(rows) != 3 {
			return false
		}
		for _, r := range rows {
			if r.URN == "portal_user:shared" {
				sharedID = r.ID
			}
		}
		return sharedID != ""
	}, 5*time.Second, 20*time.Millisecond)

	initial, err := resources.GetOne(ctx, sharedID)
	require.NoError(t, err)
	require.Equal(t, map[string]interface{}{"tier": "test", "owners": map[string]interface{}{"primary": "ops"}}, initial.Details)

	externalDetails := map[string]interface{}{"tier": "external", "region": "shared", "owners": map[string]interface{}{"primary": "ops", "backup": "oncall"}, "settings": map[string]interface{}{"mode": "legacy"}}
	require.NoError(t, resources.Update(ctx, &domain.Resource{ID: sharedID, Details: externalDetails}))

	cfg.Resources[1].StaticResources[0].Name = "Updated membership"
	cfg.Resources[1].StaticResources[0].Details = nil
	_, err = server.UpdateProvider(ctx, &pb.UpdateProviderRequest{Id: id, Config: &cfg})
	require.NoError(t, err)
	require.Eventually(t, func() bool {
		row, err := resources.GetOne(ctx, sharedID)
		return err == nil && row.Name == "Updated membership"
	}, 5*time.Second, 20*time.Millisecond)
	require.NoError(t, providers.FetchResources(ctx))
	rows, err := resources.Find(ctx, filter)
	require.NoError(t, err)
	require.Len(t, rows, 3)
	current, err := resources.GetOne(ctx, sharedID)
	require.NoError(t, err)
	require.Equal(t, externalDetails, current.Details)

	// Exercise a stale catalog write after another writer updated the row.
	stale := *current
	stale.Name = "Renamed again"
	stale.Details = map[string]interface{}{
		"owners":   map[string]interface{}{"primary": "configured"},
		"settings": "new mode",
	}
	externalDetails["region"] = "externally updated"
	externalDetails["owners"] = map[string]interface{}{"primary": "new owner", "backup": "new oncall"}
	require.NoError(t, resources.Update(ctx, &domain.Resource{ID: sharedID, Details: externalDetails}))
	require.NoError(t, resources.SyncCatalog(ctx, nil, []*domain.Resource{&stale}))
	current, err = resources.GetOne(ctx, sharedID)
	require.NoError(t, err)
	require.Equal(t, "Renamed again", current.Name)
	externalDetails["owners"] = map[string]interface{}{"primary": "configured", "backup": "new oncall"}
	externalDetails["settings"] = "new mode"
	require.Equal(t, externalDetails, current.Details)

	// A details-only change through provider config schedules a patch.
	patch, err := structpb.NewStruct(map[string]interface{}{"owners": map[string]interface{}{"primary": "configured again"}})
	require.NoError(t, err)
	cfg.Resources[1].StaticResources[0].Name = current.Name
	cfg.Resources[1].StaticResources[0].Details = patch
	_, err = server.UpdateProvider(ctx, &pb.UpdateProviderRequest{Id: id, Config: &cfg})
	require.NoError(t, err)
	externalDetails["owners"] = map[string]interface{}{"primary": "configured again", "backup": "new oncall"}
	require.Eventually(t, func() bool {
		row, err := resources.GetOne(ctx, sharedID)
		return err == nil && reflect.DeepEqual(externalDetails, row.Details)
	}, 5*time.Second, 20*time.Millisecond)

	cfg.Resources[1].StaticResources[1].Urn = cfg.Resources[1].StaticResources[0].Urn
	_, err = server.UpdateProvider(ctx, &pb.UpdateProviderRequest{Id: id, Config: &cfg})
	require.Equal(t, codes.InvalidArgument, status.Code(err))
	read, err = server.GetProvider(ctx, &pb.GetProviderRequest{Id: id})
	require.NoError(t, err)
	require.Equal(t, "portal_user:second", read.GetProvider().GetConfig().GetResources()[1].GetStaticResources()[1].GetUrn())
}
