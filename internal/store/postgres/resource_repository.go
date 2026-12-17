package postgres

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"reflect"
	"strings"

	"github.com/google/uuid"
	"gorm.io/datatypes"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"

	"github.com/goto/guardian/core/resource"
	"github.com/goto/guardian/domain"
	"github.com/goto/guardian/internal/store/postgres/model"
	slicesUtil "github.com/goto/guardian/pkg/slices"
	"github.com/goto/guardian/utils"
)

var (
	resourcesDefaultSort = []string{
		"created_at:desc",
	}
)

// ResourceRepository talks to the store/database to read/insert data
type ResourceRepository struct {
	db *gorm.DB
}

// NewResourceRepository returns *Repository
func NewResourceRepository(db *gorm.DB) *ResourceRepository {
	return &ResourceRepository{db}
}

// Find records based on filters
func (r *ResourceRepository) Find(ctx context.Context, filter domain.ListResourcesFilter) ([]*domain.Resource, error) {
	if err := utils.ValidateStruct(filter); err != nil {
		return nil, err
	}

	db := r.db.WithContext(ctx)
	var err error
	db, err = applyResourceFilter(db, filter)
	if err != nil {
		return nil, err
	}

	// Apply combined ORDER BY: exact-match priority (when Q is set) + user-specified order_by.
	// This is intentionally outside applyResourceFilter so it does not affect summary/count queries.
	if filter.Q != "" || filter.OrderBy != nil || filter.Offset >= 0 {
		var prependSQL string
		var prependVars []interface{}
		if filter.Q != "" {
			prependSQL = `CASE WHEN "urn" = ? THEN 0 WHEN "name" = ? THEN 0 WHEN "global_urn" = ? THEN 0 ELSE 1 END`
			prependVars = []interface{}{filter.Q, filter.Q, filter.Q}
		}
		sortOrder := resourcesDefaultSort
		if filter.OrderBy != nil {
			sortOrder = filter.OrderBy
		}
		db, err = addOrderByClause(db, sortOrder, addOrderByClauseOptions{
			searchQuery: filter.Q,
			prependSQL:  prependSQL,
			prependVars: prependVars,
		}, []string{"updated_at", "created_at", "name", "urn", "global_urn"})
		if err != nil {
			return nil, err
		}
	}

	var models []*model.Resource
	if err := db.Find(&models).Error; err != nil {
		return nil, err
	}

	records := make([]*domain.Resource, len(models))
	for i, m := range models {
		r, err := m.ToDomain()
		if err != nil {
			return nil, fmt.Errorf("parsing appeal: %w", err)
		}
		records[i] = r
	}

	return records, nil
}

func (r *ResourceRepository) GetResourcesTotalCount(ctx context.Context, filter domain.ListResourcesFilter) (int64, error) {
	db := r.db.WithContext(ctx)

	f := filter
	f.Size = 0
	f.Offset = 0
	var err error
	db, err = applyResourceFilter(db, f)
	if err != nil {
		return 0, err
	}

	if len(f.OrderBy) > 0 {
		if _, err = addOrderByClause(db, f.OrderBy, addOrderByClauseOptions{}, []string{"updated_at", "created_at", "name", "urn", "global_urn"}); err != nil {
			return 0, err
		}
	}

	var count int64
	err = db.Model(&model.Resource{}).Count(&count).Error

	return count, err
}

func applyResourceFilter(db *gorm.DB, filter domain.ListResourcesFilter) (*gorm.DB, error) {
	if filter.Q != "" {
		// NOTE: avoid adding conditions before this grouped where clause.
		// Otherwise, it will be wrapped in parentheses and the query will be invalid.
		db = db.Where(db.
			Where(`"urn" ILIKE ?`, fmt.Sprintf("%%%s%%", filter.Q)).
			Or(`"name" ILIKE ?`, fmt.Sprintf("%%%s%%", filter.Q)).
			Or(`"global_urn" ILIKE ?`, fmt.Sprintf("%%%s%%", filter.Q)),
		)
	}
	if filter.IDs != nil {
		db = db.Where(`"id" IN ?`, filter.IDs)
	}
	if !filter.IsDeleted {
		db = db.Where(`"is_deleted" = ?`, filter.IsDeleted)
	}

	var err error

	providerTypes := slicesUtil.GenericsUniqueSliceValues(filter.ProviderTypes)
	if filter.ProviderType != "" {
		providerTypes = slicesUtil.GenericsUniqueSliceValues(append(providerTypes, filter.ProviderType))
	}
	if len(providerTypes) > 0 {
		db = db.Where(`"provider_type" IN ?`, providerTypes)
	}

	resourceTypes := slicesUtil.GenericsUniqueSliceValues(filter.ResourceTypes)
	if filter.ResourceType != "" {
		resourceTypes = slicesUtil.GenericsUniqueSliceValues(append(resourceTypes, filter.ResourceType))
	}
	if len(resourceTypes) > 0 {
		db = db.Where(`"type" IN ?`, resourceTypes)
	}

	providerURNs := slicesUtil.GenericsUniqueSliceValues(filter.ProviderURNs)
	if filter.ProviderURN != "" {
		providerURNs = slicesUtil.GenericsUniqueSliceValues(append(providerURNs, filter.ProviderURN))
	}
	notProviderURNs := slicesUtil.GenericsUniqueSliceValues(filter.NotProviderURNs)
	db, err = applyLikeAndInFilter(db, `"provider_urn"`,
		filter.ProviderUrnStartsWith, filter.ProviderUrnEndsWith, filter.ProviderUrnContains,
		filter.ProviderUrnNotStartsWith, filter.ProviderUrnNotEndsWith,
		notContainsFromString(filter.ProviderUrnNotContains),
		providerURNs, notProviderURNs, "provider_urn",
	)
	if err != nil {
		return nil, err
	}

	resourceURNs := slicesUtil.GenericsUniqueSliceValues(filter.ResourceURNs)
	if filter.ResourceURN != "" {
		resourceURNs = slicesUtil.GenericsUniqueSliceValues(append(resourceURNs, filter.ResourceURN))
	}
	db, err = applyLikeAndInFilter(db, `"urn"`,
		filter.ResourceUrnStartsWith, filter.ResourceUrnEndsWith, filter.ResourceUrnContains,
		filter.ResourceUrnNotStartsWith, filter.ResourceUrnNotEndsWith, notContainsFromString(filter.ResourceUrnNotContains),
		resourceURNs, nil, "urn",
	)
	if err != nil {
		return nil, err
	}

	if filter.GroupIDs != nil {
		db = db.Where(`"group_id" IN ?`, filter.GroupIDs)
	}
	if filter.GroupTypes != nil {
		db = db.Where(`"group_type" IN ?`, filter.GroupTypes)
	}
	if filter.Name != "" {
		db = db.Where(`"name" = ?`, filter.Name)
	}
	if len(filter.GlobalURNs) > 0 {
		db = db.Where(`"global_urn" IN ?`, filter.GlobalURNs)
	}
	if len(filter.ParentIDs) > 0 {
		db = db.Where(`"parent_id" IN ?`, filter.ParentIDs)
	}

	if filter.Size > 0 {
		db = db.Limit(int(filter.Size))
	}

	if filter.Offset > 0 {
		db = db.Offset(int(filter.Offset))
	}

	for path, v := range filter.Details {
		pathArr := "{" + strings.Join(strings.Split(path, "."), ",") + "}"
		db = db.Where(`"details" #>> ? = ?`, pathArr, v)
	}
	return db, nil
}

// GetOne record by ID
func (r *ResourceRepository) GetOne(ctx context.Context, id string) (*domain.Resource, error) {
	if id == "" {
		return nil, resource.ErrEmptyIDParam
	}

	whereClause := `"id" = ?`
	if _, err := uuid.Parse(id); err != nil {
		whereClause = `"global_urn" = ?`
	}

	var m model.Resource
	if err := r.db.WithContext(ctx).Where(whereClause, id).Take(&m).Error; err != nil {
		if err == gorm.ErrRecordNotFound {
			return nil, resource.ErrRecordNotFound
		}
		return nil, err
	}

	res, err := m.ToDomain()
	if err != nil {
		return nil, err
	}

	return res, nil
}

func (r *ResourceRepository) Create(ctx context.Context, resource *domain.Resource) error {
	m := new(model.Resource)
	if err := m.FromDomain(resource); err != nil {
		return fmt.Errorf("failed to convert to db model: %w", err)
	}

	return r.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		if result := tx.Create(m); result.Error != nil {
			return fmt.Errorf("failed to insert resource to db: %w", result.Error)
		}

		newResource, err := m.ToDomain()
		if err != nil {
			return err
		}

		*resource = *newResource

		return nil
	})
}

// BulkUpsert inserts records if the records are not exist, or updates the records if they are already exist
func (r *ResourceRepository) BulkUpsert(ctx context.Context, resources []*domain.Resource) error {
	return r.SyncCatalog(ctx, resources, nil)
}

// SyncCatalog commits discovered and declared resources together. Static
// declarations set only the details they explicitly supply.
func (r *ResourceRepository) SyncCatalog(ctx context.Context, discovered, declared []*domain.Resource) error {
	if len(discovered)+len(declared) == 0 {
		return nil
	}
	return r.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		if err := upsertResourceBatch(tx, discovered, nil); err != nil {
			return err
		}
		if len(declared) == 0 {
			return nil
		}

		// Use the declaration's details on insert. On conflict, return the
		// locked row's current details for the patch below.
		staticTx := tx.Session(&gorm.Session{SkipHooks: true}).
			Select("ProviderType", "ProviderURN", "Type", "URN", "Name", "GlobalURN", "Details", "IsDeleted", "CreatedAt", "UpdatedAt").
			Clauses(clause.OnConflict{
				Columns: []clause.Column{{Name: "provider_type"}, {Name: "provider_urn"}, {Name: "type"}, {Name: "urn"}},
				DoUpdates: append(clause.AssignmentColumns([]string{"name", "updated_at", "is_deleted"}),
					clause.Assignment{Column: clause.Column{Name: "global_urn"}, Value: gorm.Expr("COALESCE(NULLIF(resources.global_urn, ''), EXCLUDED.global_urn)")}),
			}, clause.Returning{Columns: []clause.Column{{Name: "id"}, {Name: "global_urn"}, {Name: "details"}}})
		return upsertResourceBatch(staticTx, declared, func(row *model.Resource, entry *domain.Resource) error {
			if len(entry.Details) == 0 {
				return nil
			}
			current, err := decodeResourceDetails(row.Details)
			if err != nil {
				return err
			}
			details := domain.PatchResourceDetails(current, entry.Details)
			if reflect.DeepEqual(current, details) {
				return nil
			}
			encoded, err := json.Marshal(details)
			if err != nil {
				return err
			}
			if err := tx.Model(&model.Resource{}).Where("id = ?", row.ID).
				UpdateColumn("details", datatypes.JSON(encoded)).Error; err != nil {
				return err
			}
			row.Details = datatypes.JSON(encoded)
			return nil
		})
	})
}

func upsertResourceBatch(tx *gorm.DB, resources []*domain.Resource, afterWrite func(*model.Resource, *domain.Resource) error) error {
	if len(resources) == 0 {
		return nil
	}
	// Deduplicate by the ON CONFLICT key (provider_type, provider_urn, type, urn).
	// PostgreSQL rejects an INSERT ... ON CONFLICT DO UPDATE that affects the same
	// row twice in one statement (SQLSTATE 21000). Keep the last occurrence so that
	// later entries override earlier ones, matching upsert semantics.
	type conflictKey struct{ providerType, providerURN, resType, urn string }
	seen := make(map[conflictKey]int, len(resources))
	models := make([]*model.Resource, 0, len(resources))
	targets := make([]*domain.Resource, 0, len(resources))
	for _, resource := range resources {
		m := new(model.Resource)
		if err := m.FromDomain(resource); err != nil {
			return err
		}
		key := conflictKey{m.ProviderType, m.ProviderURN, m.Type, m.URN}
		if idx, ok := seen[key]; ok {
			models[idx] = m
			targets[idx] = resource
		} else {
			seen[key] = len(models)
			models = append(models, m)
			targets = append(targets, resource)
		}
	}

	if err := tx.Session(&gorm.Session{CreateBatchSize: 1000}).Create(models).Error; err != nil {
		return err
	}
	if afterWrite == nil {
		// Keep the existing discovery bulk-upsert writeback order.
		targets = resources
	}
	for i, m := range models {
		if afterWrite != nil {
			if err := afterWrite(m, targets[i]); err != nil {
				return err
			}
		}
		row, err := m.ToDomain()
		if err != nil {
			return err
		}
		*targets[i] = *row
	}
	return nil
}

// Keep stored JSON numbers exact while merging a patch. The ordinary read path
// still returns the same types expected by provider plugins and API clients.
func decodeResourceDetails(data datatypes.JSON) (map[string]interface{}, error) {
	if len(data) == 0 {
		return nil, nil
	}
	var details map[string]interface{}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.UseNumber()
	err := decoder.Decode(&details)
	return details, err
}

// Update record by ID
func (r *ResourceRepository) Update(ctx context.Context, res *domain.Resource) error {
	if res.ID == "" {
		return resource.ErrEmptyIDParam
	}

	m := new(model.Resource)
	if err := m.FromDomain(res); err != nil {
		return err
	}

	return r.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		if err := tx.Model(m).Where(`"id" = ?`, res.ID).Updates(*m).Error; err != nil {
			return err
		}

		newRecord, err := m.ToDomain()
		if err != nil {
			return err
		}

		*res = *newRecord

		return nil
	})
}

func (r *ResourceRepository) Delete(ctx context.Context, id string) error {
	if id == "" {
		return resource.ErrEmptyIDParam
	}
	whereClause := `"id" = ?`
	if _, err := uuid.Parse(id); err != nil {
		whereClause = `"global_urn" = ?`
	}

	result := r.db.WithContext(ctx).Where(whereClause, id).Delete(&model.Resource{})
	if result.Error != nil {
		return result.Error
	}
	if result.RowsAffected == 0 {
		return resource.ErrRecordNotFound
	}

	return nil
}

func (r *ResourceRepository) BatchDelete(ctx context.Context, ids []string) error {
	if ids == nil {
		return resource.ErrEmptyIDParam
	}

	result := r.db.WithContext(ctx).Delete(&model.Resource{}, ids)
	if result.Error != nil {
		return result.Error
	}
	if result.RowsAffected == 0 {
		return resource.ErrRecordNotFound
	}

	return nil
}
