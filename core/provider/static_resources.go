package provider

import (
	"context"
	"fmt"
	"strings"

	"github.com/goto/guardian/core/resource"
	"github.com/goto/guardian/domain"
	"github.com/goto/guardian/utils"
)

// The database upserts resources on (provider type, provider URN, type, URN).
// Match within this provider on the same key, including manually created rows
// whose global URN may be empty or use an older provider-specific format.
type staticResourceKey struct {
	resourceType string
	urn          string
}

type staticCatalog []*domain.Resource

func configuredStaticResources(ctx context.Context, p *domain.Provider, client Client) (staticCatalog, error) {
	if !p.Config.HasStaticResources() {
		return nil, nil
	}
	var catalog staticCatalog
	seen := make(map[staticResourceKey]bool)
	types := make(map[string]bool)
	validator, hasValidator := client.(resourceValidator)
	for _, rc := range p.Config.Resources {
		if rc == nil {
			return nil, fmt.Errorf("%w: missing resource type configuration", ErrInvalidStaticResourceConfig)
		}
		isStatic := len(rc.StaticResources) > 0
		if previousStatic, exists := types[rc.Type]; exists && (previousStatic || isStatic) {
			return nil, fmt.Errorf("%w: static resource type %q is configured more than once", ErrInvalidStaticResourceConfig, rc.Type)
		}
		types[rc.Type] = isStatic
		for _, entry := range rc.StaticResources {
			r := &domain.Resource{
				ProviderType: p.Type, ProviderURN: p.URN, Type: rc.Type,
				URN: entry.URN, Name: entry.Name, Details: entry.Details,
			}
			if strings.TrimSpace(r.Type) == "" || strings.TrimSpace(r.URN) == "" || strings.TrimSpace(r.Name) == "" {
				return nil, fmt.Errorf("%w: static resource type, urn and name are required", ErrInvalidStaticResourceConfig)
			}
			if _, reserved := r.Details[resource.ReservedDetailsKeyMetadata]; reserved {
				return nil, fmt.Errorf("%w: static resource %s/%s contains reserved metadata", ErrInvalidStaticResourceConfig, r.Type, r.URN)
			}
			key := staticResourceKey{r.Type, r.URN}
			if seen[key] {
				return nil, fmt.Errorf("%w: duplicate static resource %s/%s", ErrInvalidStaticResourceConfig, r.Type, r.URN)
			}
			if hasValidator {
				if err := validator.ValidateResourceIdentifiers(ctx, r); err != nil {
					return nil, fmt.Errorf("%w: static resource %s/%s: %w", ErrInvalidStaticResourceConfig, r.Type, r.URN, err)
				}
			}
			if r.GlobalURN == "" {
				r.GlobalURN = utils.GetGlobalURN(p.Type, p.URN, rc.Type, r.URN)
			}
			seen[key] = true
			catalog = append(catalog, r)
		}
	}
	return catalog, nil
}

// Some fetchers return nested resources even when a type wasn't requested.
// A static type must have a single writer, including when it occurs as a child.
func excludeStaticTypes(resources []*domain.Resource, staticTypes map[string]bool) []*domain.Resource {
	discovered := make([]*domain.Resource, 0, len(resources))
	for _, r := range resources {
		if staticTypes[r.Type] {
			continue
		}
		if len(r.Children) > 0 {
			parent := *r
			parent.Children = excludeStaticTypes(r.Children, staticTypes)
			r = &parent
		}
		discovered = append(discovered, r)
	}
	return discovered
}

// Validate new rows and changes to existing resource details.
func (s *Service) validateStaticCatalog(ctx context.Context, p *domain.Provider, c Client) error {
	catalog, err := configuredStaticResources(ctx, p, c)
	if err != nil || len(catalog) == 0 {
		return err
	}
	rows, err := s.resourceService.Find(ctx, domain.ListResourcesFilter{ProviderType: p.Type, ProviderURN: p.URN})
	if err != nil {
		return err
	}
	_, err = catalog.changes(ctx, c, rows)
	return err
}

func (catalog staticCatalog) changes(ctx context.Context, c Client, existing []*domain.Resource) ([]*domain.Resource, error) {
	rows := make(map[staticResourceKey]*domain.Resource, len(existing))
	for _, row := range existing {
		rows[staticResourceKey{row.Type, row.URN}] = row
	}
	validator, hasValidator := c.(resourceValidator)
	var changed []*domain.Resource
	for _, entry := range catalog {
		row := rows[staticResourceKey{entry.Type, entry.URN}]
		candidate := entry
		if row != nil {
			entry.ID = row.ID
			if row.GlobalURN != "" {
				entry.GlobalURN = row.GlobalURN
			}
			next := *row
			next.Name = entry.Name
			next.GlobalURN = entry.GlobalURN
			next.Details = domain.PatchResourceDetails(row.Details, entry.Details)
			if updated, _ := compareResource(*row, next); !updated {
				continue
			}
			candidate = &next
		}
		if hasValidator && (row == nil || len(entry.Details) > 0) {
			if err := validator.ValidateResourceDetails(ctx, candidate); err != nil {
				return nil, fmt.Errorf("%w: static resource %s/%s details: %w", ErrInvalidStaticResourceConfig, entry.Type, entry.URN, err)
			}
		}
		changed = append(changed, entry)
	}
	return changed, nil
}
