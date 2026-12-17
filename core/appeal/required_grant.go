package appeal

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/goto/guardian/domain"
)

func (s *Service) reuseOrCreateAdditionalAppeal(ctx context.Context, resource *domain.Resource, child *domain.Appeal, create func() error) (bool, error) {
	if child.Options != nil && child.Options.ExpirationDate != nil {
		return false, create()
	}
	requested, err := child.ToGrant()
	if err != nil {
		return false, err
	}
	if !requested.IsPermanent {
		return false, create()
	}

	child.SetDefaults()
	providers, err := s.providerService.Find(ctx, domain.ListProvidersFilter{
		Types: []string{resource.ProviderType},
		URNs:  []string{resource.ProviderURN},
	})
	if err != nil {
		return false, fmt.Errorf("finding grant reuse provider: %w", err)
	}
	if len(providers) != 1 {
		return false, fmt.Errorf("expected one grant reuse provider for %s/%s", resource.ProviderType, resource.ProviderURN)
	}
	permissions, err := s.getPermissions(ctx, providers[0].Config, resource.Type, child.Role)
	if err != nil {
		return false, fmt.Errorf("resolving grant reuse permissions: %w", err)
	}
	slices.Sort(permissions)

	reused, err := s.hasReusableGrant(ctx, child, permissions)
	if err != nil || reused {
		return reused, err
	}
	if s.grantReuseLock == nil {
		return false, errors.New("grant reuse lock is not configured")
	}

	// Account lookup is case-insensitive. Lock the same account and resource
	// across all Guardian replicas before checking again and creating the appeal.
	key := fmt.Sprintf("guardian:grant-reuse:%q:%q:%q", strings.ToLower(child.AccountID), child.AccountType, child.ResourceID)
	err = s.grantReuseLock(ctx, key, func() error {
		var lookupErr error
		reused, lookupErr = s.hasReusableGrant(ctx, child, permissions)
		if lookupErr != nil || reused {
			return lookupErr
		}
		return create()
	})
	return reused, err
}

func (s *Service) hasReusableGrant(ctx context.Context, child *domain.Appeal, permissions []string) (bool, error) {
	permanent := true
	grants, err := s.grantService.List(ctx, domain.ListGrantsFilter{
		Statuses:     []string{string(domain.GrantStatusActive)},
		AccountIDs:   []string{child.AccountID},
		AccountTypes: []string{child.AccountType},
		ResourceIDs:  []string{child.ResourceID},
		Roles:        []string{child.Role},
		Permissions:  permissions,
		IsPermanent:  &permanent,
	})
	if err != nil {
		return false, fmt.Errorf("looking up reusable permanent grant: %w", err)
	}
	for _, grant := range grants {
		if grant.GroupID != child.GroupID || grant.GroupType != child.GroupType {
			continue
		}
		if grant.AccountID != child.AccountID &&
			(child.AccountType != domain.DefaultAppealAccountType || !strings.EqualFold(grant.AccountID, child.AccountID)) {
			continue
		}
		existingPermissions := slices.Clone(grant.Permissions)
		slices.Sort(existingPermissions)
		if slices.Equal(existingPermissions, permissions) {
			return true, nil
		}
	}
	return false, nil
}
