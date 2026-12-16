package grant

import (
	"testing"

	"github.com/goto/guardian/domain"
	"github.com/stretchr/testify/assert"
)

func TestReduceGrantsByProviderRole(t *testing.T) {
	editor := &domain.Role{ID: "editor", Permissions: []interface{}{"read", "write"}}
	writer := &domain.Role{ID: "writer", Permissions: []interface{}{"write"}}

	testCases := []struct {
		name          string
		roles         []*domain.Role
		permissions   []string
		expectedRoles []string
	}{
		{
			name:          "all permissions of the role are granted",
			roles:         []*domain.Role{editor},
			permissions:   []string{"read", "write"},
			expectedRoles: []string{"editor"},
		},
		{
			name:          "only the first permission of the role is granted",
			roles:         []*domain.Role{editor},
			permissions:   []string{"read"},
			expectedRoles: []string{"read"},
		},
		{
			name:          "last granted permission is the first permission of the role",
			roles:         []*domain.Role{editor},
			permissions:   []string{"list", "read"},
			expectedRoles: []string{"list", "read"},
		},
		{
			name:          "permission is shared with a smaller role",
			roles:         []*domain.Role{writer, editor},
			permissions:   []string{"read", "write"},
			expectedRoles: []string{"editor"},
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			var grants []*domain.Grant
			for _, p := range tc.permissions {
				grants = append(grants, &domain.Grant{Role: p, Permissions: []string{p}})
			}

			reduced := reduceGrantsByProviderRole(domain.ResourceConfig{Roles: tc.roles}, grants)

			var roles []string
			for _, g := range reduced {
				roles = append(roles, g.Role)
			}
			assert.ElementsMatch(t, tc.expectedRoles, roles)
		})
	}
}
