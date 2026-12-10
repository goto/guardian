package alicloud_ram

import (
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strconv"
)

func RevokeSTSTrustPolicyRole(role Role, accountID string) (string, error) {
	return revokeSTSTrustPolicyRole(role, accountID, nil)
}

func revokeSTSTrustPolicyRole(role Role, accountID string, getCallerAccountID func() (string, error)) (string, error) {
	if role.AssumeRolePolicyDocument == nil {
		return "", errors.New("AssumeRolePolicyDocument is nil")
	}

	// Keep policy fields that Guardian does not interpret, including conditions
	// and non-RAM principals.
	var policy map[string]json.RawMessage
	if err := json.Unmarshal([]byte(*role.AssumeRolePolicyDocument), &policy); err != nil {
		return "", fmt.Errorf("failed to unmarshal existing RAM policy: %w", err)
	}
	var statements []map[string]json.RawMessage
	if err := json.Unmarshal(policy["Statement"], &statements); err != nil {
		return "", fmt.Errorf("invalid RAM trust statements: %w", err)
	}

	var removed []map[string]json.RawMessage
	retained := make([]map[string]json.RawMessage, 0, len(statements))
	changed := false
	for i, statement := range statements {
		if !allowsAssumeRole(statement) {
			retained = append(retained, statement)
			continue
		}
		var principals map[string]json.RawMessage
		if err := json.Unmarshal(statement["Principal"], &principals); err != nil {
			return "", fmt.Errorf("invalid trust principals in statement %d: %w", i+1, err)
		}
		ram, ok := principals["RAM"]
		if !ok {
			retained = append(retained, statement)
			continue
		}
		var members []string
		var single string
		if err := json.Unmarshal(ram, &single); err == nil {
			members = []string{single}
		} else if err := json.Unmarshal(ram, &members); err != nil {
			return "", fmt.Errorf("invalid RAM principals in statement %d: %w", i+1, err)
		}
		remaining := slices.DeleteFunc(members, func(member string) bool {
			return member == accountID
		})
		if len(remaining) == len(members) {
			retained = append(retained, statement)
			continue
		}
		changed = true
		if len(remaining) == 0 {
			delete(principals, "RAM")
		} else {
			principals["RAM"], _ = json.Marshal(remaining)
		}
		if len(principals) == 0 {
			removed = append(removed, statement)
			continue
		}
		statement["Principal"], _ = json.Marshal(principals)
		retained = append(retained, statement)
	}

	if !changed {
		return *role.AssumeRolePolicyDocument, nil
	}
	if len(retained) == 0 {
		root, err := roleAccountRoot(role, getCallerAccountID)
		if err != nil {
			return "", err
		}
		if root == accountID {
			return "", errors.New("cannot revoke the sole role-account root principal")
		}
		principal, _ := json.Marshal(Principal{RAM: []string{root}})
		for _, statement := range removed {
			statement["Principal"] = principal
		}
		retained = removed
	}

	policy["Statement"], _ = json.Marshal(retained)
	document, err := json.Marshal(policy)
	if err != nil {
		return "", fmt.Errorf("failed to marshal RAM trust policy: %w", err)
	}
	return string(document), nil
}

func allowsAssumeRole(statement map[string]json.RawMessage) bool {
	var effect string
	if json.Unmarshal(statement["Effect"], &effect) != nil || effect != "Allow" {
		return false
	}
	var action string
	if json.Unmarshal(statement["Action"], &action) == nil {
		return action == "sts:AssumeRole"
	}
	var actions []string
	return json.Unmarshal(statement["Action"], &actions) == nil && slices.Contains(actions, "sts:AssumeRole")
}

func roleAccountRoot(role Role, getCallerAccountID func() (string, error)) (string, error) {
	var accountID string
	switch {
	case role.Arn != nil && *role.Arn != "":
		arn, err := parseAliCloudARN(*role.Arn)
		if err != nil || arn.Prefix != "acs" || arn.Service != "ram" || arn.Region != "" ||
			arn.ResourceType != "role" || arn.ResourceName == "" {
			return "", errors.New("invalid RAM role ARN for last-principal revocation")
		}
		accountID = arn.AccountID
	case getCallerAccountID != nil:
		// RAM reads and updates the role by name in the effective caller's account.
		var err error
		accountID, err = getCallerAccountID()
		if err != nil {
			return "", fmt.Errorf("resolving the role account for last-principal revocation: %w", err)
		}
	default:
		return "", errors.New("role ARN is required when removing the last trust principal")
	}
	account, err := strconv.ParseUint(accountID, 10, 64)
	if err != nil || account == 0 || strconv.FormatUint(account, 10) != accountID {
		return "", errors.New("invalid RAM role owner account for last-principal revocation")
	}
	return "acs:ram::" + accountID + ":root", nil
}
