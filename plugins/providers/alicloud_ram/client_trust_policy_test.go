package alicloud_ram

import (
	"encoding/json"
	"errors"
	"testing"

	"github.com/bearaujus/bptr"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func makePolicyDoc(principals []string) string {
	p := RAMPolicy{
		Version: "1",
		Statement: []Statement{
			{
				Action: "sts:AssumeRole",
				Effect: "Allow",
				Principal: Principal{
					RAM: principals,
				},
			},
		},
	}
	b, _ := json.Marshal(p)
	return string(b)
}

func parsePolicy(t *testing.T, doc string) RAMPolicy {
	t.Helper()
	var p RAMPolicy
	require.NoError(t, json.Unmarshal([]byte(doc), &p))
	return p
}

// ── GrantSTSTrustPolicyRole ──────────────────────────────────────────────────

func TestGrantSTSTrustPolicyRole_AddsNewPrincipal(t *testing.T) {
	doc := makePolicyDoc([]string{"acs:ram::5348956882036640:user/existing-user"})
	role := Role{AssumeRolePolicyDocument: bptr.FromStringNilAble(doc)}

	result, err := GrantSTSTrustPolicyRole(role, "acs:ram::5348956882036640:user/test-bot-user-rba1")

	require.NoError(t, err)
	policy := parsePolicy(t, result)
	assert.Contains(t, policy.Statement[0].Principal.RAM, "acs:ram::5348956882036640:user/test-bot-user-rba1")
	assert.Contains(t, policy.Statement[0].Principal.RAM, "acs:ram::5348956882036640:user/existing-user")
	assert.Len(t, policy.Statement[0].Principal.RAM, 2)
}

func TestGrantSTSTrustPolicyRole_NoDuplicateOnReGrant(t *testing.T) {
	accountID := "acs:ram::5348956882036640:user/test-bot-user-rba1"
	doc := makePolicyDoc([]string{accountID})
	role := Role{AssumeRolePolicyDocument: bptr.FromStringNilAble(doc)}

	result, err := GrantSTSTrustPolicyRole(role, accountID)

	require.NoError(t, err)
	policy := parsePolicy(t, result)
	assert.Len(t, policy.Statement[0].Principal.RAM, 1)
}

func TestGrantSTSTrustPolicyRole_EmptyPrincipals(t *testing.T) {
	doc := makePolicyDoc([]string{})
	role := Role{AssumeRolePolicyDocument: bptr.FromStringNilAble(doc)}

	result, err := GrantSTSTrustPolicyRole(role, "acs:ram::5348956882036640:user/test-bot-user-rba1")

	require.NoError(t, err)
	policy := parsePolicy(t, result)
	assert.Equal(t, []string{"acs:ram::5348956882036640:user/test-bot-user-rba1"}, policy.Statement[0].Principal.RAM)
}

func TestGrantSTSTrustPolicyRole_NilPolicyDocument(t *testing.T) {
	role := Role{AssumeRolePolicyDocument: nil}

	_, err := GrantSTSTrustPolicyRole(role, "acs:ram::5348956882036640:user/test-bot-user-rba1")

	assert.Error(t, err)
}

func TestGrantSTSTrustPolicyRole_InvalidPolicyJSON(t *testing.T) {
	role := Role{AssumeRolePolicyDocument: bptr.FromStringNilAble("not-json")}

	_, err := GrantSTSTrustPolicyRole(role, "acs:ram::5348956882036640:user/test-bot-user-rba1")

	assert.Error(t, err)
}

// ── RevokeSTSTrustPolicyRole ─────────────────────────────────────────────────

func TestRevokeSTSTrustPolicyRole_RemovesPrincipal(t *testing.T) {
	accountID := "acs:ram::5348956882036640:user/test-bot-user-rba1"
	doc := makePolicyDoc([]string{"acs:ram::5348956882036640:user/other-user", accountID})
	role := Role{AssumeRolePolicyDocument: bptr.FromStringNilAble(doc)}

	result, err := revokeSTSTrustPolicyRole(role, accountID, func() (string, error) {
		t.Fatal("caller lookup is unnecessary while another principal remains")
		return "", nil
	})

	require.NoError(t, err)
	policy := parsePolicy(t, result)
	assert.NotContains(t, policy.Statement[0].Principal.RAM, accountID)
	assert.Contains(t, policy.Statement[0].Principal.RAM, "acs:ram::5348956882036640:user/other-user")
}

func TestRevokeSTSTrustPolicyRole_NoOpWhenPrincipalAbsent(t *testing.T) {
	doc := makePolicyDoc([]string{"acs:ram::5348956882036640:user/other-user"})
	role := Role{AssumeRolePolicyDocument: bptr.FromStringNilAble(doc)}

	result, err := RevokeSTSTrustPolicyRole(role, "acs:ram::5348956882036640:user/nonexistent")

	require.NoError(t, err)
	assert.Equal(t, doc, result)
}

func TestRevokeSTSTrustPolicyRole_LastPrincipalUsesRoleAccountRoot(t *testing.T) {
	accountID := "acs:ram::5348956882036640:user/only-user"
	doc := `{
		"Version": "1",
		"Statement": [{
			"Action": ["sts:AssumeRole"],
			"Effect": "Allow",
			"Principal": {"RAM": "acs:ram::5348956882036640:user/only-user"},
			"Condition": {"StringEquals": {"sts:ExternalId": "example-id"}}
		}]
	}`
	role := Role{
		Arn:                      bptr.FromStringNilAble("acs:ram::1234567890123456:role/test-role"),
		AssumeRolePolicyDocument: bptr.FromStringNilAble(doc),
	}

	result, err := revokeSTSTrustPolicyRole(role, accountID, func() (string, error) {
		t.Fatal("caller lookup is unnecessary when the role ARN is present")
		return "", nil
	})

	require.NoError(t, err)
	assert.JSONEq(t, `{
		"Version": "1",
		"Statement": [{
			"Action": ["sts:AssumeRole"],
			"Effect": "Allow",
			"Principal": {"RAM": ["acs:ram::1234567890123456:root"]},
			"Condition": {"StringEquals": {"sts:ExternalId": "example-id"}}
		}]
	}`, result)
}

func TestRevokeSTSTrustPolicyRole_PreservesOtherPrincipalsAndStatements(t *testing.T) {
	accountID := "acs:ram::5348956882036640:user/only-user"
	doc := `{
		"Version": "1",
		"Statement": [
			{
				"Action": "sts:AssumeRole",
				"Effect": "Allow",
				"Principal": {"RAM": ["acs:ram::5348956882036640:user/only-user"]}
			},
			{
				"Action": "sts:AssumeRole",
				"Effect": "Allow",
				"Principal": {
					"RAM": ["acs:ram::5348956882036640:user/only-user"],
					"Service": ["ecs.aliyuncs.com"]
				}
			},
			{
				"Action": "sts:AssumeRole",
				"Effect": "Deny",
				"Principal": {"RAM": ["acs:ram::5348956882036640:user/only-user"]}
			}
		]
	}`
	role := Role{AssumeRolePolicyDocument: bptr.FromStringNilAble(doc)}

	result, err := RevokeSTSTrustPolicyRole(role, accountID)

	require.NoError(t, err)
	assert.JSONEq(t, `{
		"Version": "1",
		"Statement": [
			{
				"Action": "sts:AssumeRole",
				"Effect": "Allow",
				"Principal": {"Service": ["ecs.aliyuncs.com"]}
			},
			{
				"Action": "sts:AssumeRole",
				"Effect": "Deny",
				"Principal": {"RAM": ["acs:ram::5348956882036640:user/only-user"]}
			}
		]
	}`, result)
}

func TestRevokeSTSTrustPolicyRole_LastPrincipalRequiresRoleARN(t *testing.T) {
	accountID := "acs:ram::5348956882036640:user/only-user"
	doc := makePolicyDoc([]string{accountID})
	role := Role{AssumeRolePolicyDocument: bptr.FromStringNilAble(doc)}

	_, err := RevokeSTSTrustPolicyRole(role, accountID)

	require.ErrorContains(t, err, "role ARN is required")
}

func TestRevokeSTSTrustPolicyRole_LastPrincipalUsesSTSAccountWhenRoleARNMissing(t *testing.T) {
	accountID := "acs:ram::5348956882036640:user/only-user"
	doc := makePolicyDoc([]string{accountID})
	role := Role{AssumeRolePolicyDocument: &doc}

	result, err := revokeSTSTrustPolicyRole(role, accountID, func() (string, error) {
		return "1234567890123456", nil
	})

	require.NoError(t, err)
	assert.JSONEq(t, makePolicyDoc([]string{"acs:ram::1234567890123456:root"}), result)
}

func TestRevokeSTSTrustPolicyRole_STSAccountLookupFailure(t *testing.T) {
	accountID := "acs:ram::5348956882036640:user/only-user"
	doc := makePolicyDoc([]string{accountID})
	role := Role{AssumeRolePolicyDocument: &doc}
	callerLookupError := errors.New("STS unavailable")

	result, err := revokeSTSTrustPolicyRole(role, accountID, func() (string, error) {
		return "", callerLookupError
	})

	require.ErrorIs(t, err, callerLookupError)
	assert.Empty(t, result)
}

func TestRevokeSTSTrustPolicyRole_EmptySTSAccount(t *testing.T) {
	accountID := "acs:ram::5348956882036640:user/only-user"
	doc := makePolicyDoc([]string{accountID})
	emptyARN := ""
	role := Role{Arn: &emptyARN, AssumeRolePolicyDocument: &doc}

	result, err := revokeSTSTrustPolicyRole(role, accountID, func() (string, error) {
		return "", nil
	})

	require.ErrorContains(t, err, "invalid RAM role owner account")
	assert.Empty(t, result)
}

func TestRevokeSTSTrustPolicyRole_CannotRevokeOnlyRoot(t *testing.T) {
	accountID := "acs:ram::1234567890123456:root"
	doc := makePolicyDoc([]string{accountID})
	role := Role{
		Arn:                      bptr.FromStringNilAble("acs:ram::1234567890123456:role/test-role"),
		AssumeRolePolicyDocument: bptr.FromStringNilAble(doc),
	}

	_, err := RevokeSTSTrustPolicyRole(role, accountID)

	require.ErrorContains(t, err, "cannot revoke the sole role-account root principal")
}

func TestRevokeSTSTrustPolicyRole_NilPolicyDocument(t *testing.T) {
	role := Role{AssumeRolePolicyDocument: nil}

	_, err := RevokeSTSTrustPolicyRole(role, "acs:ram::5348956882036640:user/test")

	assert.Error(t, err)
}

func TestRevokeSTSTrustPolicyRole_InvalidPolicyJSON(t *testing.T) {
	role := Role{AssumeRolePolicyDocument: bptr.FromStringNilAble("not-json")}

	_, err := RevokeSTSTrustPolicyRole(role, "acs:ram::5348956882036640:user/test")

	assert.Error(t, err)
}

// ── Version and Action preserved ─────────────────────────────────────────────

func TestGrantSTSTrustPolicyRole_PreservesVersionAndAction(t *testing.T) {
	doc := makePolicyDoc([]string{})
	role := Role{AssumeRolePolicyDocument: bptr.FromStringNilAble(doc)}

	result, err := GrantSTSTrustPolicyRole(role, "acs:ram::5348956882036640:user/test-bot-user-rba1")

	require.NoError(t, err)
	policy := parsePolicy(t, result)
	assert.Equal(t, "1", policy.Version)
	assert.Equal(t, "sts:AssumeRole", policy.Statement[0].Action)
	assert.Equal(t, "Allow", policy.Statement[0].Effect)
}
