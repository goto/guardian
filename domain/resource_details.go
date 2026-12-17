package domain

import "maps"

// PatchResourceDetails applies the explicit keys in patch. Objects merge
// recursively. Arrays, scalar values and null replace the value at a key.
func PatchResourceDetails(existing, patch map[string]interface{}) map[string]interface{} {
	if len(patch) == 0 {
		return existing
	}
	result := make(map[string]interface{}, len(existing)+len(patch))
	maps.Copy(result, existing)
	for key, value := range patch {
		oldObject, oldIsObject := existing[key].(map[string]interface{})
		patchObject, patchIsObject := value.(map[string]interface{})
		if oldIsObject && patchIsObject {
			result[key] = PatchResourceDetails(oldObject, patchObject)
		} else {
			result[key] = value
		}
	}
	return result
}
