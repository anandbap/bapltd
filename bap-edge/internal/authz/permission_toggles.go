package authz

// PermissionTierOverrides is installed by the command layer from the verified, cached control-plane
// bundle. Only its "cmd.<program>": "deny" entries, the command deny list, are read.
var PermissionTierOverrides func() map[string]string
