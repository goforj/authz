// Package devices owns the stable keys used by device handlers and role editors.
package devices

import "github.com/goforj/authz"

// Resource names the device actions accepted by the editor.
const Resource authz.Resource = "devices"

// Read allows viewing a device.
const Read authz.Permission = authz.Permission(Resource) + ".read"

// Rename allows changing a device name.
const Rename authz.Permission = authz.Permission(Resource) + ".rename"
