//go:build router

package edition

import "slices"

var baseProfile = Profile{
	Name:                  "router",
	DisplayName:           "OpenWrt/Padavan Router Edition",
	DefaultMemLimitBytes:  8 * 1024 * 1024,
	DefaultGOGC:           50,
	DefaultFilesystems:    append(slices.Clone(standardFilesystems), "overlay", "jffs2", "ubifs", "squashfs"),
	DeduplicateOpenWrtFS:  true,
	PreferPersistentSysID: true,
}
