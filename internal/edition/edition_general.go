//go:build !router

package edition

var baseProfile = Profile{
	Name:                  "general",
	DisplayName:           "General Linux Edition",
	DefaultMemLimitBytes:  0,
	DefaultGOGC:           0,
	DefaultFilesystems:    standardFilesystems,
	DeduplicateOpenWrtFS:  false,
	PreferPersistentSysID: false,
}
