//go:build router || fallbackca

package edition

import _ "golang.org/x/crypto/x509roots/fallback"

const embeddedFallbackCA = true
