// SPDX-License-Identifier: AGPL-3.0-only

package approval

import "crypto/elliptic"

func ecdsaP256() elliptic.Curve { return elliptic.P256() }
