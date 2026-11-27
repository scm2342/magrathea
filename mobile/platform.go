// Package mobile is the Go core of the Android app (plan 28, ADR-0039): Nebula with the TUN file descriptor of the
// VpnService, the control loop of the agent, and the answers of the overlay zone, in the process of the app.
// gomobile binds it into an .aar; the API uses only the types of gomobile (string, []byte, int, bool, error, and
// interfaces with them). Complex values are JSON.
package mobile

// Platform is the part of the app in Kotlin.
type Platform interface {
	// NewSigningKey makes a P-256 key with the alias in the Android Keystore (it replaces a key with the alias)
	// and returns the public key as an uncompressed point (65 bytes).
	NewSigningKey(alias string) ([]byte, error)
	// Sign signs msg with the key of the alias: SHA256withECDSA, the signature in ASN.1 DER.
	Sign(alias string, msg []byte) ([]byte, error)
	// DeleteKey removes the key of the alias (no error when it does not exist).
	DeleteKey(alias string) error
	// Seal encrypts with the AES key of the app in the Keystore (GCM; the result has the IV); Open decrypts.
	Seal(plain []byte) ([]byte, error)
	Open(sealed []byte) ([]byte, error)
	// Log writes to logcat. priority: 3 debug, 4 info, 5 warning, 6 error.
	Log(priority int, msg string)
	// Changed tells the app that the configuration of the VPN changed (VPNConfig): the app makes a new TUN and
	// calls Core.Restart with its file descriptor.
	Changed()
}

// The logcat priorities (android.util.Log).
const (
	PriorityDebug = 3
	PriorityInfo  = 4
	PriorityWarn  = 5
	PriorityError = 6
)
