//go:build !darwin || !mac_release

package model

// Default to the isolated binary. No runtime setting changes build identity.
const (
	macBuild       = MacLab
	MacProductName = "Barium Lab"
	// Stable on-disk identity, also bound to encrypted state and managed blocks.
	MacDataName      = "Boreal Lab"
	MacSupportFolder = ".boreal-lab"
	MacSyncPrefix    = "boreal-lab-"
	macDefaultPort   = 17890
	macSyncFile      = "boreal-lab-sync-v1.json"
)

func macDrivers() MacDrivers { return MacDrivers{} }
