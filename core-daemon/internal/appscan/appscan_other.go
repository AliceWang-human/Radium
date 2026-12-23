//go:build !windows && !darwin

package appscan

import "github.com/hacrubin/hacbox/core-daemon/internal/model"

func ScanInstalledAppPaths(dataDir string) ([]model.InstalledAppInfo, error) {
	return []model.InstalledAppInfo{}, nil
}

func ScanInstalledApps(dataDir string) ([]model.InstalledAppInfo, error) {
	return []model.InstalledAppInfo{}, nil
}

func ListRunningProcesses(dataDir string) ([]model.RunningProcessInfo, error) {
	return []model.RunningProcessInfo{}, nil
}
