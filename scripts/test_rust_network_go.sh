#!/usr/bin/env bash
# Sonoma, offline. Exercise mock drivers and authenticated local transports only.
set -euo pipefail
[[ "$(uname -s)/$(uname -m)" == Darwin/arm64 && "$(sw_vers -productVersion)" == 14.* && "$EUID" != 0 ]] || exit 1
cd "$(dirname "$0")/../core-daemon"
export GOENV=off GOFLAGS='' GOPROXY=off GOTOOLCHAIN=local GOWORK=off CGO_ENABLED=0
unset HTTP_PROXY HTTPS_PROXY ALL_PROXY http_proxy https_proxy all_proxy GOOS GOARCH
export GOMODCACHE="$(go env GOMODCACHE)"
scratch="$(mktemp -d /private/tmp/barium-network-tests.XXXXXXXX)"
trap 'rm -rf -- "$scratch"' EXIT
export HOME="$scratch/home" CFFIXED_USER_HOME="$scratch/home" TMPDIR="$scratch/tmp"
mkdir "$HOME" "$TMPDIR"
# Reuse a caller-provided temporary build cache. Never modify a user's default cache.
case "${GOCACHE:-}" in
  /private/tmp/*) ;;
  *) export GOCACHE="$scratch/build-cache" ;;
esac
cat > "$scratch/fence" <<'FENCE'
#!/bin/sh
set -eu
# Only the RPC fixture needs anonymous TCP listeners. All other tests use
# mock drivers, anonymous socket pairs and pipes, with no network allowance.
loopback=''
if [ "${BARIUM_RPC_FIXTURE:-}" = 1 ]; then
  loopback='(allow network-bind network-inbound (local ip "localhost:*"))
    (allow network-outbound (remote tcp "localhost:*"))
    (deny network-outbound (remote tcp "localhost:7890") (remote tcp "localhost:17890")
      (remote tcp "localhost:17891") (remote tcp "localhost:2080"))'
fi
exec /usr/bin/sandbox-exec -D ROOT="$TMPDIR" -D HOME="$HOME" -p '(version 1)
(allow default)
(deny file-read* (subpath "/Users") (subpath "/Applications") (subpath "/Volumes")
  (subpath "/Library/PrivilegedHelperTools") (subpath "/Library/Keychains"))
(deny file-write* (require-not (require-any (subpath (param "ROOT")) (subpath (param "HOME")) (literal "/dev/null"))))
(deny process-exec (literal "/usr/bin/osascript") (literal "/usr/sbin/networksetup")
  (literal "/usr/sbin/scutil") (literal "/sbin/route") (literal "/sbin/ifconfig"))
(deny network*)'"$loopback" "$@"
FENCE
chmod 700 "$scratch/fence"
export BARIUM_RPC_FIXTURE=0
network=mac_release,mac_rust_network
helper="$network,mac_network_helper"
core="$network,with_gvisor,with_quic,with_wireguard,with_utls,with_clash_api,with_openvpn,with_openconnect,with_tailscale"
check() {
  local flags="$1" repeats="$2" cases="$3"
  shift 3
  echo "=== $flags x$repeats $cases ==="
  local -a runner=(go)
  if [[ "$flags" == "$core" ]]; then
    runner=(go run -mod=readonly ../scripts/with_clash_names.go go)
    flags="$flags,barium_patched_tun,barium_patched_quic"
  fi
  HACBOX_TARGET_OS=darwin "${runner[@]}" test -mod=readonly -trimpath -timeout=120s -exec "$scratch/fence" -count="$repeats" -tags "$flags" \
    -run "^($cases)$" -v "$@" | tee "$scratch/results"
  # go test treats a misspelled -run with no matching tests as success.
  local case_name count
  for case_name in ${cases//|/ }; do
    count="$(awk -v name="$case_name" '/^--- PASS:/ && $3 == name {n++} END {print n+0}' "$scratch/results")"
    [[ "$count" == "$repeats" ]] || { echo "$case_name ran $count times, expected $repeats" >&2; exit 1; }
  done
}
for identity in mac_release "$network"; do
  expected=TestMacReleaseIdentity
  if [[ "$identity" == "$network" ]]; then expected=TestMacRustNetworkIdentity; fi
  check "$identity" 1 "$expected|TestMacTunResolverLifecycle|TestMacServiceInstallBoundary|TestMacServiceRevokeBoundary" \
    ./internal/macnet ./internal/mactun ./internal/elevate
  check "$identity" 1 'TestMacReleasePreferencesLifecycle|TestMacPreserveManualExceptionsOnly|TestMacJournalOwnerAcrossRestart|TestMacJournalPublishFailure|TestMacJournalRejectsUnsafeReplacement' ./internal/sysproxy
done
check "$core" 1 TestMacRustNetworkProfileBoundary ./cmd/hacbox-core
check "$helper" 1 'TestMacGrantInstall|TestMacGrantRefusesForeignOrIncompleteInstall|TestMacRevokeJob|TestMacServiceImmediateSwitch|TestMacServiceCloseAcknowledgesReleasedLease' ./cmd/boreal-network
check "$helper" 100 'TestMacServiceCrashRecovery|TestMacServiceProtectExternalProxy|TestMacServiceExclusiveLease|TestMacServiceTunnel' ./cmd/boreal-network
check "$network" 100 'TestMacReleaseControlledLifecycle|TestMacProtectLaterExternalEdits|TestMacRestoreExactlyAcrossPortSwitch|TestMacCrashAndLiveOwnerRecovery|TestMacResumePartialRestoreAfterApplyFailure' ./internal/sysproxy
check "$network" 100 'TestMacTunnelDisconnect|TestMacProxyObservedDisconnect' ./internal/macnet
export BARIUM_RPC_FIXTURE=1
check "$core" 1 'TestReviewBatchDeadline|TestReviewMacBackupOfflineDependency|TestReviewBindingsAreAtomic|TestReviewExitCompensation|TestReviewOfflineRules|TestReviewRulesSerialized|TestReviewSubscriptionErrors|TestReviewRemotePreconditions|TestReviewPartialRuleUpdate|TestReviewQuotaPresence|TestReviewProbeOwnershipAndCleanup|TestReviewDefaultUndo|TestReviewLocalOwnership' ./internal/rpc ./internal/store ./internal/cloudsync ./internal/engine ./internal/parser
check "$core" 1 'TestPolicyTemplateLateBindPreservesGroupsAndRules|TestPolicyTemplateCommitPreservesIndependentWrites|TestRoutingProfileSwitchToMissingRuleSetKeepsLiveCoreRunning|TestRPCTailscaleSubfieldDiffAndRollbackPreserveConcurrentLogout|TestProbeCompileFailureClearsStaleLatencyAndClassifiesError|TestRuleSetManagerCustomSrsAndJson|TestSubscriptionCommitKeepsLiveMeasurements|TestSubscriptionCommitDoesNotCopyStatsToReplacement|TestResetDefaultRulesRejectsEmptyProfileAndPreservesOtherSources|TestFullSubRefreshPreservesManualQuickRules|TestRoutingProfilesLifecycleAndEffectiveResolution' ./internal/rpc ./internal/engine ./internal/store
check "$core" 100 'TestBackgroundHandoff|TestBackgroundShutdownOwnership|TestMacReleaseSwitchGuards|TestMacRevokeInvalidatesQueuedStartAndPreservesRules' ./internal/rpc
check "$core" 1 'TestMacReleaseProxyTransaction|TestMacReleaseFailedActivationAndCleanup|TestMacStopPreemptsWakeEvenWhenRestoreDeferred|TestMacStopWinsDelayedStart|TestMacPerAppEditWithoutTakeover|TestMacRevokeOnlyWhenIdle' ./internal/rpc
# Simulate notifications and recovery clocks without suspending the machine.
check "$core" 1 'TestMacRustDesktopPowerRPC|TestCancelledWakeDoesNotDropNextGenuineResumeWithinDebounce|TestDiagnosticLogRecordsAllRawPowerNotificationSources' ./internal/rpc
check "$core" 1 'TestPowerResumeGateDebouncesAndAllowsFreshSuspend|TestShouldTreatAsSleepGap|TestConsecutiveSuspendResumeAndDuplicateNotifications|TestDelayedPendingRecoveryAfterWakeTimeout|TestPendingCancelledByManualStopReloadOrModeSwitch|TestPendingAndInflightRecoveryCancelledByFreshSuspend|TestWakeAcceptedWhileStoppedDoesNotClaimLaterManualStart|TestDuplicateWakeDuringDelayedWorkerBackoffRespectsBudget|TestClockGapDuringActiveOrPendingRecoveryRespectsBudget|TestBridgeAutoRecoveryExhaustedShowsFailedState' ./internal/rpc
go vet -mod=readonly -tags "$helper" ./cmd/boreal-network
HACBOX_TARGET_OS=darwin go run -mod=readonly ../scripts/with_clash_names.go go vet -mod=readonly -tags "$core,barium_patched_quic,barium_patched_tun" ./cmd/hacbox-core ./internal/macidentity ./internal/macnet ./internal/mactun ./internal/elevate ./internal/sysproxy ./internal/rpc
echo 'PASS network Go sandbox, repeated recovery checks and vet'
