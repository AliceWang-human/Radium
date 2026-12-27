#!/usr/bin/env bash
# Offline regression for the Mac core and renderer. Never launch an installed app.
set -euo pipefail
[[ "$(uname -s)" == Darwin && "$EUID" != 0 ]] || exit 1
cd "$(dirname "$0")/.."
export GOTOOLCHAIN=local GOPROXY=off CGO_ENABLED=0
export GOMODCACHE="$(go env GOMODCACHE)" GOCACHE="$(go env GOCACHE)"
scratch="$(mktemp -d /private/tmp/barium-offline-tests.XXXXXXXX)"
trap 'rm -rf -- "$scratch"' EXIT
export HOME="$scratch/home" TMPDIR="$scratch/tmp" CFFIXED_USER_HOME="$scratch/home"
mkdir -p "$HOME" "$TMPDIR"
# The checkout may be under /Users, which is deliberately unreadable in fence.
export BARIUM_TEST_RULESETS="$TMPDIR/bundled-rulesets"
mkdir "$BARIUM_TEST_RULESETS"
cp app/src/main/assets/rulesets/*.srs "$BARIUM_TEST_RULESETS/"
unset HTTP_PROXY HTTPS_PROXY ALL_PROXY http_proxy https_proxy all_proxy
cat > "$scratch/fence" <<'FENCE'
#!/bin/sh
set -eu
exec /usr/bin/sandbox-exec -D ROOT="$TMPDIR" -D HOME="$HOME" -p '(version 1)
(allow default)
(deny file-read* (subpath "/Users") (subpath "/Applications") (subpath "/Volumes"))
(deny file-write* (require-not (require-any (subpath (param "ROOT")) (subpath (param "HOME")) (literal "/dev/null"))))
(deny network*)
(allow network-bind network-inbound (local ip "localhost:*"))
(allow network-outbound (remote tcp "localhost:*"))
(deny network-outbound (remote tcp "localhost:17891") (remote tcp "localhost:17890") (remote tcp "localhost:2080") (remote tcp "localhost:10808"))
' "$@"
FENCE
chmod 700 "$scratch/fence"
tags=with_gvisor,with_quic,with_wireguard,with_utls,with_clash_api,with_openvpn,with_openconnect,with_tailscale
cases='^Test(Mac.*|UrlTestResultEventDoesNotLeakAddressOrNodeName|PerAppScopeInRuntimeBuilders|StoreSaveProfileAndRuleRollbackOnWriteFailure|StoreChainRemapDoesNotMutateHeldSnapshotOrRollbackCopy|EnvelopeEncryptDecryptAndCrossPlatformMerge|WebDAVRoundTrip|LegacyNullSnapshotProjectsTargetModeList|MergeSettingsClearsExplicitEmptyPerAppListsAndProjectsMode|ImportBackupMixedPortConflictPreservesControllerSecret|LabDefaultAndImportedDeviceSettings|EffectiveSysProxyBypassIsolatesActiveProfile|SystemProxyToggleRollsBackOnDriverFailure|CombinedPerAppModeAndListUpdateSurvivesCloudSync|RefreshSkipsCoreReloadWhenEffectiveConfigUnchanged|RefreshPreservesExistingNodesWhenProxyProviderReturns503|RefreshDiscardsStaleResponseWhenGroupEditedMidFlight|PolicySelectionBackgroundRefresh|RefreshRetainsNodeTraffic|SubscriptionTrafficWaitsForCommit|InvalidOnlyRefreshRejectedAndPreservesWorkingNodes|YAMLRefreshZeroValidNodesPreservesExisting|ProviderEmptyNodesRefreshPreservesExisting|PartialProviderFailurePreservesScopedGroupAndOldNodes)$'
cases="$cases|"'^Test(SubscriptionPreview.*|SubscriptionRefreshAll.*|SubscriptionRefreshProviderRetry|ScopedProviderMemberIdentityNoKeywordOrGroupHijack|BackgroundHandoff.*|BackgroundShutdownOwnership|DegradedController.*|WireGuard.*|AmneziaWireGuardImport|SingBoxRoute.*|ImportedSingBoxRulesMatchOriginalConditions|RefreshPreservesSingBoxRuleScope|ProcessRulesNeverBecomeGlobalDNSPolicy|InvertedRules.*|SingBox1146DesktopConfigsAndPerAppRules|TailscaleSingBoxEngineValidation)$'
cases="$cases|"'^Test(FindProcess|SniffTrigger|DnsTimeout|DoHFallbackBatchIsolation|Campus|CustomDns|IPv6Probe|ProbeIPv6|IPv4OnlyAdaptedDNS|StopWith|StopTimeout|CallWithTimeout|CloseBox|DrainTraffic|TrafficTracker|EngineStopIdempotent|RPCCleanup)'
cases="$cases|"'^(TestPolicyTemplateLateBindPreservesGroupsAndRules|TestPolicyTemplateCommitPreservesIndependentWrites|TestRoutingProfileSwitchToMissingRuleSetKeepsLiveCoreRunning|TestRPCTailscaleSubfieldDiffAndRollbackPreserveConcurrentLogout|TestProbeCompileFailureClearsStaleLatencyAndClassifiesError|TestRuleSetManagerCustomSrsAndJson|TestSubscriptionCommitKeepsLiveMeasurements|TestSubscriptionCommitDoesNotCopyStatsToReplacement|TestResetDefaultRulesRejectsEmptyProfileAndPreservesOtherSources|TestFullSubRefreshPreservesManualQuickRules|TestRoutingProfilesLifecycleAndEffectiveResolution|TestReview.*)$'
cases="$cases|"'^Test(SeparateTrafficResetPreservesPendingProfileTraffic|BatchUrlTest.*|ProviderAccountRenumberingPreservesSelectedAccount|ScopedProvider.*|DeterministicProvider.*|ProviderFilter.*|ProviderDetour.*|ProviderPolicyGroup.*|ProviderResponse8MiBBoundaryRejectsOverflowWithoutTruncation|ClashCompatibilityAcrossImportModes|SSSharingAndProviderConversion|SubscriptionCompatibilityUserAgents|SubscriptionStreamPluginRoundTrips|SubscriptionShadowsocksExportAliases|Phase2ProtocolShareLinksAndRoundTrip)$'
cases="$cases|"'^Test(FastSelectionFailureMatrix|StreamRegistrationAndBatchCancellation|UploadReceiptSurvivesLostCommitAndRestart|ReceiptFailureDoesNotExposeLocalFailure|AdmissionAndExpiry|CancellationBoundaryAndRetention|RefreshStopsOnlyAtBoundary)$'
# Stage sources and rule fixtures inside the sandbox. The installed application
# and the user's home (including a checkout under /Users) remain inaccessible.
mkdir -p "$scratch/src"
cp -R core-shared core-daemon app "$scratch/src/"
mkdir -p "$scratch/src/scripts"
cp -R scripts/with_clash_names.go scripts/with_clash_names_test.go scripts/adapters scripts/macos "$scratch/src/scripts/"
(
  cd "$scratch/src/core-shared"
  echo "=== shared subscription rules and controller ==="
  go test -mod=readonly -trimpath -timeout=90s -exec "$scratch/fence" -count=3 -shuffle=on -tags "$tags" -v ./subscription ./dnsaddress ./internal/conntrack ./internal/session ./topology
  go test -mod=readonly -trimpath -timeout=90s -exec "$scratch/fence" -count=3 -shuffle=on -tags "$tags" -v \
    -run '^Test(NaiveHTTP2InterfaceUpdatedReleasesOldTCPConn|XHTTPHTTP2ResetReleasesOldTCPConn|(Masque|Juicity)ResetCancelsOpenAndCloseIsFinal)$' ./naiveoutbound ./xhttp ./masqueoutbound ./juicityoutbound
  go test -mod=readonly -trimpath -timeout=90s -exec "$scratch/fence" -count=3 -shuffle=on -tags "$tags" -v \
    -run '^Test(SuppressedController|DoHFallback|NodeBootstrap|BuildDoHDestination|DoHTransport|WaitForEndpoint)' ./controller ./runtime
  go vet -mod=readonly -tags "$tags" ./subscription ./controller ./topology ./override ./runtime ./dnsaddress ./internal/conntrack ./internal/session ./internal/quicutil ./naiveoutbound ./xhttp ./trusttunneloutbound ./masqueoutbound ./juicityoutbound
)
(
  cd "$scratch/src/core-daemon"
  packages=(./internal/operation ./internal/parser ./internal/keychain ./internal/rpc ./internal/sysproxy ./internal/model ./internal/config ./internal/appbundle ./internal/engine ./internal/elevate ./internal/store ./internal/cloudsync ./cmd/hacbox-core)
  go test -mod=readonly -trimpath -exec "$scratch/fence" ../scripts/with_clash_names.go ../scripts/with_clash_names_test.go
  echo "=== minimal helper ==="
  go test -mod=readonly -trimpath -timeout=60s -exec "$scratch/fence" -count=3 -shuffle=on -v \
    -tags mac_release,mac_network_helper ./cmd/boreal-network
  go vet -mod=readonly -tags mac_release,mac_network_helper ./cmd/boreal-network
  # Test the same private Darwin dependency tree used by the app builder.
  # The dispatcher fixture uses a local socketpair in place of an actual utun.
  echo "=== macOS packaged TUN and rule-set lifecycles ==="
  HACBOX_TARGET_OS=darwin go run ../scripts/with_clash_names.go go test \
    -mod=readonly -trimpath -timeout=90s -exec "$scratch/fence" -count=3 -shuffle=on -v \
    -tags "$tags,mac_release,barium_patched_tun,barium_patched_quic" \
    -run '^TestMac(TunDispatcher|RuleSetWatcher|QUICSendPolicy|Snapshot|TCP|Hysteria2HalfClose)' github.com/sagernet/sing-box/common/process github.com/sagernet/sing-box/route ./internal/engine ./cmd/hacbox-core
  for edition in release lab; do
    echo "=== $edition ==="
    tests=("${packages[@]}")
    flags="$tags"
    if [[ "$edition" == release ]]; then flags="$tags,mac_release"; tests+=(./internal/macnet ./internal/mactun ./cmd/boreal-network ./cmd/boreal-network-setup); fi
    go test -mod=readonly -trimpath -timeout=120s -exec "$scratch/fence" -count=3 -shuffle=on -tags "$flags" -v \
      -skip 'MacOffline|MacReleasePrivateGeneration' -run "$cases" "${tests[@]}"
    go vet -mod=readonly -tags "$flags" "${tests[@]}"
    echo "=== $edition vet passed ==="
  done
)
(
  cd desktop
  for run in 1 2 3; do
    echo "=== desktop $run ==="
    npm --offline run typecheck
    node scripts/test-background.cjs
    node --test --test-reporter=tap scripts/test-{review-105,maintenance,config-inputs,review,subscription-ui,barium-update,mac-update-ui,release-notes,mac-disclaimer,mac-window-security,core-client,lightweight,lightweight-main,mac-lab,mac-backup,mac-local-port,mac-helper-ui,mac-sidebar,mac-per-app,mac-guide,mac-locales,mac-visibility,sysproxy,updater,local-tools}.cjs ../scripts/test_update_feed.mjs ../scripts/test-radium-release.mjs ../scripts/test-rpc-contract.mjs
  done
)
