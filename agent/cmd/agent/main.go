// Command security-agent is the SentinelEDR endpoint agent. It loads config,
// starts collectors under a crash-recovering supervisor, applies local
// responses (firewall blocking) and (from P1.2) ships events to the center
// over mTLS with an offline buffer.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/sentineledr/agent/internal/collector"
	"github.com/sentineledr/agent/internal/collector/cmsdbaudit"
	"github.com/sentineledr/agent/internal/collector/eyoucms"
	"github.com/sentineledr/agent/internal/collector/fim"
	"github.com/sentineledr/agent/internal/collector/honeypot"
	"github.com/sentineledr/agent/internal/collector/network"
	"github.com/sentineledr/agent/internal/collector/persist"
	"github.com/sentineledr/agent/internal/collector/pkginventory"
	"github.com/sentineledr/agent/internal/collector/privesc"
	"github.com/sentineledr/agent/internal/collector/process"
	"github.com/sentineledr/agent/internal/collector/siteguard"
	sshcollector "github.com/sentineledr/agent/internal/collector/ssh"
	"github.com/sentineledr/agent/internal/collector/sshkeys"
	"github.com/sentineledr/agent/internal/collector/vulnscan"
	"github.com/sentineledr/agent/internal/collector/weblog"
	"github.com/sentineledr/agent/internal/collector/wordpress"
	"github.com/sentineledr/agent/internal/command"
	"github.com/sentineledr/agent/internal/configupdate"
	"github.com/sentineledr/agent/internal/core/buffer"
	"github.com/sentineledr/agent/internal/core/config"
	"github.com/sentineledr/agent/internal/core/logging"
	"github.com/sentineledr/agent/internal/core/shipper"
	"github.com/sentineledr/agent/internal/core/supervisor"
	"github.com/sentineledr/agent/internal/core/transport"
	"github.com/sentineledr/agent/internal/detect/correlate"
	"github.com/sentineledr/agent/internal/detect/webshell"
	"github.com/sentineledr/agent/internal/model"
	"github.com/sentineledr/agent/internal/response"
	"github.com/sentineledr/agent/internal/response/firewall"
	"github.com/sentineledr/agent/internal/response/hostaction"
	"github.com/sentineledr/agent/internal/response/hostcontrol"
	"github.com/sentineledr/agent/internal/toolupgrade"
	"github.com/sentineledr/agent/internal/upgrade"
	"github.com/sentineledr/agent/internal/util/sdnotify"
)

var version = "dev"

func main() {
	cfgPath := flag.String("config", "/opt/security-agent/configs/agent.yaml", "path to config file")
	showVersion := flag.Bool("version", false, "print version and exit")
	maintenanceCapability := flag.Bool("maintenance-cli-capability", false, "print fixed maintenance capability and exit")
	flag.Parse()
	if *maintenanceCapability {
		if len(os.Args) != 2 || os.Args[1] != "-maintenance-cli-capability" {
			os.Exit(2)
		}
		fmt.Println(toolupgrade.DaemonCapabilityV1)
		return
	}
	if *showVersion {
		fmt.Println("security-agent", version)
		return
	}

	cfg, err := config.Load(*cfgPath)
	if err != nil {
		slog.Error("load config", "err", err)
		os.Exit(1)
	}
	log, err := logging.Setup(logging.Config(cfg.Agent.Log))
	if err != nil {
		slog.Error("setup logging", "err", err)
		os.Exit(1)
	}
	log.Info("security-agent starting", "version", version)
	hostCoordinator, retentionMaintainer, closeHostResponse, err := buildHostResponseCoordinator(cfg)
	if err != nil {
		log.Error("host response executor unavailable")
		os.Exit(1)
	}
	defer closeHostResponse()

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	var retentionLoopDone <-chan struct{}
	if retentionMaintainer != nil {
		done := make(chan struct{})
		retentionLoopDone = done
		interval := time.Duration(cfg.HostResponse.RetentionScanIntervalSeconds) * time.Second
		go func() {
			defer close(done)
			retentionMaintenanceLoop(ctx, retentionMaintainer, interval, log)
		}()
	}

	resp := buildResponder(cfg, log)
	corr := buildCorrelator(cfg, log)
	ship, hb := buildShipper(cfg, log)
	pipe, drain := newPipeline(ctx, log, resp, corr, ship)
	if ship != nil {
		go ship.Run(ctx)
	}
	var hostResponseLoopDone <-chan struct{}
	// Liveness heartbeat runs alongside shipping so an idle host (quiet
	// collectors) still reports online. It also drives the M2.6 command channel:
	// the center's block/unblock instructions ride the heartbeat response and are
	// executed locally via the responder. It stops on ctx cancel — before the
	// shipper's Shutdown closes the shared transport below.
	if hb != nil {
		// The executor drives the same audited firewall path as autonomous
		// blocking. When auto-block is disabled (resp == nil) it is left nil, so
		// any command the center still sends is acked as "executor disabled"
		// rather than panicking on a nil manager.
		var exec *command.Executor
		if resp != nil {
			exec = command.New(resp, log)
		}
		interval := time.Duration(cfg.Center.HeartbeatIntervalSeconds) * time.Second
		if controlHB, ok := hb.(controlTransport); ok {
			upgrader := &upgrade.Executor{Manager: upgrade.Manager{
				Root:          "/opt/security-agent/update",
				BinaryPath:    "/opt/security-agent/bin/security-agent",
				PublicKeyPath: "/opt/security-agent/certs/release-signing.pub",
				Version:       version,
			}, Fetcher: controlHB}
			configurer := &configupdate.Executor{Manager: configupdate.Manager{
				Root:          "/opt/security-agent/config-update",
				ConfigPath:    *cfgPath,
				PublicKeyPath: "/opt/security-agent/certs/config-signing.pub",
			}, Fetcher: controlHB}
			maintenanceUpgrader := &toolupgrade.Executor{Manager: toolupgrade.Manager{
				Root:          "/opt/security-agent/tool-update/quarantinekeyctl",
				ToolPath:      "/opt/security-agent/bin/security-agent-quarantinekeyctl",
				PublicKeyPath: "/opt/security-agent/certs/release-signing.pub",
				Version:       version,
			}, Fetcher: controlHB, Checker: toolupgrade.CLIHealthChecker{}}
			if hostCoordinator != nil {
				hostHB, supported := hb.(hostResponseControlTransport)
				if !supported {
					logFixedLevel(log, slog.LevelError, "host response transport unavailable")
					stop()
				} else {
					done := make(chan struct{})
					hostResponseLoopDone = done
					go func() {
						defer close(done)
						heartbeatHostResponseControlLoop(ctx, hostHB, exec, upgrader, configurer, maintenanceUpgrader,
							hostCoordinator, interval, log, stop)
					}()
				}
			} else {
				go heartbeatControlLoop(ctx, controlHB, exec, upgrader, configurer, maintenanceUpgrader,
					interval, log, stop)
			}
		} else {
			go heartbeatLoop(ctx, hb, exec, interval, log)
		}
	}

	sup := supervisor.New(log)
	registerCollectors(sup, cfg, pipe, log)

	// Auto-unblock expired firewall entries on a slow ticker. First adopt any
	// blocks that survived a restart (present in the kernel chain but absent from
	// the fresh in-memory lease table) so their TTL resumes — otherwise a
	// temporary, possibly false-positive block installed before the restart would
	// never be swept and would persist indefinitely.
	if resp != nil && cfg.Response.BlockTTLSeconds > 0 {
		resp.Reconcile(ctx)
		go sweepLoop(ctx, resp, pipe.emitter(sourceResponseSweep))
	}

	// Hot config reload (P1: log; live re-subscription arrives with transport).
	go runConfigWatcher(ctx, *cfgPath, log, func(*config.Config) {
		log.Info("configuration reloaded; affected collectors apply on next restart")
	})

	// systemd readiness + watchdog keep-alive.
	if callNotifier(sdnotify.Ready) {
		logFixed(log, "sd_notify READY failed")
	}
	go watchdogLoop(ctx, log, sdnotify.Watchdog, 10*time.Second)

	log.Info("supervisor running")
	sup.Run(ctx) // blocks until ctx cancelled and all modules stop
	// A file action is synchronous and may have crossed its durable copied
	// boundary. Do not close the pinned executor or shared transport underneath
	// that action during shutdown; wait until it fixes a terminal ledger fact.
	if hostResponseLoopDone != nil {
		<-hostResponseLoopDone
	}
	if retentionLoopDone != nil {
		<-retentionLoopDone
	}

	drain() // wait for the consumer to move in-flight events into the buffer
	if ship != nil {
		ship.Shutdown() // final flush to the center, then close buffer + transport
	}
	log.Info("security-agent stopped")
}

func runConfigWatcher(ctx context.Context, path string, log *slog.Logger, onChange func(*config.Config)) {
	runConfigWatcherLoop(ctx, log, func(ctx context.Context) error {
		return config.Watch(ctx, path, log, onChange)
	}, 30*time.Second)
}

func runConfigWatcherLoop(ctx context.Context, log *slog.Logger, watch func(context.Context) error, retryDelay time.Duration) {
	if retryDelay <= 0 {
		retryDelay = 30 * time.Second
	}
	for ctx.Err() == nil {
		if callConfigWatcher(ctx, watch) && ctx.Err() == nil {
			logFixed(log, "configuration watcher stopped; will retry")
		}
		timer := time.NewTimer(retryDelay)
		select {
		case <-ctx.Done():
			if !timer.Stop() {
				<-timer.C
			}
			return
		case <-timer.C:
		}
	}
}

func callConfigWatcher(ctx context.Context, watch func(context.Context) error) (failed bool) {
	failed = true
	defer func() {
		if recover() != nil {
			failed = true
		}
	}()
	err := watch(ctx)
	return err != nil || ctx.Err() == nil
}

// heartbeater reports agent liveness to the center and exchanges command-channel
// traffic (satisfied by *transport.Client). Declared here as the narrow surface
// main drives so the heartbeat loop depends on nothing but the one method. acks
// echo the outcomes of previously delivered commands; the return is the center's
// newly-pending commands for this agent.
type heartbeater interface {
	Heartbeat(ctx context.Context, acks []transport.CommandAck) ([]transport.Command, error)
}

type controlTransport interface {
	heartbeater
	upgrade.Fetcher
	configupdate.Fetcher
	toolupgrade.Fetcher
	HeartbeatControls(ctx context.Context, acks []transport.CommandAck, upgradeAcks []transport.UpgradeAck,
		configAcks []transport.ConfigAck) ([]transport.Command, *transport.UpgradeCommand, *transport.ConfigCommand, error)
	HeartbeatAllControls(ctx context.Context, acks []transport.CommandAck, upgradeAcks []transport.UpgradeAck,
		configAcks []transport.ConfigAck, maintenanceAcks []transport.MaintenanceUpgradeAck,
		hostResponseAcks []transport.HostResponseAck) ([]transport.Command, *transport.UpgradeCommand,
		*transport.ConfigCommand, *transport.HostResponseCommand, *transport.MaintenanceUpgradeCommand, error)
}

type hostResponseControlTransport interface {
	controlTransport
	HeartbeatHostResponseControls(ctx context.Context, acks []transport.CommandAck, upgradeAcks []transport.UpgradeAck,
		configAcks []transport.ConfigAck, hostResponseAcks []transport.HostResponseAck) ([]transport.Command,
		*transport.UpgradeCommand, *transport.ConfigCommand, *transport.HostResponseCommand, error)
}

type retentionSweeper interface {
	Sweep() hostaction.RetentionSweepResult
}

func buildHostResponseCoordinator(cfg *config.Config) (
	*hostcontrol.Coordinator, *hostaction.RetentionMaintainer, func(), error,
) {
	if cfg == nil || !cfg.HostResponse.FileQuarantineEnabled && !cfg.HostResponse.FileRestoreEnabled &&
		!cfg.HostResponse.ProcessTerminationEnabled && !cfg.HostResponse.QuarantineRetentionEnabled {
		return nil, nil, func() {}, nil
	}
	var fileExecutor *hostaction.FileExecutor
	var processExecutor *hostaction.ProcessExecutor
	var retentionMaintainer *hostaction.RetentionMaintainer
	closeAll := func() {
		if processExecutor != nil {
			_ = processExecutor.Close()
		}
		if fileExecutor != nil {
			_ = fileExecutor.Close()
		}
	}
	fail := func() (*hostcontrol.Coordinator, *hostaction.RetentionMaintainer, func(), error) {
		closeAll()
		return nil, nil, func() {}, hostaction.ErrExecutorUnavailable
	}
	if cfg.HostResponse.FileQuarantineEnabled || cfg.HostResponse.FileRestoreEnabled ||
		cfg.HostResponse.QuarantineRetentionEnabled {
		key, err := hostaction.LoadPrivateMasterKey(cfg.HostResponse.MasterKeyFile)
		if err != nil {
			return fail()
		}
		defer func() {
			for i := range key {
				key[i] = 0
			}
		}()
		var previousKey []byte
		if cfg.HostResponse.PreviousMasterKeyFile != "" {
			previousKey, err = hostaction.LoadPrivateMasterKey(cfg.HostResponse.PreviousMasterKeyFile)
			if err != nil {
				return fail()
			}
			defer func() {
				for i := range previousKey {
					previousKey[i] = 0
				}
			}()
		}
		roots := make(map[string]string, len(cfg.HostResponse.AllowedRoots))
		allowed := make(map[string]struct{}, len(cfg.HostResponse.AllowedRoots))
		for _, root := range cfg.HostResponse.AllowedRoots {
			rootID := fim.ResponseRootID(root)
			if rootID == "" {
				return fail()
			}
			if _, exists := roots[rootID]; exists {
				return fail()
			}
			roots[rootID] = root
			allowed[rootID] = struct{}{}
		}
		fileExecutor, err = hostaction.OpenFileExecutor(hostaction.FileExecutorConfig{
			Policy: hostaction.Policy{
				FileQuarantineEnabled: cfg.HostResponse.FileQuarantineEnabled,
				FileRestoreEnabled:    cfg.HostResponse.FileRestoreEnabled,
				MaxFileBytes:          int64(cfg.HostResponse.MaxFileSizeMB) << 20,
				AllowedRootIDs:        allowed,
			},
			Roots: roots, VaultDir: cfg.HostResponse.VaultDir, MasterKey: key,
			PreviousMasterKey: previousKey,
			EvidenceHoldIDs:   append([]string(nil), cfg.HostResponse.RetentionEvidenceHoldIDs...),
		})
		if err != nil {
			return fail()
		}
		if cfg.HostResponse.QuarantineRetentionEnabled {
			retentionMaintainer, err = hostaction.OpenRetentionMaintainer(fileExecutor,
				hostaction.RetentionMaintenanceConfig{
					Policy: hostaction.QuarantineRetentionPolicy{
						Enabled:          true,
						RetentionSeconds: int64(cfg.HostResponse.QuarantineRetentionDays) * 24 * 60 * 60,
					},
					EvidenceHoldIDs: append([]string(nil), cfg.HostResponse.RetentionEvidenceHoldIDs...),
					BatchSize:       cfg.HostResponse.RetentionBatchSize,
				})
			if err != nil {
				return fail()
			}
		}
	}
	if cfg.HostResponse.ProcessTerminationEnabled {
		var err error
		processExecutor, err = hostaction.OpenProcessExecutor(hostaction.ProcessExecutorConfig{
			Policy: hostaction.Policy{
				ProcessTerminationEnabled:   true,
				AllowRootProcessTermination: cfg.HostResponse.AllowRootProcessTermination,
				AllowKillEscalation:         cfg.HostResponse.AllowProcessKillEscalation,
				AgentPID:                    os.Getpid(),
			},
			ProcRoot: cfg.HostResponse.ProcessProcRoot, CgroupRoot: cfg.HostResponse.ProcessCgroupRoot,
			StateDir:          cfg.HostResponse.ProcessStateDir,
			GracePeriod:       time.Duration(cfg.HostResponse.ProcessGraceSeconds) * time.Second,
			AllowedCgroups:    append([]string(nil), cfg.HostResponse.AllowedProcessCgroups...),
			ProtectedCgroups:  append([]string(nil), cfg.HostResponse.ProtectedProcessCgroups...),
			RequireDescendant: false,
		})
		if err != nil {
			return fail()
		}
	}
	var coordinator *hostcontrol.Coordinator
	if cfg.HostResponse.FileQuarantineEnabled || cfg.HostResponse.FileRestoreEnabled ||
		cfg.HostResponse.ProcessTerminationEnabled {
		coordinator = hostcontrol.New(fileExecutor, processExecutor)
	}
	return coordinator, retentionMaintainer, closeAll, nil
}

// Keep the agent-side command budget synchronized with the Center heartbeat
// contract. The receiver independently enforces it because a successful mTLS
// response is still an untrusted runtime value.
const maxCommandsPerHeartbeat = 32

// Bound slow local response actions independently of collector event volume.
// The durable event path must remain available even if firewall commands stall.
const maxConcurrentResponses = 16

// buildShipper wires the durable offline buffer and the mTLS transport into a
// shipper, returning the shipper plus a heartbeater over the same transport, or
// (nil, nil) when no center endpoint is configured (standalone mode: local
// detection + response only). A transport init failure (e.g. the center CA was
// not provisioned) degrades to standalone rather than aborting startup, so the
// agent keeps protecting the host even if shipping is broken. The shipper owns
// the transport (it Closes it at Shutdown); the returned heartbeater borrows it
// for the heartbeat loop, which stops before Shutdown runs.
func buildShipper(cfg *config.Config, log *slog.Logger) (*shipper.Shipper, heartbeater) {
	if cfg.Center.Endpoint == "" {
		log.Info("no center endpoint configured; running standalone (no event shipping)")
		return nil, nil
	}
	host, _ := os.Hostname()
	tr, err := transport.New(transport.Config{
		Endpoint:    cfg.Center.Endpoint,
		EnrollToken: cfg.Center.EnrollToken,
		CAPath:      cfg.Center.TLS.CA,
		CertPath:    cfg.Center.TLS.Cert,
		KeyPath:     cfg.Center.TLS.Key,
		Hostname:    host,
		Version:     version,
	}, log)
	if err != nil {
		log.Error("transport init failed; running standalone", "err", err)
		return nil, nil
	}
	buf, err := buffer.Open(buffer.Options{
		Path:       cfg.Center.BufferPath,
		MaxEntries: cfg.Center.BufferMaxEntries,
	})
	if err != nil {
		log.Error("offline buffer open failed; running standalone", "err", err)
		_ = tr.Close()
		return nil, nil
	}
	log.Info("event shipping enabled", "batch", cfg.Center.BatchSize,
		"heartbeat_s", cfg.Center.HeartbeatIntervalSeconds)
	ship := shipper.New(buf, tr, log, shipper.Config{
		BatchSize: cfg.Center.BatchSize,
		Interval:  time.Duration(cfg.Center.FlushIntervalSeconds) * time.Second,
	})
	return ship, tr
}

// heartbeatLoop beats immediately (so an idle agent appears online without
// waiting a full interval), then on every tick until ctx is cancelled. A failed
// beat is logged, never fatal: the transport enrolls lazily and the next tick
// retries, so a center outage merely delays the online status.
//
// It also carries the M2.6 command channel: each beat sends the acks accumulated
// from the previous beat's commands and receives any new pending commands. New
// commands are executed via exec (idempotent host-side), and their acks are held
// to be echoed on the following beat. If a beat fails after commands were already
// executed, the pending acks are retained and retried next tick — safe because
// both execution and center-side ack consumption are idempotent.
func heartbeatLoop(ctx context.Context, hb heartbeater, exec *command.Executor, interval time.Duration, log *slog.Logger) {
	var pending []transport.CommandAck // acks awaiting delivery on the next beat
	beat := func() {
		cmds, failed := callHeartbeat(ctx, hb, pending)
		if failed {
			if ctx.Err() == nil {
				logFixedLevel(log, slog.LevelWarn, "heartbeat failed; will retry next tick")
			}
			return // keep pending acks; retry echoing them on the next tick
		}
		pending = nil // center accepted our acks; retire them
		if len(cmds) == 0 {
			return
		}
		acks := exec.Run(ctx, toCommands(cmds))
		pending = toCommandAcks(acks)
	}
	beat()
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			beat()
		}
	}
}

func heartbeatControlLoop(ctx context.Context, hb controlTransport, exec *command.Executor, upgrader *upgrade.Executor,
	configurer *configupdate.Executor, maintenanceUpgrader *toolupgrade.Executor,
	interval time.Duration, log *slog.Logger, restart func()) {
	var commandAcks []transport.CommandAck
	var upgradeAcks []transport.UpgradeAck
	var configAcks []transport.ConfigAck
	var maintenanceAcks []transport.MaintenanceUpgradeAck
	restartAfterAck := false
	beat := func() bool {
		commands, updateCommand, configCommand, maintenanceCommand, failed := callHeartbeatControls(
			ctx, hb, commandAcks, upgradeAcks, configAcks, maintenanceAcks)
		if failed {
			if ctx.Err() == nil {
				logFixedLevel(log, slog.LevelWarn, "heartbeat failed; will retry next tick")
			}
			return false
		}
		commandAcks = nil
		upgradeAcks = nil
		configAcks = nil
		maintenanceAcks = nil
		if restartAfterAck {
			restartAfterAck = false
			if restart != nil {
				restart()
			}
			return true
		}
		if len(commands) > 0 {
			commandAcks = toCommandAcks(exec.Run(ctx, toCommands(commands)))
		}
		if updateCommand != nil {
			ack := upgrader.Run(ctx, upgrade.Command{JobID: updateCommand.JobID,
				ClaimEpoch: updateCommand.ClaimEpoch, Release: upgrade.Release{
					ID: updateCommand.ReleaseID, Version: updateCommand.TargetVersion,
					Architecture: updateCommand.Architecture, SHA256: updateCommand.SHA256,
					Size: updateCommand.Size, Signature: updateCommand.Signature,
				}})
			if ack.Report {
				upgradeAcks = []transport.UpgradeAck{{JobID: ack.JobID, ClaimEpoch: ack.ClaimEpoch,
					SHA256: ack.SHA256, Status: ack.Status}}
				restartAfterAck = ack.Restart
			}
		}
		if configCommand != nil {
			ack := configurer.Run(ctx, configupdate.Command{JobID: configCommand.JobID,
				ClaimEpoch: configCommand.ClaimEpoch, Bundle: configupdate.Bundle{
					ID: configCommand.ConfigID, Revision: configCommand.Revision, SHA256: configCommand.SHA256,
					Size: configCommand.Size, Signature: configCommand.Signature,
				}})
			if ack.Report {
				configAcks = []transport.ConfigAck{{JobID: ack.JobID, ClaimEpoch: ack.ClaimEpoch,
					SHA256: ack.SHA256, Status: ack.Status}}
				restartAfterAck = ack.Restart
			}
		}
		if maintenanceCommand != nil {
			ack := maintenanceUpgrader.Run(ctx, toolupgrade.Command{JobID: maintenanceCommand.JobID,
				Release: toolupgrade.Release{ID: maintenanceCommand.ReleaseID,
					Version: maintenanceCommand.TargetVersion, Tool: toolupgrade.ToolQuarantineKeyctl,
					Architecture: maintenanceCommand.Architecture, SHA256: maintenanceCommand.SHA256,
					Size: maintenanceCommand.Size, Signature: maintenanceCommand.Signature}})
			maintenanceAcks = []transport.MaintenanceUpgradeAck{{JobID: ack.JobID, Status: ack.Status}}
		}
		return false
	}
	if beat() {
		return
	}
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			if beat() {
				return
			}
		}
	}
}

func heartbeatHostResponseControlLoop(ctx context.Context, hb hostResponseControlTransport, exec *command.Executor,
	upgrader *upgrade.Executor, configurer *configupdate.Executor, maintenanceUpgrader *toolupgrade.Executor,
	coordinator *hostcontrol.Coordinator,
	interval time.Duration, log *slog.Logger, restart func()) {
	var commandAcks []transport.CommandAck
	var upgradeAcks []transport.UpgradeAck
	var configAcks []transport.ConfigAck
	var maintenanceAcks []transport.MaintenanceUpgradeAck
	restartAfterAck := false
	beat := func() bool {
		commands, updateCommand, configCommand, hostCommand, maintenanceCommand, failed := callHeartbeatHostResponseControls(
			ctx, hb, commandAcks, upgradeAcks, configAcks, maintenanceAcks, coordinator.PendingAcks())
		if failed {
			if ctx.Err() == nil {
				logFixedLevel(log, slog.LevelWarn, "heartbeat failed; will retry next tick")
			}
			return false
		}
		if !coordinator.AcceptSuccess(hostCommand) {
			logFixedLevel(log, slog.LevelWarn, "host response redelivery mismatch; will retry next tick")
			return false
		}
		commandAcks = nil
		upgradeAcks = nil
		configAcks = nil
		maintenanceAcks = nil
		if restartAfterAck {
			restartAfterAck = false
			if restart != nil {
				restart()
			}
			return true
		}
		if len(commands) > 0 {
			commandAcks = toCommandAcks(exec.Run(ctx, toCommands(commands)))
		}
		if updateCommand != nil {
			ack := upgrader.Run(ctx, upgrade.Command{JobID: updateCommand.JobID,
				ClaimEpoch: updateCommand.ClaimEpoch, Release: upgrade.Release{
					ID: updateCommand.ReleaseID, Version: updateCommand.TargetVersion,
					Architecture: updateCommand.Architecture, SHA256: updateCommand.SHA256,
					Size: updateCommand.Size, Signature: updateCommand.Signature,
				}})
			if ack.Report {
				upgradeAcks = []transport.UpgradeAck{{JobID: ack.JobID, ClaimEpoch: ack.ClaimEpoch,
					SHA256: ack.SHA256, Status: ack.Status}}
				restartAfterAck = ack.Restart
			}
		}
		if configCommand != nil {
			ack := configurer.Run(ctx, configupdate.Command{JobID: configCommand.JobID,
				ClaimEpoch: configCommand.ClaimEpoch, Bundle: configupdate.Bundle{
					ID: configCommand.ConfigID, Revision: configCommand.Revision, SHA256: configCommand.SHA256,
					Size: configCommand.Size, Signature: configCommand.Signature,
				}})
			if ack.Report {
				configAcks = []transport.ConfigAck{{JobID: ack.JobID, ClaimEpoch: ack.ClaimEpoch,
					SHA256: ack.SHA256, Status: ack.Status}}
				restartAfterAck = ack.Restart
			}
		}
		if maintenanceCommand != nil {
			ack := maintenanceUpgrader.Run(ctx, toolupgrade.Command{JobID: maintenanceCommand.JobID,
				Release: toolupgrade.Release{ID: maintenanceCommand.ReleaseID,
					Version: maintenanceCommand.TargetVersion, Tool: toolupgrade.ToolQuarantineKeyctl,
					Architecture: maintenanceCommand.Architecture, SHA256: maintenanceCommand.SHA256,
					Size: maintenanceCommand.Size, Signature: maintenanceCommand.Signature}})
			maintenanceAcks = []transport.MaintenanceUpgradeAck{{JobID: ack.JobID, Status: ack.Status}}
		}
		return false
	}
	if beat() {
		return
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if beat() {
				return
			}
		}
	}
}

func callHeartbeatHostResponseControls(ctx context.Context, hb hostResponseControlTransport,
	acks []transport.CommandAck, upgradeAcks []transport.UpgradeAck, configAcks []transport.ConfigAck,
	maintenanceAcks []transport.MaintenanceUpgradeAck,
	hostAcks []transport.HostResponseAck) (commands []transport.Command, updateCommand *transport.UpgradeCommand,
	configCommand *transport.ConfigCommand, hostCommand *transport.HostResponseCommand,
	maintenanceCommand *transport.MaintenanceUpgradeCommand, failed bool) {
	failed = true
	defer func() {
		if recover() != nil {
			commands = nil
			updateCommand = nil
			configCommand = nil
			hostCommand = nil
			maintenanceCommand = nil
			failed = true
		}
	}()
	commands, updateCommand, configCommand, hostCommand, maintenanceCommand, err := hb.HeartbeatAllControls(
		ctx, acks, upgradeAcks, configAcks, maintenanceAcks, hostAcks)
	if err != nil || len(commands) > maxCommandsPerHeartbeat || len(hostAcks) > 1 ||
		(updateCommand != nil && !validCommandID(updateCommand.JobID)) ||
		(configCommand != nil && !validCommandID(configCommand.JobID)) ||
		boolCount(updateCommand != nil, configCommand != nil, maintenanceCommand != nil) > 1 ||
		(hostCommand != nil && (!transport.ValidHostResponseCommand(*hostCommand) || len(commands) != 0 ||
			updateCommand != nil || configCommand != nil || maintenanceCommand != nil)) ||
		(maintenanceCommand != nil && (len(commands) != 0 || !transport.ValidMaintenanceUpgradeCommand(*maintenanceCommand))) {
		return nil, nil, nil, nil, nil, true
	}
	seen := make(map[string]struct{}, len(commands))
	for _, item := range commands {
		if !validCommandID(item.ID) {
			return nil, nil, nil, nil, nil, true
		}
		identity := strings.ToLower(item.ID)
		if _, exists := seen[identity]; exists {
			return nil, nil, nil, nil, nil, true
		}
		seen[identity] = struct{}{}
	}
	return commands, updateCommand, configCommand, hostCommand, maintenanceCommand, false
}

func callHeartbeatControls(ctx context.Context, hb controlTransport, acks []transport.CommandAck,
	upgradeAcks []transport.UpgradeAck, configAcks []transport.ConfigAck,
	maintenanceAcks []transport.MaintenanceUpgradeAck) (commands []transport.Command,
	updateCommand *transport.UpgradeCommand, configCommand *transport.ConfigCommand,
	maintenanceCommand *transport.MaintenanceUpgradeCommand, failed bool) {
	failed = true
	defer func() {
		if recover() != nil {
			commands = nil
			updateCommand = nil
			configCommand = nil
			maintenanceCommand = nil
			failed = true
		}
	}()
	commands, updateCommand, configCommand, _, maintenanceCommand, err := hb.HeartbeatAllControls(
		ctx, acks, upgradeAcks, configAcks, maintenanceAcks, nil)
	if err != nil || len(commands) > maxCommandsPerHeartbeat || (updateCommand != nil && !validCommandID(updateCommand.JobID)) ||
		(configCommand != nil && !validCommandID(configCommand.JobID)) ||
		boolCount(updateCommand != nil, configCommand != nil, maintenanceCommand != nil) > 1 ||
		(maintenanceCommand != nil && (len(commands) != 0 || !transport.ValidMaintenanceUpgradeCommand(*maintenanceCommand))) {
		return nil, nil, nil, nil, true
	}
	seen := make(map[string]struct{}, len(commands))
	for _, command := range commands {
		if !validCommandID(command.ID) {
			return nil, nil, nil, nil, true
		}
		identity := strings.ToLower(command.ID)
		if _, exists := seen[identity]; exists {
			return nil, nil, nil, nil, true
		}
		seen[identity] = struct{}{}
	}
	return commands, updateCommand, configCommand, maintenanceCommand, false
}

func boolCount(values ...bool) int {
	count := 0
	for _, value := range values {
		if value {
			count++
		}
	}
	return count
}

// callHeartbeat isolates the transport boundary in the heartbeat goroutine.
// Neither ordinary errors nor panic values are exposed to the caller or logs;
// the loop retains pending acks and retries them on its next tick.
func callHeartbeat(ctx context.Context, hb heartbeater, pending []transport.CommandAck) (cmds []transport.Command, failed bool) {
	failed = true
	defer func() {
		if recover() != nil {
			cmds = nil
			failed = true
		}
	}()

	var err error
	cmds, err = hb.Heartbeat(ctx, pending)
	if err != nil || len(cmds) > maxCommandsPerHeartbeat {
		return nil, true
	}
	seen := make(map[string]struct{}, len(cmds))
	for _, cmd := range cmds {
		if !validCommandID(cmd.ID) {
			return nil, true
		}
		// Hexadecimal case is not part of UUID identity. A command must not
		// bypass per-beat deduplication through a case alias and execute twice.
		identity := strings.ToLower(cmd.ID)
		if _, exists := seen[identity]; exists {
			return nil, true
		}
		seen[identity] = struct{}{}
	}
	return cmds, false
}

func validCommandID(value string) bool {
	if len(value) != 36 || value[8] != '-' || value[13] != '-' || value[18] != '-' || value[23] != '-' {
		return false
	}
	for i, c := range []byte(value) {
		if i == 8 || i == 13 || i == 18 || i == 23 {
			continue
		}
		switch {
		case c >= '0' && c <= '9', c >= 'a' && c <= 'f', c >= 'A' && c <= 'F':
		default:
			return false
		}
	}
	return true
}

// toCommands translates wire commands (transport package) into the executor's
// own Command type, keeping the executor decoupled from the transport layer.
func toCommands(in []transport.Command) []command.Command {
	out := make([]command.Command, len(in))
	for i, c := range in {
		out[i] = command.Command{
			ID:     c.ID,
			Action: c.Action,
			IP:     c.IP,
			Reason: c.Reason,
			TTLSec: c.TTLSec,
		}
	}
	return out
}

// toCommandAcks translates executor acks back into wire acks for the next beat.
// Returns nil for an empty batch so an ack-free heartbeat omits the field.
func toCommandAcks(in []command.Ack) []transport.CommandAck {
	if len(in) == 0 {
		return nil
	}
	out := make([]transport.CommandAck, len(in))
	for i, a := range in {
		out[i] = transport.CommandAck{ID: a.ID, Status: a.Status, Detail: a.Detail}
	}
	return out
}

// buildResponder wires the firewall backend + response manager from config, or
// returns nil when auto-block is disabled.
func buildResponder(cfg *config.Config, log *slog.Logger) *response.Manager {
	if !cfg.Response.AutoBlock {
		log.Info("auto-block disabled")
		return nil
	}
	backend, err := firewall.New(cfg.Response.BlockMethod, nil)
	if err != nil {
		log.Error("firewall backend init failed; auto-block disabled", "err", err)
		return nil
	}
	m := response.NewManager(response.Config{
		Enabled:   true,
		Whitelist: cfg.Response.Whitelist,
		TTL:       time.Duration(cfg.Response.BlockTTLSeconds) * time.Second,
		MaxActive: cfg.Response.MaxActiveBlocks,
	}, backend, log)
	log.Info("auto-block enabled", "method", backend.Name(),
		"ttl_seconds", cfg.Response.BlockTTLSeconds,
		"max_active_blocks", cfg.Response.MaxActiveBlocks,
		"whitelist_entries", len(cfg.Response.Whitelist))
	return m
}

// buildCorrelator wires the post-login high-risk-command correlator (M1.4) from
// config, or returns nil when it is disabled. It observes the unified event
// stream (see newPipeline) rather than the host, so it needs no supervisor slot.
func buildCorrelator(cfg *config.Config, log *slog.Logger) *correlate.Manager {
	if !cfg.Detect.Correlate.Enabled {
		log.Info("correlation disabled")
		return nil
	}
	c := correlate.New(correlate.Config{
		Window:   time.Duration(cfg.Detect.Correlate.WindowSeconds) * time.Second,
		MinScore: cfg.Detect.Correlate.MinScore,
		Block:    cfg.Detect.Correlate.Block,
	}, log)
	log.Info("correlation enabled",
		"window_seconds", cfg.Detect.Correlate.WindowSeconds,
		"min_score", cfg.Detect.Correlate.MinScore, "block", cfg.Detect.Correlate.Block)
	return c
}

type eventCorrelator interface {
	Observe(model.Event, collector.Emit)
}

type eventResponder interface {
	Handle(context.Context, model.Event, func(model.Event))
}

// Event admission (D-30, docs/18). Every producer receives its own emitter
// bound to a compile-time source constant, never to a collector's Name (#33).
// The admission logic is staged so each stage can be rolled back to the
// previous one without touching wire, config or persisted state:
//
//   - Stage 1, acceptance receipt: an emitter returns nil only once the event
//     is queued, otherwise collector.ErrQueueFull or collector.ErrStopping, and
//     producers commit dedup keys, baselines and digests only after nil.
//     Rejections are counted per source and logged at a bounded rate with a
//     fixed message. Correlation output is handled inline by the consumer, so
//     it can never be rejected by the queue the consumer itself drains.
//   - Budget pre-check (D-46): before taking any slot, an event the offline
//     buffer's event budget would refuse (buffer.Admissible) is rejected with
//     collector.ErrEventTooLarge, so no producer commits state for an event
//     that would be discarded after acceptance. These rejections are counted
//     and logged separately from queue-full ones.
//   - Stage 2, per-source bounded backpressure (sourceSpecs policies). Revert
//     by setting every policy to emitNonBlocking.
//   - Stage 3, reserved lanes and a weblog quota (pipelineSSHReserve,
//     pipelineResponseReserve, pipelineWebLogQuota). Revert by setting both
//     reserves to 0 and the quota to pipelineSharedSlots.
//
// Lanes are never prioritised by severity: a weblog RCE signature is Critical
// and attacker-controlled, so severity would hand the flooder the front of the
// queue. Partitioning by producer is not something an attacker can choose.
const (
	// pipelineSharedSlots is the shared admission pool every source except the
	// reserved-lane holders draws from (the historical channel capacity).
	pipelineSharedSlots = 1024
	// pipelineSSHReserve is SSH's own lane, tried before the shared pool. SSH
	// never waits (its sliding window uses processing time, so backlog would
	// fabricate brute-force bursts and false block_ip), so without a reserve a
	// queue kept full by blocked senders would reject it almost always.
	pipelineSSHReserve = 64
	// pipelineResponseReserve is the lane for response.Handle audits, which run
	// on bounded response goroutines and must not wait (#32).
	pipelineResponseReserve = 32
	// pipelineWebLogQuota caps how much of the shared pool weblog may hold at
	// once, however many access-log tailers wait on it, so a request flood
	// cannot crowd periodic collectors out and their queueing delay stays
	// bounded by roughly this many events.
	pipelineWebLogQuota = 512
	// periodicEmitWait bounds how long a periodic collector or the TTL sweep
	// waits for space. It only has to outlast normal consumer stalls; expiring
	// means the consumer is stuck and the producer retries next round. Not yet
	// tuned against a measured consumer rate (docs/18 stage 1 item 4).
	periodicEmitWait = 30 * time.Second
	// rejectionLogInterval rate-limits the rejection-count log line.
	rejectionLogInterval = 30 * time.Second
)

// errInvalidDerivedEvent rejects a derived event of the wrong type.
var errInvalidDerivedEvent = errors.New("invalid derived event")

// eventSource names one producer of pipeline events.
type eventSource uint8

const (
	sourceSSH eventSource = iota
	sourceWebLog
	sourceFIM
	sourceHoneypot
	sourceProcess
	sourceNetwork
	sourcePrivesc
	sourceVulnscan
	sourcePersist
	sourceSSHKeys
	sourceEyouCMS
	sourceWordPress
	sourceSiteguard
	sourceCMSDBAudit
	sourcePkgInventory
	sourceResponseAudit // response.Handle audits
	sourceResponseSweep // response.Sweep TTL-unblock audits
	eventSourceCount
)

// sourceCorrelation labels the consumer's inline correlation output in the
// oversized-event accounting only. It is not an admission source: it has no
// spec, and emitter(sourceCorrelation) rejects everything.
const (
	sourceCorrelation     = eventSourceCount
	eventSourceLabelCount = eventSourceCount + 1
)

// sourceLabel is the fixed log name of an accounting label.
func sourceLabel(source eventSource) string {
	if source == sourceCorrelation {
		return "correlation"
	}
	return sourceSpecs[source].name
}

// emitPolicy is what an emitter does when its pool has no free slot.
type emitPolicy uint8

const (
	// emitNonBlocking rejects immediately with ErrQueueFull.
	emitNonBlocking emitPolicy = iota
	// emitBoundedWait waits up to periodicEmitWait, then rejects.
	emitBoundedWait
	// emitWaitUntilStop waits until a slot frees or the pipeline stops.
	emitWaitUntilStop
)

// eventLane identifies a reserved admission lane.
type eventLane uint8

const (
	laneNone eventLane = iota
	laneSSH
	laneResponse
)

type sourceSpec struct {
	name   string
	policy emitPolicy
	// reserve is tried (without waiting) before the shared pool.
	reserve eventLane
	// webLogQuota makes the source hold a weblog quota slot while it holds a
	// shared slot.
	webLogQuota bool
}

var sourceSpecs = [eventSourceCount]sourceSpec{
	sourceSSH:           {name: "ssh", policy: emitNonBlocking, reserve: laneSSH},
	sourceWebLog:        {name: "weblog", policy: emitWaitUntilStop, webLogQuota: true},
	sourceFIM:           {name: "fim", policy: emitBoundedWait},
	sourceHoneypot:      {name: "honeypot", policy: emitBoundedWait},
	sourceProcess:       {name: "process", policy: emitBoundedWait},
	sourceNetwork:       {name: "network", policy: emitBoundedWait},
	sourcePrivesc:       {name: "privesc", policy: emitBoundedWait},
	sourceVulnscan:      {name: "vulnscan", policy: emitBoundedWait},
	sourcePersist:       {name: "persist", policy: emitBoundedWait},
	sourceSSHKeys:       {name: "sshkeys", policy: emitBoundedWait},
	sourceEyouCMS:       {name: "eyoucms", policy: emitBoundedWait},
	sourceWordPress:     {name: "wordpress", policy: emitBoundedWait},
	sourceSiteguard:     {name: "siteguard", policy: emitBoundedWait},
	sourceCMSDBAudit:    {name: "cms_db_audit", policy: emitBoundedWait},
	sourcePkgInventory:  {name: "pkginventory", policy: emitBoundedWait},
	sourceResponseAudit: {name: "response_audit", policy: emitNonBlocking, reserve: laneResponse},
	sourceResponseSweep: {name: "response_sweep", policy: emitBoundedWait},
}

// slotGrant records which pool slots a queued event holds; the consumer
// releases exactly those once it has handled the event.
type slotGrant uint8

const (
	grantShared slotGrant = 1 << iota
	grantSSHReserve
	grantResponseReserve
	grantWebLogQuota
)

// eventBuffer is the durable sink the consumer enqueues into
// (*shipper.Shipper in production).
type eventBuffer interface {
	Enqueue(model.Event) (uint64, error)
}

// pipelineOptions holds the admission parameters. Production always uses
// defaultPipelineOptions; newTimer and onWait exist only as test seams (onWait
// stays nil in production and must never be assigned there).
type pipelineOptions struct {
	sharedSlots     int
	sshReserve      int
	responseReserve int
	webLogQuota     int
	wait            time.Duration
	newTimer        func(time.Duration) (<-chan time.Time, func() bool)
	onWait          func(eventSource)
}

func defaultPipelineOptions() pipelineOptions {
	return pipelineOptions{
		sharedSlots:     pipelineSharedSlots,
		sshReserve:      pipelineSSHReserve,
		responseReserve: pipelineResponseReserve,
		webLogQuota:     pipelineWebLogQuota,
		wait:            periodicEmitWait,
		newTimer: func(d time.Duration) (<-chan time.Time, func() bool) {
			t := time.NewTimer(d)
			return t.C, t.Stop
		},
	}
}

type queuedEvent struct {
	event model.Event
	grant slotGrant
}

// eventPipeline admits producer events, persists them to the offline buffer
// on a single consumer goroutine and fans them out to correlation and
// response. Slot pools are buffered channels used as semaphores: acquiring
// sends a token, the consumer releases by receiving one. Blocked senders are
// woken in FIFO order, so waiting producers take turns instead of one source
// monopolising freed slots. The event channel holds exactly as many items as
// all pools together, so a send after a successful acquire never blocks. It is
// never closed: the consumer stops on ctx.Done, so late emits from response
// goroutines can never send on a closed channel.
type eventPipeline struct {
	ctx context.Context
	log *slog.Logger

	events          chan queuedEvent
	shared          chan struct{}
	sshReserve      chan struct{}
	responseReserve chan struct{}
	webLogQuota     chan struct{}

	wait     time.Duration
	newTimer func(time.Duration) (<-chan time.Time, func() bool)
	onWait   func(eventSource)

	// rejected counts ErrQueueFull rejections per source; unlogged holds the
	// part not yet reported by the rate-limited log line.
	rejected  [eventSourceCount]atomic.Uint64
	unlogged  [eventSourceCount]atomic.Uint64
	lastLogNs atomic.Int64
	// oversized, oversizedUnlogged and lastOversizedLogNs are the same
	// accounting for ErrEventTooLarge rejections, kept apart so neither kind
	// delays or hides the other's report.
	oversized          [eventSourceLabelCount]atomic.Uint64
	oversizedUnlogged  [eventSourceLabelCount]atomic.Uint64
	lastOversizedLogNs atomic.Int64

	responses sync.WaitGroup
	done      chan struct{}
	consume   func(queuedEvent)
}

// newPipeline returns the event pipeline (whose emitter method hands each
// producer its source-bound Emit) and a drain function to run at shutdown.
// Each event is durably buffered (the buffer stamps the wire sequence used for
// center-side idempotency), logged, and — when a responder is present — routed
// to it for automated blocking. When ship is nil the agent runs standalone:
// events are logged and acted on locally but not shipped.
func newPipeline(ctx context.Context, log *slog.Logger, resp eventResponder, corr eventCorrelator, ship *shipper.Shipper) (*eventPipeline, func()) {
	var buf eventBuffer
	if ship != nil { // keep a nil *Shipper from becoming a non-nil interface
		buf = ship
	}
	p := newEventPipeline(ctx, log, resp, corr, buf, defaultPipelineOptions())
	return p, p.drain
}

func newEventPipeline(ctx context.Context, log *slog.Logger, resp eventResponder, corr eventCorrelator,
	buf eventBuffer, opts pipelineOptions) *eventPipeline {
	if log == nil {
		log = slog.Default()
	}
	if opts.sharedSlots <= 0 {
		opts.sharedSlots = pipelineSharedSlots
	}
	if opts.sshReserve < 0 {
		opts.sshReserve = 0
	}
	if opts.responseReserve < 0 {
		opts.responseReserve = 0
	}
	if opts.webLogQuota <= 0 || opts.webLogQuota > opts.sharedSlots {
		opts.webLogQuota = opts.sharedSlots
	}
	if opts.wait <= 0 {
		opts.wait = periodicEmitWait
	}
	if opts.newTimer == nil {
		opts.newTimer = defaultPipelineOptions().newTimer
	}
	p := &eventPipeline{
		ctx:             ctx,
		log:             log,
		events:          make(chan queuedEvent, opts.sharedSlots+opts.sshReserve+opts.responseReserve),
		shared:          make(chan struct{}, opts.sharedSlots),
		sshReserve:      make(chan struct{}, opts.sshReserve),
		responseReserve: make(chan struct{}, opts.responseReserve),
		webLogQuota:     make(chan struct{}, opts.webLogQuota),
		wait:            opts.wait,
		newTimer:        opts.newTimer,
		onWait:          opts.onWait,
		done:            make(chan struct{}),
	}

	var localSeq atomic.Uint64
	responseSlots := make(chan struct{}, maxConcurrentResponses)
	responseAudit := p.emitter(sourceResponseAudit)

	var process func(e model.Event, correlate bool)
	process = func(e model.Event, correlate bool) {
		// Buffer first so the wire sequence is durable and monotonic across
		// restarts; fall back to a local counter for logging if shipping is off
		// or the enqueue fails (response must still fire).
		if buf != nil {
			if seq, err := buf.Enqueue(e); err != nil {
				log.Error("offline buffer enqueue failed", "err", err, "type", e.Type)
				e.Seq = localSeq.Add(1)
			} else {
				e.Seq = seq
			}
		} else {
			e.Seq = localSeq.Add(1)
		}
		callSink(log, e)
		// Cross-signal correlation runs inline on this single consumer goroutine
		// (cheap, in-memory). A synthetic chain event is processed right here
		// rather than re-queued: the consumer cannot free a slot for its own
		// output, so a saturated queue would otherwise always reject it. Derived
		// events are not correlated again, which bounds the recursion to depth 1.
		if corr != nil && correlate {
			correlationEmit := func(derived model.Event) error {
				if derived.Type != model.EventCorrelation {
					logFixed(log, "event correlator returned invalid event")
					return errInvalidDerivedEvent
				}
				if derived.Timestamp.IsZero() {
					derived.Timestamp = time.Now()
				}
				// Same budget pre-check as admit: the correlator commits its
				// chain dedup only on nil, so an event the buffer would refuse
				// must be refused here rather than after "acceptance".
				if !buffer.Admissible(derived) {
					p.recordOversized(sourceCorrelation)
					return collector.ErrEventTooLarge
				}
				process(derived, false)
				return nil
			}
			if callCorrelator(corr, e, correlationEmit) {
				logFixed(log, "event correlator failed")
			}
		}
		if resp != nil && recommendsBlock(e) {
			select {
			case responseSlots <- struct{}{}:
				p.responses.Add(1)
				go func() {
					defer p.responses.Done()
					defer func() { <-responseSlots }()
					responseEmit := func(audit model.Event) {
						if audit.Type != model.EventResponse {
							logFixed(log, "event responder returned invalid event")
							return
						}
						// The firewall action already happened; a rejected audit is
						// counted by the pipeline and cannot be retried.
						_ = responseAudit(audit)
					}
					if callResponder(ctx, resp, e, responseEmit) {
						logFixed(log, "event responder failed")
					}
				}() // slow (shells out); don't block the loop
			default:
				logFixed(log, "event responder saturated")
			}
		}
	}
	p.consume = func(item queuedEvent) {
		defer p.release(item.grant)
		process(item.event, true)
	}

	go func() {
		defer close(p.done)
		for {
			select {
			case item := <-p.events:
				p.consume(item)
			case <-ctx.Done():
				p.drainQueued()
				return
			}
		}
	}()
	return p
}

// emitter returns the Emit bound to source. Sources are compile-time
// constants; an out-of-range value gets an emitter that rejects everything.
func (p *eventPipeline) emitter(source eventSource) collector.Emit {
	if source >= eventSourceCount {
		return func(model.Event) error { return collector.ErrQueueFull }
	}
	return func(e model.Event) error { return p.admit(source, e) }
}

// admit acquires a slot under source's policy and queues e. nil means the
// event is queued (not yet durable). An event outside the offline buffer's
// event budget is refused with collector.ErrEventTooLarge before any slot is
// taken or waited for: the consumer could only discard it after acceptance,
// and the producer would already have committed its dedup key or digest.
func (p *eventPipeline) admit(source eventSource, e model.Event) error {
	if e.Timestamp.IsZero() {
		e.Timestamp = time.Now()
	}
	if !buffer.Admissible(e) {
		p.recordOversized(source)
		return collector.ErrEventTooLarge
	}
	grant, err := p.acquire(source)
	if err != nil {
		if errors.Is(err, collector.ErrQueueFull) {
			p.recordRejection(source)
		}
		return err
	}
	select {
	case p.events <- queuedEvent{event: e, grant: grant}:
		return nil
	default:
		// Unreachable while the channel capacity equals the sum of all pools;
		// fail closed rather than block if that invariant is ever broken.
		p.release(grant)
		p.recordRejection(source)
		return collector.ErrQueueFull
	}
}

// acquire obtains the slots source needs: its reserved lane if one is free,
// otherwise a shared slot (preceded by a weblog quota slot for weblog).
func (p *eventPipeline) acquire(source eventSource) (slotGrant, error) {
	spec := sourceSpecs[source]
	switch spec.reserve {
	case laneSSH:
		if tryTake(p.sshReserve) {
			return grantSSHReserve, nil
		}
	case laneResponse:
		if tryTake(p.responseReserve) {
			return grantResponseReserve, nil
		}
	}
	var grant slotGrant
	if spec.webLogQuota {
		if err := p.take(p.webLogQuota, source, spec.policy); err != nil {
			return 0, err
		}
		grant |= grantWebLogQuota
	}
	if err := p.take(p.shared, source, spec.policy); err != nil {
		p.release(grant)
		return 0, err
	}
	return grant | grantShared, nil
}

// take acquires one token from pool under policy. A non-blocking attempt
// always comes first, so after cancellation a late response audit is still
// admitted while slots are free (drain persists it); once stopping, nothing
// waits.
func (p *eventPipeline) take(pool chan struct{}, source eventSource, policy emitPolicy) error {
	if tryTake(pool) {
		return nil
	}
	if p.ctx.Err() != nil {
		return collector.ErrStopping
	}
	if policy == emitNonBlocking {
		return collector.ErrQueueFull
	}
	var timeout <-chan time.Time // nil: wait until a slot frees or stop
	if policy == emitBoundedWait {
		ch, stop := p.newTimer(p.wait)
		defer stop()
		timeout = ch
	}
	if p.onWait != nil {
		p.onWait(source)
	}
	select {
	case pool <- struct{}{}:
		return nil
	case <-p.ctx.Done():
		return collector.ErrStopping
	case <-timeout:
		return collector.ErrQueueFull
	}
}

func tryTake(pool chan struct{}) bool {
	select {
	case pool <- struct{}{}:
		return true
	default:
		return false
	}
}

// release returns every slot in grant. It never blocks: each token was
// acquired by this event and is still held.
func (p *eventPipeline) release(grant slotGrant) {
	if grant&grantShared != 0 {
		<-p.shared
	}
	if grant&grantSSHReserve != 0 {
		<-p.sshReserve
	}
	if grant&grantResponseReserve != 0 {
		<-p.responseReserve
	}
	if grant&grantWebLogQuota != 0 {
		<-p.webLogQuota
	}
}

// recordRejection counts a queue-full rejection and, at most once per
// rejectionLogInterval, logs the per-source counts accumulated since the last
// report. The line carries fixed text, source names and integers only — never
// event content (the old per-event warning echoed the title and itself added
// disk pressure during floods).
func (p *eventPipeline) recordRejection(source eventSource) {
	p.rejected[source].Add(1)
	p.unlogged[source].Add(1)
	now := time.Now().UnixNano()
	last := p.lastLogNs.Load()
	if last != 0 && now-last < int64(rejectionLogInterval) {
		return
	}
	if !p.lastLogNs.CompareAndSwap(last, now) {
		return
	}
	for s := eventSource(0); s < eventSourceCount; s++ {
		if n := p.unlogged[s].Swap(0); n > 0 {
			logEventCounts(p.log, "event pipeline rejected events", sourceSpecs[s].name, n, p.rejected[s].Load())
		}
	}
}

// recordOversized counts an ErrEventTooLarge rejection and reports it like
// recordRejection, on its own rate limit. Like recordRejection it logs fixed
// text, the source name and integers only: never the event, whose size is
// exactly what made it unacceptable.
func (p *eventPipeline) recordOversized(source eventSource) {
	if source >= eventSourceLabelCount {
		return
	}
	p.oversized[source].Add(1)
	p.oversizedUnlogged[source].Add(1)
	now := time.Now().UnixNano()
	last := p.lastOversizedLogNs.Load()
	if last != 0 && now-last < int64(rejectionLogInterval) {
		return
	}
	if !p.lastOversizedLogNs.CompareAndSwap(last, now) {
		return
	}
	for s := eventSource(0); s < eventSourceLabelCount; s++ {
		if n := p.oversizedUnlogged[s].Swap(0); n > 0 {
			logEventCounts(p.log, "event pipeline rejected oversized events", sourceLabel(s), n, p.oversized[s].Load())
		}
	}
}

// logRejectionSummary reports the per-source rejection totals once at
// shutdown.
func (p *eventPipeline) logRejectionSummary() {
	for s := eventSource(0); s < eventSourceCount; s++ {
		if total := p.rejected[s].Load(); total > 0 {
			logEventCounts(p.log, "event pipeline rejection summary", sourceSpecs[s].name, p.unlogged[s].Swap(0), total)
		}
	}
	for s := eventSource(0); s < eventSourceLabelCount; s++ {
		if total := p.oversized[s].Load(); total > 0 {
			logEventCounts(p.log, "event pipeline oversized rejection summary", sourceLabel(s), p.oversizedUnlogged[s].Swap(0), total)
		}
	}
}

func logEventCounts(log *slog.Logger, message, source string, recent, total uint64) {
	if log == nil {
		return
	}
	defer func() { _ = recover() }()
	log.Warn(message, "source", source, "rejected", recent, "total", total)
}

// drainQueued handles events still queued, through the same path, so they are
// durably buffered (and shipped by the final flush) rather than only logged.
func (p *eventPipeline) drainQueued() {
	for {
		select {
		case item := <-p.events:
			p.consume(item)
		default:
			return
		}
	}
}

// drain runs at shutdown after every collector has stopped. A response action
// may finish after the consumer observed cancellation: wait for those actions,
// then synchronously persist their late audit events before Shipper.Shutdown
// performs the final flush and closes the durable buffer. EventResponse never
// dispatches another response action.
func (p *eventPipeline) drain() {
	<-p.done
	p.responses.Wait()
	p.drainQueued()
	p.logRejectionSummary()
}

func recommendsBlock(event model.Event) bool {
	if event.Type == model.EventResponse {
		return false
	}
	recommendation, ok := event.Data["recommend"].(string)
	return ok && recommendation == "block_ip"
}

func callSink(log *slog.Logger, event model.Event) {
	defer func() { _ = recover() }()
	sink(log, event)
}

func callCorrelator(corr eventCorrelator, event model.Event, emit collector.Emit) (failed bool) {
	failed = true
	defer func() {
		if recover() != nil {
			failed = true
		}
	}()
	corr.Observe(event, emit)
	return false
}

func callResponder(ctx context.Context, resp eventResponder, event model.Event, emit func(model.Event)) (failed bool) {
	failed = true
	defer func() {
		if recover() != nil {
			failed = true
		}
	}()
	resp.Handle(ctx, event, emit)
	return false
}

func logFixed(log *slog.Logger, message string) {
	logFixedLevel(log, slog.LevelError, message)
}

func logFixedLevel(log *slog.Logger, level slog.Level, message string) {
	if log == nil {
		return
	}
	defer func() { _ = recover() }()
	log.Log(context.Background(), level, message)
}

func sink(log *slog.Logger, e model.Event) {
	log.Info("event",
		"seq", e.Seq, "type", e.Type, "sev", e.Severity, "score", e.Score,
		"title", e.Title, "msg", e.Message, "trace", e.TraceKey, "entities", e.Entities)
}

// registerCollectors wires each enabled collector to the emitter of its own
// compile-time source, so admission policy never depends on Name().
func registerCollectors(sup *supervisor.Supervisor, cfg *config.Config, pipe *eventPipeline, log *slog.Logger) {
	if cfg.Collectors.SSH.Enabled {
		d := sshcollector.New(sshcollector.Config{
			AuthLog:     cfg.Collectors.SSH.AuthLog,
			Window:      time.Duration(cfg.Collectors.SSH.WindowSeconds) * time.Second,
			MaxFailures: cfg.Collectors.SSH.MaxFailures,
			Whitelist:   cfg.Collectors.SSH.Whitelist,
		}, log)
		register(sup, d, pipe.emitter(sourceSSH))
		log.Info("collector enabled", "name", d.Name(), "auth_log", cfg.Collectors.SSH.AuthLog)
	}

	if cfg.Collectors.FIM.Enabled {
		// Build the content webshell scanner only when enabled; a nil scanner leaves
		// FIM's integrity path untouched. The scanner's own byte cap mirrors the
		// read cap FIM applies before handing content over.
		var wsScanner *webshell.Scanner
		if cfg.Collectors.FIM.Webshell.Enabled {
			wsScanner = webshell.New(webshell.WithMaxBytes(int(cfg.Collectors.FIM.Webshell.MaxFileBytes)))
		}
		f := fim.New(fim.Config{
			Paths:            cfg.Collectors.FIM.Paths,
			Extensions:       cfg.Collectors.FIM.Extensions,
			ScanInterval:     time.Duration(cfg.Collectors.FIM.ScanIntervalSeconds) * time.Second,
			BaselinePath:     cfg.Collectors.FIM.BaselinePath,
			MaxFileSize:      int64(cfg.Collectors.FIM.MaxFileSizeMB) << 20,
			Realtime:         cfg.Collectors.FIM.RealtimeEnabled,
			MaxWatches:       cfg.Collectors.FIM.RealtimeMaxWatches,
			Webshell:         wsScanner,
			WebshellMaxBytes: cfg.Collectors.FIM.Webshell.MaxFileBytes,
		}, log)
		register(sup, f, pipe.emitter(sourceFIM))
		log.Info("collector enabled", "name", f.Name(),
			"paths", cfg.Collectors.FIM.Paths, "scan_interval_s", cfg.Collectors.FIM.ScanIntervalSeconds,
			"webshell", wsScanner != nil, "realtime", cfg.Collectors.FIM.RealtimeEnabled,
			"realtime_max_watches", cfg.Collectors.FIM.RealtimeMaxWatches)
	}

	if cfg.Collectors.WebLog.Enabled {
		w := weblog.New(weblog.Config{
			AccessLogs: cfg.Collectors.WebLog.AccessLogs,
			SiteByLog:  cfg.Collectors.WebLog.SiteByLog,
		}, log)
		register(sup, w, pipe.emitter(sourceWebLog))
		log.Info("collector enabled", "name", w.Name(), "access_logs", cfg.Collectors.WebLog.AccessLogs)
	}

	if cfg.Collectors.Process.Enabled {
		p := process.New(process.Config{
			ScanInterval:     time.Duration(cfg.Collectors.Process.ScanIntervalSeconds) * time.Second,
			RecordingEnabled: cfg.Collectors.Process.RecordingEnabled,
		}, log)
		register(sup, p, pipe.emitter(sourceProcess))
		log.Info("collector enabled", "name", p.Name(), "scan_interval_seconds", cfg.Collectors.Process.ScanIntervalSeconds,
			"metadata_recording", cfg.Collectors.Process.RecordingEnabled)
	}

	if cfg.Collectors.Network.Enabled {
		n := network.New(network.Config{
			ScanInterval: time.Duration(cfg.Collectors.Network.ScanIntervalSeconds) * time.Second,
		}, log)
		register(sup, n, pipe.emitter(sourceNetwork))
		log.Info("collector enabled", "name", n.Name(), "scan_interval_seconds", cfg.Collectors.Network.ScanIntervalSeconds)
	}

	if cfg.Collectors.Vulnscan.Enabled {
		v := vulnscan.New(vulnscan.Config{
			ScanInterval: time.Duration(cfg.Collectors.Vulnscan.ScanIntervalSeconds) * time.Second,
		}, log)
		register(sup, v, pipe.emitter(sourceVulnscan))
		log.Info("collector enabled", "name", v.Name(), "scan_interval_seconds", cfg.Collectors.Vulnscan.ScanIntervalSeconds)
	}

	if cfg.Collectors.PkgInventory.Enabled {
		pi := pkginventory.New(pkginventory.Config{
			ScanInterval: time.Duration(cfg.Collectors.PkgInventory.ScanIntervalSeconds) * time.Second,
			MaxPackages:  cfg.Collectors.PkgInventory.MaxPackages,
		}, log)
		register(sup, pi, pipe.emitter(sourcePkgInventory))
		log.Info("collector enabled", "name", pi.Name(),
			"scan_interval_seconds", cfg.Collectors.PkgInventory.ScanIntervalSeconds,
			"max_packages", cfg.Collectors.PkgInventory.MaxPackages)
	}

	if cfg.Collectors.Persist.Enabled {
		pc := persist.New(persist.Config{
			ScanInterval: time.Duration(cfg.Collectors.Persist.ScanIntervalSeconds) * time.Second,
		}, log)
		register(sup, pc, pipe.emitter(sourcePersist))
		log.Info("collector enabled", "name", pc.Name(), "scan_interval_seconds", cfg.Collectors.Persist.ScanIntervalSeconds)
	}

	if cfg.Collectors.WordPress.Enabled {
		checksumDir := ""
		if cfg.Collectors.WordPress.ChecksumEnabled {
			checksumDir = cfg.Collectors.WordPress.ChecksumManifestDir
		}
		wp := wordpress.New(wordpress.Config{
			ScanInterval:        time.Duration(cfg.Collectors.WordPress.ScanIntervalSeconds) * time.Second,
			Roots:               cfg.Collectors.WordPress.Roots,
			MaxSites:            cfg.Collectors.WordPress.MaxSites,
			ChecksumManifestDir: checksumDir,
		}, log)
		register(sup, wp, pipe.emitter(sourceWordPress))
		log.Info("collector enabled", "name", wp.Name(),
			"roots", cfg.Collectors.WordPress.Roots, "scan_interval_seconds", cfg.Collectors.WordPress.ScanIntervalSeconds,
			"max_sites", cfg.Collectors.WordPress.MaxSites,
			"checksum_enabled", cfg.Collectors.WordPress.ChecksumEnabled)
	}

	if cfg.Collectors.EyouCMS.Enabled {
		checksumDir := ""
		if cfg.Collectors.EyouCMS.ChecksumEnabled {
			checksumDir = cfg.Collectors.EyouCMS.ChecksumManifestDir
		}
		ey := eyoucms.New(eyoucms.Config{
			ScanInterval:        time.Duration(cfg.Collectors.EyouCMS.ScanIntervalSeconds) * time.Second,
			Roots:               cfg.Collectors.EyouCMS.Roots,
			MaxSites:            cfg.Collectors.EyouCMS.MaxSites,
			ChecksumManifestDir: checksumDir,
		}, log)
		register(sup, ey, pipe.emitter(sourceEyouCMS))
		log.Info("collector enabled", "name", ey.Name(),
			"roots", cfg.Collectors.EyouCMS.Roots, "scan_interval_seconds", cfg.Collectors.EyouCMS.ScanIntervalSeconds,
			"max_sites", cfg.Collectors.EyouCMS.MaxSites,
			"checksum_enabled", cfg.Collectors.EyouCMS.ChecksumEnabled)
	}

	if cfg.Collectors.CMSDBAudit.Enabled {
		dbAudit := cmsdbaudit.New(cmsdbaudit.Config{
			ScanInterval:    time.Duration(cfg.Collectors.CMSDBAudit.ScanIntervalSeconds) * time.Second,
			MaxTargets:      cfg.Collectors.CMSDBAudit.MaxTargets,
			CredentialFiles: cfg.Collectors.CMSDBAudit.CredentialFiles,
		}, log)
		register(sup, dbAudit, pipe.emitter(sourceCMSDBAudit))
		log.Info("collector enabled", "name", dbAudit.Name(),
			"scan_interval_seconds", cfg.Collectors.CMSDBAudit.ScanIntervalSeconds,
			"targets", len(cfg.Collectors.CMSDBAudit.CredentialFiles))
	}

	if cfg.Collectors.Honeypot.Enabled {
		hp := honeypot.New(honeypot.Config{
			Dirs:         cfg.Collectors.Honeypot.Dirs,
			ScanInterval: time.Duration(cfg.Collectors.Honeypot.ScanIntervalSeconds) * time.Second,
			BaselinePath: cfg.Collectors.Honeypot.BaselinePath,
			Deploy:       cfg.Collectors.Honeypot.Deploy,
			WatchReads:   cfg.Collectors.Honeypot.WatchReads,
			MaxDecoys:    cfg.Collectors.Honeypot.MaxDecoys,
		}, log)
		register(sup, hp, pipe.emitter(sourceHoneypot))
		log.Info("collector enabled", "name", hp.Name(),
			"dirs", cfg.Collectors.Honeypot.Dirs, "scan_interval_seconds", cfg.Collectors.Honeypot.ScanIntervalSeconds,
			"deploy", cfg.Collectors.Honeypot.Deploy, "watch_reads", cfg.Collectors.Honeypot.WatchReads)
	}

	if cfg.Collectors.Siteguard.Enabled {
		sg := siteguard.New(siteguard.Config{
			NginxVhostDirs:  cfg.Collectors.Siteguard.NginxVhostDirs,
			ApacheVhostDirs: cfg.Collectors.Siteguard.ApacheVhostDirs,
			Roots:           cfg.Collectors.Siteguard.Roots,
			ScanInterval:    time.Duration(cfg.Collectors.Siteguard.ScanIntervalSeconds) * time.Second,
			MaxSites:        cfg.Collectors.Siteguard.MaxSites,
		}, log)
		register(sup, sg, pipe.emitter(sourceSiteguard))
		log.Info("collector enabled", "name", sg.Name(),
			"roots", cfg.Collectors.Siteguard.Roots, "scan_interval_seconds", cfg.Collectors.Siteguard.ScanIntervalSeconds,
			"max_sites", cfg.Collectors.Siteguard.MaxSites)
	}

	if cfg.Collectors.Privesc.Enabled {
		pe := privesc.New(privesc.Config{
			Roots:        cfg.Collectors.Privesc.Roots,
			ScanInterval: time.Duration(cfg.Collectors.Privesc.ScanIntervalSeconds) * time.Second,
			MaxEntries:   cfg.Collectors.Privesc.MaxEntries,
		}, log)
		register(sup, pe, pipe.emitter(sourcePrivesc))
		log.Info("collector enabled", "name", pe.Name(),
			"roots", cfg.Collectors.Privesc.Roots, "scan_interval_seconds", cfg.Collectors.Privesc.ScanIntervalSeconds,
			"max_entries", cfg.Collectors.Privesc.MaxEntries)
	}

	if cfg.Collectors.SSHKeys.Enabled {
		sk := sshkeys.New(sshkeys.Config{
			ScanInterval: time.Duration(cfg.Collectors.SSHKeys.ScanIntervalSeconds) * time.Second,
		}, log)
		register(sup, sk, pipe.emitter(sourceSSHKeys))
		log.Info("collector enabled", "name", sk.Name(), "scan_interval_seconds", cfg.Collectors.SSHKeys.ScanIntervalSeconds)
	}
}

func register(sup *supervisor.Supervisor, c collector.Collector, emit collector.Emit) {
	sup.Register(supervisor.NewFunc(c.Name(), func(ctx context.Context) error {
		return c.Run(ctx, emit)
	}))
}

func sweepLoop(ctx context.Context, resp *response.Manager, emit collector.Emit) {
	ticker := time.NewTicker(time.Minute)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			resp.Sweep(ctx, sweepAuditEmitter(emit))
		}
	}
}

// sweepAuditEmitter adapts the bounded-wait TTL audit emitter to one Sweep's
// fire-and-forget callback. Each audit is offered after its unblock already
// happened, so once one is rejected the rest of this sweep's audits are
// dropped without waiting: a stalled consumer then costs one bounded wait per
// sweep rather than one per expired lease, and later TTL unblocks in the same
// sweep are not delayed. An ErrEventTooLarge refusal is not a stalled
// consumer (it is decided before any wait), so it drops only that audit.
func sweepAuditEmitter(emit collector.Emit) func(model.Event) {
	rejected := emit == nil
	return func(audit model.Event) {
		if rejected {
			return
		}
		if err := emit(audit); err != nil && !errors.Is(err, collector.ErrEventTooLarge) {
			rejected = true
		}
	}
}

func retentionMaintenanceLoop(ctx context.Context, sweeper retentionSweeper,
	interval time.Duration, log *slog.Logger,
) {
	if sweeper == nil || interval <= 0 {
		return
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			result := callRetentionSweep(sweeper)
			if result.Failed > 0 {
				logFixedLevel(log, slog.LevelWarn, "quarantine retention sweep failed; will retry")
			}
			if result.Purged > 0 {
				logFixedLevel(log, slog.LevelInfo, "quarantine retention sweep removed eligible objects")
			}
		}
	}
}

func callRetentionSweep(sweeper retentionSweeper) (result hostaction.RetentionSweepResult) {
	defer func() {
		if recover() != nil {
			result = hostaction.RetentionSweepResult{Failed: 1}
		}
	}()
	if sweeper == nil {
		return hostaction.RetentionSweepResult{Failed: 1}
	}
	result = sweeper.Sweep()
	if result.Scanned < 0 || result.Purged < 0 || result.Retained < 0 || result.Failed < 0 ||
		result.Purged+result.Retained+result.Failed > result.Scanned {
		return hostaction.RetentionSweepResult{Failed: 1}
	}
	return result
}

func watchdogLoop(ctx context.Context, log *slog.Logger, notify func() error, interval time.Duration) {
	// Ping well under WatchdogSec (30s in the unit file).
	if interval <= 0 {
		interval = 10 * time.Second
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if callNotifier(notify) && ctx.Err() == nil {
				logFixed(log, "sd_notify WATCHDOG failed")
			}
		}
	}
}

func callNotifier(notify func() error) (failed bool) {
	if notify == nil {
		return true
	}
	failed = true
	defer func() {
		if recover() != nil {
			failed = true
		}
	}()
	return notify() != nil
}
