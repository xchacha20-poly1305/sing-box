//go:build with_ebpf && (linux || android)

package ebpf

import "time"

// EBPFAttachmentDiagnostics describes one place this inbound is actually
// intercepting traffic right now: either a TC attachment on a network
// interface, or (Mechanism == "cgroup") the cgroup local data plane, which
// has no per-interface attachment of its own.
type EBPFAttachmentDiagnostics struct {
	Selections     map[string]EBPFBackendSelection `json:"selections,omitempty"`
	InterfaceName  string                          `json:"interface_name"`
	InterfaceIndex int                             `json:"interface_index,omitempty"`
	Role           string                          `json:"role"`
	Framing        string                          `json:"framing"`
	Mechanism      string                          `json:"mechanism"`
	ICMPEchoReply  bool                            `json:"icmp_echo_reply"`
	Slot           int                             `json:"slot"`
}

type ebpfAttachmentLogSummary struct {
	Interface string `json:"interface"`
	Role      string `json:"role"`
	Mechanism string `json:"mechanism"`
}

// Runtime states EBPFDiagnostics.State reports. These summarize the fields
// below into the one value most operators actually want at a glance; the
// individual fields remain available for anything more specific.
const (
	EBPFDiagnosticsSchemaVersion = 40

	// EBPFDiagnosticsStateNormal is every configured data plane attached and
	// no recovery outstanding.
	EBPFDiagnosticsStateNormal = "normal"
	// EBPFDiagnosticsStateWaitingForInterface is a configured data plane with
	// no matching interface available yet (for example, local TC configured
	// but no default route exists) -- not a failure, since there is nothing
	// to attach to.
	EBPFDiagnosticsStateWaitingForInterface = "waiting_for_interface"
	// EBPFDiagnosticsStateRecovering is a failure with a retry still
	// outstanding: the scheduler in interface_monitor.go is actively
	// retrying, no operator action is needed unless it persists.
	EBPFDiagnosticsStateRecovering = "recovering"
	// EBPFDiagnosticsStateNeedsAttention is a failure with no retry
	// outstanding for it (the backend reported itself closed or requiring a
	// rebuild -- see tcSharedRewriteUnrecoverable) or a bypass_rule_set
	// revert that itself failed, leaving backends disagreeing about policy.
	// Recovering on its own is not expected here; restarting the inbound
	// (or the whole process) is.
	EBPFDiagnosticsStateNeedsAttention = "needs_attention"
)

// BypassRuleSetBackendState is one backend's own confirmed position in a
// path-scoped bypass_rule_set policy version sequence.
type EBPFBypassRuleSetBackendState struct {
	Version uint64 `json:"version"`
	Known   bool   `json:"known"`
}

type BypassRuleSetBackendState = EBPFBypassRuleSetBackendState

type EBPFBypassRuleSetDiagnostics struct {
	Consistent            bool                                     `json:"consistent"`
	Pending               bool                                     `json:"pending"`
	PolicyVersion         uint64                                   `json:"policy_version"`
	ExpectedPolicyVersion uint64                                   `json:"expected_policy_version"`
	RetryCount            uint64                                   `json:"retry_count"`
	BackendState          map[string]EBPFBypassRuleSetBackendState `json:"backend_state"`
}

type scopedBypassRuleSetDiagnostics = EBPFBypassRuleSetDiagnostics

// EBPFPolicyEpochDiagnostics makes the two independently updated policy
// scopes explicit. A single scalar generation would be misleading because a
// local update can succeed while a shared update is still pending.
type EBPFPolicyEpochDiagnostics struct {
	LocalConfirmed  uint64 `json:"local_confirmed"`
	LocalExpected   uint64 `json:"local_expected"`
	SharedConfirmed uint64 `json:"shared_confirmed"`
	SharedExpected  uint64 `json:"shared_expected"`
	Converged       bool   `json:"converged"`
}

// UDPNATDiagnostics reports event-driven userspace UDP NAT state. Cache
// insertion and capacity-eviction totals come from sing/freelru's existing
// metrics and therefore restart when the cache is purged (for example after a
// network change). The remaining counters are touched only on drops or
// socket-release events, so collecting them adds no packet-path polling.
type EBPFUDPNATDiagnostics struct {
	ActiveSessions                 int    `json:"active_sessions"`
	CreatedSessions                uint64 `json:"created_sessions"`
	CapacityEvictions              uint64 `json:"capacity_evictions"`
	QueueDrops                     uint64 `json:"queue_drops"`
	QueueDepth                     int64  `json:"queue_depth"`
	QueueCapacity                  int    `json:"queue_capacity"`
	QueueBytes                     int64  `json:"queue_bytes"`
	QueueByteCapacity              int64  `json:"queue_byte_capacity"`
	WriteCalls                     uint64 `json:"write_calls"`
	WriteBatches                   uint64 `json:"write_batches"`
	WritePackets                   uint64 `json:"write_packets"`
	SendBusyDrops                  uint64 `json:"send_busy_drops"`
	SendTooLargeDrops              uint64 `json:"send_too_large_drops"`
	ReplyRejectedDrops             uint64 `json:"reply_rejected_drops"`
	SocketReleaseEvents            uint64 `json:"socket_release_events"`
	SocketReleaseMatched           uint64 `json:"socket_release_matched"`
	PendingReleaseCapacityRejected uint64 `json:"pending_release_capacity_rejected"`
	RedirectAdmissionFailures      uint64 `json:"redirect_admission_failures,omitempty"`
	UDPTokenAdmissionFailures      uint64 `json:"udp_token_admission_failures,omitempty"`
	UDPTokenReverseFailures        uint64 `json:"udp_token_reverse_failures,omitempty"`
	UDPPeerAdmissionFailures       uint64 `json:"udp_peer_admission_failures,omitempty"`
	TCPPeerAdmissionFailures       uint64 `json:"tcp_peer_admission_failures,omitempty"`
	UDPRecoveryAdmissionFailures   uint64 `json:"udp_recovery_admission_failures,omitempty"`
}

type UDPNATDiagnostics = EBPFUDPNATDiagnostics

func addUDPNATDiagnostics(d *UDPNATDiagnostics, other UDPNATDiagnostics) {
	d.ActiveSessions += other.ActiveSessions
	d.CreatedSessions += other.CreatedSessions
	d.CapacityEvictions += other.CapacityEvictions
	d.QueueDrops += other.QueueDrops
	d.QueueDepth += other.QueueDepth
	d.QueueCapacity += other.QueueCapacity
	d.QueueBytes += other.QueueBytes
	d.QueueByteCapacity += other.QueueByteCapacity
	d.WriteCalls += other.WriteCalls
	d.WriteBatches += other.WriteBatches
	d.WritePackets += other.WritePackets
	d.SendBusyDrops += other.SendBusyDrops
	d.SendTooLargeDrops += other.SendTooLargeDrops
	d.ReplyRejectedDrops += other.ReplyRejectedDrops
	d.SocketReleaseEvents += other.SocketReleaseEvents
	d.SocketReleaseMatched += other.SocketReleaseMatched
	d.PendingReleaseCapacityRejected += other.PendingReleaseCapacityRejected
	d.RedirectAdmissionFailures += other.RedirectAdmissionFailures
	d.UDPTokenAdmissionFailures += other.UDPTokenAdmissionFailures
	d.UDPTokenReverseFailures += other.UDPTokenReverseFailures
	d.UDPPeerAdmissionFailures += other.UDPPeerAdmissionFailures
	d.TCPPeerAdmissionFailures += other.TCPPeerAdmissionFailures
	d.UDPRecoveryAdmissionFailures += other.UDPRecoveryAdmissionFailures
}

// EBPFDiagnostics is one running eBPF inbound's actual interception state,
// as distinct from the static kernel-capability probe `sing-box tools ebpf
// status` reports: answering "is this configured inbound intercepting
// traffic right now" needs a running instance, not just kernel support, so
// this is computed from live state (Inbound.Diagnostics), not probed from a
// separate process.
type EBPFUDPReplySocketDiagnostics struct {
	Count            int64 `json:"count"`
	Peak             int64 `json:"peak"`
	Evicted          int64 `json:"evicted"`
	CapacityRejected int64 `json:"capacity_rejected"`
}

type EBPFPathDiagnostics struct {
	Enabled          bool                         `json:"enabled"`
	DataPlane        string                       `json:"data_plane"`
	CgroupAttachMode string                       `json:"cgroup_attach_mode"`
	BypassRuleSet    EBPFBypassRuleSetDiagnostics `json:"bypass_rule_set"`
}

type EBPFBackendSelection struct {
	Requested        string                          `json:"requested"`
	Probed           string                          `json:"probed"`
	Verified         bool                            `json:"verified"`
	Selected         string                          `json:"selected,omitempty"`
	Stage            string                          `json:"stage"`
	FallbackReason   string                          `json:"fallback_reason,omitempty"`
	FallbackAttempts []EBPFSelfBypassFallbackAttempt `json:"fallback_attempts,omitempty"`
}

type EBPFSelfBypassFallbackAttempt struct {
	Candidate string `json:"candidate"`
	Stage     string `json:"stage"`
	Reason    string `json:"reason"`
	Detail    string `json:"detail,omitempty"`
}

type EBPFSelfBypassDiagnostics struct {
	Decision         string                          `json:"decision"`
	Producer         string                          `json:"producer"`
	Visibility       string                          `json:"visibility"`
	Cleanup          string                          `json:"cleanup"`
	Reclaim          string                          `json:"reclaim"`
	Attachment       string                          `json:"attachment"`
	FallbackReason   string                          `json:"fallback_reason"`
	ReclaimAttempts  uint64                          `json:"reclaim_attempts"`
	ReclaimedSockets uint64                          `json:"reclaimed_sockets"`
	ReclaimFailures  uint64                          `json:"reclaim_failures"`
	ReclaimLastAt    *time.Time                      `json:"reclaim_last_at"`
	StorageFailures  uint64                          `json:"storage_failures"`
	CookieFallbacks  uint64                          `json:"cookie_fallbacks"`
	FallbackAttempts []EBPFSelfBypassFallbackAttempt `json:"fallback_attempts"`
}

type EBPFUDPStatus struct {
	CleanupMode           string                        `json:"cleanup_mode"`
	UserspaceCleanupMode  string                        `json:"userspace_cleanup_mode"`
	StorageMode           string                        `json:"storage_mode"`
	TimeMode              string                        `json:"time_mode"`
	State                 string                        `json:"state"`
	RecoveryMode          string                        `json:"recovery_mode"`
	MapPressure           string                        `json:"map_pressure"`
	NetworkGeneration     uint32                        `json:"network_generation"`
	ReleaseObserver       bool                          `json:"release_observer"`
	ReleaseFallbackReason string                        `json:"release_fallback_reason"`
	ReleaseProgram        string                        `json:"release_program"`
	SessionCount          int                           `json:"session_count"`
	Receive               []EBPFUDPReceiveDiagnostics   `json:"receive"`
	NAT                   EBPFUDPNATDiagnostics         `json:"nat"`
	ReplySockets          EBPFUDPReplySocketDiagnostics `json:"reply_sockets"`
}

type EBPFUDPReceiveDiagnostics struct {
	Listener         string `json:"listener"`
	GROEnabled       bool   `json:"gro_enabled"`
	BatchSize        int    `json:"batch_size"`
	ReadBuffer       int    `json:"read_buffer"`
	KernelDrops      uint64 `json:"kernel_drops"`
	ReadBatches      uint64 `json:"read_batches"`
	FullBatches      uint64 `json:"full_batches"`
	MaxBatch         uint64 `json:"max_batch"`
	PartialBatches   uint64 `json:"partial_batches"`
	ReceivedMessages uint64 `json:"received_messages"`
	Datagrams        uint64 `json:"datagrams"`
	GROPackets       uint64 `json:"gro_packets"`
	GROSegments      uint64 `json:"gro_segments"`
	Truncated        uint64 `json:"truncated"`
}

type EBPFTCReturnStatus struct {
	Entries     uint64 `json:"entries"`
	SampledPeak uint64 `json:"sampled_peak"`
	Capacity    uint64 `json:"capacity"`
	Scanned     uint64 `json:"scanned"`
	Removed     uint64 `json:"removed"`
	UsageKnown  bool   `json:"usage_known"`
}

type EBPFTCAssignmentStatus struct {
	SampledPeak uint64     `json:"sampled_peak"`
	UsageKnown  bool       `json:"usage_known"`
	FailureMap  string     `json:"failure_map"`
	Scanned     uint64     `json:"scanned"`
	Removed     uint64     `json:"removed"`
	Missing     uint64     `json:"missing"`
	Superseded  uint64     `json:"superseded"`
	InFlight    uint64     `json:"in_flight"`
	Complete    bool       `json:"complete"`
	Entries     uint64     `json:"entries"`
	Capacity    uint64     `json:"capacity"`
	Pressure    bool       `json:"pressure"`
	Runs        uint64     `json:"runs"`
	Partial     uint64     `json:"partial"`
	Failure     string     `json:"failure"`
	LastAt      *time.Time `json:"last_at"`
	PartialAt   *time.Time `json:"partial_at"`
}

type EBPFTCStatus struct {
	BackendMode               string                 `json:"backend_mode"`
	ListenerLookupMode        string                 `json:"listener_lookup_mode"`
	UDPListenerLookupMode     string                 `json:"udp_listener_lookup_mode"`
	UDPListenerLookupFallback string                 `json:"udp_listener_lookup_fallback,omitempty"`
	AttachmentMode            string                 `json:"attachment_mode"`
	DeliveryInterface         string                 `json:"delivery_interface"`
	NetworkNamespace          string                 `json:"network_namespace"`
	DeliveryInterfaceIndex    int                    `json:"delivery_interface_index"`
	RoutingMark               uint32                 `json:"routing_mark"`
	RoutingTable              int                    `json:"routing_table"`
	RoutingPriority           int                    `json:"routing_priority"`
	RoutingSlot               int                    `json:"routing_slot"`
	AttachmentCount           int                    `json:"attachment_count"`
	RetiredAttachmentCount    int                    `json:"retired_attachment_count"`
	RetiredDeliveryCount      int                    `json:"retired_delivery_count"`
	RequiresRebuild           bool                   `json:"requires_rebuild"`
	HealthStatus              string                 `json:"health_status"`
	LastHealthCheckAt         *time.Time             `json:"last_health_check_at"`
	LastReconcileAt           *time.Time             `json:"last_reconcile_at"`
	NetworkGeneration         uint64                 `json:"network_generation"`
	Returns                   EBPFTCReturnStatus     `json:"returns"`
	Assignment                EBPFTCAssignmentStatus `json:"assignment"`
}

type EBPFCgroupReclaimDiagnostics struct {
	Scans                 uint64 `json:"scans"`
	ScannedEntries        uint64 `json:"scanned_entries"`
	CandidateDuplicates   uint64 `json:"candidate_duplicates"`
	ReclaimedSockets      uint64 `json:"reclaimed_sockets"`
	SkippedScans          uint64 `json:"skipped_scans"`
	LastSkipReason        string `json:"last_skip_reason"`
	Failures              uint64 `json:"failures"`
	Pressure              bool   `json:"pressure"`
	PressureActivations   uint64 `json:"pressure_activations"`
	NamespaceChecks       uint64 `json:"namespace_checks"`
	SocketDumps           uint64 `json:"socket_dumps"`
	DumpCookies           uint64 `json:"dump_cookies"`
	NamespaceTimeNS       uint64 `json:"namespace_time_ns"`
	DumpTimeNS            uint64 `json:"dump_time_ns"`
	Backend               string `json:"backend"`
	FallbackReason        string `json:"fallback_reason"`
	ReconcileIntervalNS   int64  `json:"reconcile_interval_ns"`
	DestroyEvents         uint64 `json:"destroy_events"`
	DestroyReclaimed      uint64 `json:"destroy_reclaimed"`
	DestroyLossIncidents  uint64 `json:"destroy_loss_incidents"`
	DestroyQueueOverflows uint64 `json:"destroy_queue_overflows"`
	DestroyReaderFailures uint64 `json:"destroy_reader_failures"`
}

type EBPFRecoveryStatus struct {
	CgroupReclaim           *EBPFCgroupReclaimDiagnostics `json:"cgroup_reclaim,omitempty"`
	CgroupRingbufDropsKnown bool                          `json:"cgroup_ringbuf_drops_known"`
	CgroupDeadlineOverflows uint64                        `json:"cgroup_deadline_overflows"`
	CgroupReaderFailures    uint64                        `json:"cgroup_reader_failures"`
	CgroupSweeps            uint64                        `json:"cgroup_sweeps"`
	CgroupPartialSweeps     uint64                        `json:"cgroup_partial_sweeps"`
	CgroupSweepFailures     uint64                        `json:"cgroup_sweep_failures"`
	CgroupRingbufDrops      uint64                        `json:"cgroup_ringbuf_drops"`
	CgroupQueueOverflows    uint64                        `json:"cgroup_queue_overflows"`
	CgroupQueueOverflowAt   *time.Time                    `json:"cgroup_queue_overflow_at"`
	LastError               string                        `json:"last_error"`
	CurrentIssue            string                        `json:"current_issue"`
	LastErrorAt             *time.Time                    `json:"last_error_at"`
	LastRecoveryAt          *time.Time                    `json:"last_recovery_at"`
	Pending                 bool                          `json:"pending"`
	Unrecoverable           bool                          `json:"unrecoverable"`
	NextRetryAt             *time.Time                    `json:"next_retry_at"`
}

type EBPFPolicyStatus struct {
	Epoch EBPFPolicyEpochDiagnostics `json:"epoch"`
}

type EBPFCounterSample struct {
	InstanceID string    `json:"instance_id"`
	Source     string    `json:"source"`
	Available  bool      `json:"available"`
	ObservedAt time.Time `json:"observed_at"`
	Error      string    `json:"error,omitempty"`
}

type EBPFDiagnostics struct {
	Selections        map[string]EBPFBackendSelection `json:"selections,omitempty"`
	InstanceID        string                          `json:"instance_id"`
	CounterSamples    []EBPFCounterSample             `json:"counter_samples"`
	SchemaVersion     int                             `json:"schema_version"`
	ObservedAt        time.Time                       `json:"observed_at"`
	Tag               string                          `json:"tag"`
	State             string                          `json:"state"`
	FakeIPICMPReply   bool                            `json:"fakeip_icmp_reply"`
	WaitingRoles      []string                        `json:"waiting_roles"`
	WaitingInterfaces []string                        `json:"waiting_interfaces"`
	Attachments       []EBPFAttachmentDiagnostics     `json:"attachments"`
	Counters          EBPFCounters                    `json:"counters"`
	Local             EBPFPathDiagnostics             `json:"local"`
	Shared            EBPFPathDiagnostics             `json:"shared"`
	SelfBypass        EBPFSelfBypassDiagnostics       `json:"self_bypass"`
	TC                EBPFTCStatus                    `json:"tc"`
	UDP               EBPFUDPStatus                   `json:"udp"`
	Recovery          EBPFRecoveryStatus              `json:"recovery"`
	Policy            EBPFPolicyStatus                `json:"policy"`
}
