#pragma once

// Sandboxed, pure in-memory C++20 intent routing & consent broker for `intents_module`
// (`logos-sdk-cpp v0.1.4`, `placement: "sandbox"`, `permissions: []`).
//
// Preserves the upstream `logos-intents-module` security invariants:
// - Runtime-attested caller identity (never trusting caller-claimed requester/responder names).
// - The presenter is the configured instance (attested identity); registering again issues a new
//   secret and cancels every pending request (G985).
// - Reserved namespace protection (`logos.*` and presenter's reserved prefix).
// - Per-intent requester restrictions (e.g. `confirm_*` restricted to PM/App Manager backends).
// - Receipt-gated requester-only result retrieval (constant-time receipt check).
// - Display-safe sanitization of untrusted labels (`displaySafe` from `intent_rules.h`).
// - Per-requester token-bucket rate limiting and bounded open/settled tables.
// - Zero secrets, receipts, or raw payloads on broadcast events ([G986]).

#include <cstdint>
#include <functional>
#include <map>
#include <mutex>
#include <optional>
#include <set>
#include <string>
#include <string_view>
#include <vector>

namespace logos_intents {

enum class ErrorCode : std::uint8_t {
    None = 0,
    NotDeclared,
    Unavailable,
    BadRequest,
    Cancelled,
    Timeout,
    Failed,
    Unauthorised,
    AlreadyClaimed,
    UnknownHandle,
    RateLimited,
};

enum class RequestState : std::uint8_t {
    Pending = 0,
    Resolved = 1,
};

enum class RequestKind : std::uint8_t {
    General = 0,
    ConfirmInstall = 1,
    ConfirmUpgrade = 2,
    ConfirmUninstall = 3,
};

enum class ResolutionKind : std::uint8_t {
    Approved = 0,
    Denied = 1,
    Cancelled = 2,
    Failed = 3,
    Expired = 4,
};

struct Failure {
    ErrorCode code = ErrorCode::Failed;
    std::string detail;
};

struct IntentRestriction {
    std::string intent;
    std::vector<std::string> allowed_requesters;
};

struct IntentDeclaration {
    std::string intent;
    bool handoff = false;
    bool web = false;
};

struct RegisterPresenterArgs {
    std::string display_name;
    std::optional<std::string> reserved_prefix;
    std::vector<std::string> provides;
    std::vector<std::string> uses;
    std::vector<IntentRestriction> restricted_intents;
    std::optional<std::string> secret;
};

struct RegisterPresenterResult {
    bool ok = false;
    std::string presenter_id;
    std::string secret;
    Failure failure;
};

struct RegisterHandlerArgs {
    std::string module_name;
    std::string display_name;
    std::optional<std::string> icon_source;
    std::vector<IntentDeclaration> provides;
    std::vector<std::string> uses;
    std::optional<std::string> secret;
};

struct RegisterHandlerResult {
    bool ok = false;
    bool registered = false;
    std::uint64_t revision = 0;
    Failure failure;
};

struct UnregisterHandlerResult {
    bool ok = false;
    bool removed = false;
    Failure failure;
};

struct InvokeIntentArgs {
    std::string intent;
    std::optional<std::vector<std::uint8_t>> params_cbor;
    std::optional<std::string> target_provider;
};

// [BC-C3] Where a confirmed install or upgrade comes from: the Package Manager's
// `package_source`, `lgx` arm. Carried to the presenter as the requester gave it;
// the shell passes it to the Package Manager unchanged (Fable's built-in-backends
// ruling, condition 1).
struct PackageSource {
    std::string storage;
    std::vector<std::uint8_t> object;
    std::optional<std::vector<std::uint8_t>> provenance_object;
    friend bool operator==(const PackageSource&, const PackageSource&) = default;
};

struct ConfirmInstallArgs {
    std::string package_name;
    std::string version;
    std::string signer_kid;
    std::vector<std::string> requested_permissions;
    std::optional<std::string> summary;
    std::optional<PackageSource> source;
};

struct ConfirmUpgradeArgs {
    std::string package_name;
    std::string from_version;
    std::string to_version;
    std::string signer_kid;
    std::vector<std::string> added_permissions;
    std::optional<std::string> summary;
    std::optional<PackageSource> source;
};

struct ConfirmUninstallArgs {
    std::string package_name;
    std::string version;
    std::optional<std::string> summary;
};

struct InvokeResult {
    bool ok = false;
    std::string handle;
    std::string receipt;
    RequestState state = RequestState::Pending;
    Failure failure;
};

struct RespondIntentArgs {
    std::string handle;
    bool approved = false;
    std::optional<std::vector<std::uint8_t>> result_cbor;
    std::optional<ErrorCode> error_code;
    std::optional<std::string> error_message;
    std::optional<std::string> secret;
};

struct RespondIntentResult {
    bool ok = false;
    bool accepted = false;
    Failure failure;
};

struct PendingIntentItem {
    std::string handle;
    std::string intent;
    std::string requester;
    RequestKind kind = RequestKind::General;
    std::vector<std::string> candidate_providers;
    std::uint64_t created_ms = 0;
    std::optional<std::vector<std::uint8_t>> params_cbor;
    std::optional<std::string> package_name;
    std::optional<std::string> version;
    std::optional<std::string> from_version;
    std::optional<std::string> signer_kid;
    std::vector<std::string> permissions;
    std::optional<std::string> summary;
    std::optional<PackageSource> source;
};

struct ListPendingResult {
    bool ok = false;
    std::vector<PendingIntentItem> items;
    Failure failure;
};

struct IntentOutcome {
    bool approved = false;
    ResolutionKind resolution = ResolutionKind::Failed;
    std::optional<std::string> responder;
    std::optional<std::vector<std::uint8_t>> result_cbor;
    std::optional<ErrorCode> error_code;
    std::optional<std::string> error_message;
};

struct GetResultOutput {
    bool ok = false;
    RequestState state = RequestState::Pending;
    std::optional<IntentOutcome> outcome;
    Failure failure;
};

struct CancelIntentResult {
    bool ok = false;
    bool cancelled = false;
    Failure failure;
};

struct RequestedEvent {
    std::string handle;
    std::string intent;
    std::string requester;
    RequestKind kind = RequestKind::General;
    std::uint64_t created_ms = 0;
};

struct ResolvedEvent {
    std::string handle;
    std::string intent;
    ResolutionKind resolution = ResolutionKind::Failed;
    std::uint64_t settled_ms = 0;
};

// [G985] The module's protected configuration (`contracts/intents_config.cddl`): the one
// instance that may register as presenter, and the instances that may ask the three
// confirmation intents. Both are compared with the caller the Runtime authenticated.
// The three confirmation intents (`basecamp.confirm_install`, `_upgrade`, `_uninstall`).
bool is_confirmation_intent(const std::string& intent) noexcept;

struct PresenterBinding {
    std::string presenter;
    std::set<std::string> confirm_requesters;
    // [G985] Other intents the configuration names, each with who may ask it.
    std::map<std::string, std::set<std::string>> restricted;
};

struct EngineConfig {
    // Absent: no presenter can register and every confirmation fails closed.
    std::optional<PresenterBinding> binding;
    std::uint64_t pending_ttl_ms = 30ull * 60ull * 1000ull;  // 30 min
    std::uint64_t result_ttl_ms = 10ull * 60ull * 1000ull;   // 10 min
    std::size_t max_entries_per_handler = 64u;
    std::size_t max_open_per_requester = 16u;
    std::size_t max_open_total = 1024u;
    std::size_t max_results_per_requester = 64u;
    std::size_t max_payload_bytes = 1048576u;  // 1 MiB
    double rate_burst = 20.0;
    double rate_per_second = 5.0;
};

// Constant-time string comparison for secrets & receipts.
bool constant_time_eq(std::string_view a, std::string_view b) noexcept;

// Generates 32 lowercase hex chars from the OS CSPRNG (`arc4random_buf` / `getrandom` / `BCryptGenRandom`).
std::string generate_secure_hex_id();

class IntentsEngine {
public:
    using ClockFn = std::function<std::uint64_t()>;
    using IdFn = std::function<std::string()>;
    using OnRequestedFn = std::function<void(const RequestedEvent&)>;
    using OnResolvedFn = std::function<void(const ResolvedEvent&)>;

    struct Callbacks {
        OnRequestedFn on_requested;
        OnResolvedFn on_resolved;
    };

    explicit IntentsEngine(Callbacks callbacks = {},
                           ClockFn clock = {},
                           IdFn id_fn = {},
                           EngineConfig config = {});

    RegisterPresenterResult register_presenter(const std::string& caller_id,
                                               const RegisterPresenterArgs& args);

    RegisterHandlerResult register_handler(const std::string& caller_id,
                                           const RegisterHandlerArgs& args);

    UnregisterHandlerResult unregister_handler(const std::string& caller_id,
                                               const std::string& module_name,
                                               const std::optional<std::string>& secret);

    InvokeResult invoke_intent(const std::string& caller_id, const InvokeIntentArgs& args);
    InvokeResult confirm_install(const std::string& caller_id, const ConfirmInstallArgs& args);
    InvokeResult confirm_upgrade(const std::string& caller_id, const ConfirmUpgradeArgs& args);
    InvokeResult confirm_uninstall(const std::string& caller_id, const ConfirmUninstallArgs& args);

    RespondIntentResult respond_intent(const std::string& caller_id,
                                       const RespondIntentArgs& args);

    ListPendingResult list_pending_intents(const std::string& caller_id,
                                           const std::optional<std::string>& secret,
                                           const std::optional<std::string>& intent_filter);

    GetResultOutput get_intent_result(const std::string& caller_id,
                                      const std::string& handle,
                                      const std::string& receipt);

    CancelIntentResult cancel_intent(const std::string& caller_id,
                                     const std::string& handle,
                                     const std::string& receipt);

    void sweep_expired();

private:
    struct HandlerRecord {
        std::string module_name;
        std::string display_name;
        std::string icon_source;
        std::set<std::string> provides;
        std::set<std::string> uses;
        std::uint64_t revision = 0;
    };

    struct OpenRequest {
        std::string handle;
        std::string receipt;
        std::string intent;
        std::string requester;
        RequestKind kind = RequestKind::General;
        std::vector<std::string> candidate_providers;
        std::optional<std::string> target_provider;
        std::uint64_t created_ms = 0;
        std::optional<std::vector<std::uint8_t>> params_cbor;
        std::optional<std::string> package_name;
        std::optional<std::string> version;
        std::optional<std::string> from_version;
        std::optional<std::string> signer_kid;
        std::vector<std::string> permissions;
        std::optional<std::string> summary;
        std::optional<PackageSource> source;
    };

    struct SettledRecord {
        std::string requester;
        std::string receipt;
        std::string intent;
        IntentOutcome outcome;
        std::uint64_t settled_ms = 0;
    };

    struct Bucket {
        double tokens = 0.0;
        std::uint64_t last_ms = 0;
    };

    bool is_presenter_locked(const std::string& caller_id,
                             const std::optional<std::string>& secret) const noexcept;
    bool is_reserved_namespace_locked(const std::string& intent) const noexcept;
    bool requester_allowed_locked(const std::string& intent,
                                  const std::string& requester) const noexcept;
    bool requester_declares_use_locked(const std::string& requester,
                                       const std::string& intent) const noexcept;
    std::vector<std::string> resolve_providers_locked(const std::string& intent) const;
    bool admit_rate_locked(const std::string& requester, std::uint64_t now_ms);
    void sweep_expired_locked(std::uint64_t now_ms, std::vector<ResolvedEvent>& resolved_out);
    void settle_open_locked(const std::string& handle,
                            IntentOutcome outcome,
                            std::uint64_t now_ms,
                            std::vector<ResolvedEvent>& resolved_out);
    void reconcile_open_after_registry_change_locked(std::uint64_t now_ms,
                                                     std::vector<ResolvedEvent>& resolved_out);
    InvokeResult submit_confirmation(const std::string& caller_id,
                                     const std::string& intent_name,
                                     RequestKind kind,
                                     OpenRequest template_req);
    void emit_events(const std::optional<RequestedEvent>& req_ev,
                     const std::vector<ResolvedEvent>& res_evs) const;

    Callbacks callbacks_;
    ClockFn clock_;
    IdFn id_fn_;
    EngineConfig cfg_;

    mutable std::mutex mu_;
    bool presenter_claimed_ = false;
    std::string presenter_caller_id_;
    std::string presenter_display_name_;
    std::string presenter_secret_;
    std::string reserved_prefix_;
    std::set<std::string> presenter_provides_;
    std::set<std::string> presenter_uses_;

    std::uint64_t next_revision_ = 0;
    std::map<std::string, HandlerRecord> handlers_;
    std::map<std::string, OpenRequest> open_requests_;     // handle -> open
    std::map<std::string, SettledRecord> settled_results_;  // handle -> settled
    std::map<std::string, Bucket> rate_buckets_;
};

}  // namespace logos_intents
