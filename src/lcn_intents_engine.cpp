#include "lcn_intents_engine.hpp"

#include "intent_rules.h"

#include <algorithm>
#include <array>
#include <chrono>
#include <cstdio>
#include <cstdlib>

#if defined(__APPLE__)
#include <stdlib.h>
#elif defined(__linux__)
#include <sys/random.h>
#elif defined(_WIN32)
#ifndef NOMINMAX
#define NOMINMAX
#endif
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include <bcrypt.h>
#endif

namespace logos_intents {

bool is_confirmation_intent(const std::string& intent) noexcept {
    return intent == "basecamp.confirm_install" || intent == "basecamp.confirm_upgrade" ||
           intent == "basecamp.confirm_uninstall";
}

namespace {

constexpr const char* kIntentConfirmInstall = "basecamp.confirm_install";
constexpr const char* kIntentConfirmUpgrade = "basecamp.confirm_upgrade";
constexpr const char* kIntentConfirmUninstall = "basecamp.confirm_uninstall";

std::uint64_t default_steady_ms() {
    using namespace std::chrono;
    return static_cast<std::uint64_t>(
        duration_cast<milliseconds>(steady_clock::now().time_since_epoch()).count());
}

std::string clip(std::string s, std::size_t max_len) {
    if (s.size() > max_len) s.resize(max_len);
    return s;
}

ErrorCode normalize_provider_error(bool approved, std::optional<ErrorCode> err) noexcept {
    if (approved) return ErrorCode::None;
    if (!err.has_value()) return ErrorCode::Cancelled;
    switch (*err) {
        case ErrorCode::Cancelled:
        case ErrorCode::Timeout:
        case ErrorCode::Failed:
        case ErrorCode::BadRequest:
            return *err;
        // Providers MUST NOT forge broker-only codes (`not-declared`, `unavailable`, etc.).
        default:
            return ErrorCode::Failed;
    }
}

}  // namespace

bool constant_time_eq(std::string_view a, std::string_view b) noexcept {
    if (a.size() != b.size() || a.empty()) return false;
    unsigned char diff = 0;
    for (std::size_t i = 0; i < a.size(); ++i) {
        diff |= static_cast<unsigned char>(a[i] ^ b[i]);
    }
    return diff == 0;
}

std::string generate_secure_hex_id() {
    std::array<std::uint8_t, 16> bytes{};
#if defined(__APPLE__)
    ::arc4random_buf(bytes.data(), bytes.size());
#elif defined(__linux__)
    std::size_t off = 0;
    while (off < bytes.size()) {
        const ssize_t n = ::getrandom(bytes.data() + off, bytes.size() - off, 0);
        if (n > 0) off += static_cast<std::size_t>(n);
    }
#elif defined(_WIN32)
    if (::BCryptGenRandom(nullptr, bytes.data(), static_cast<ULONG>(bytes.size()), BCRYPT_USE_SYSTEM_PREFERRED_RNG) != 0)
        std::abort();
#else
    std::abort();
#endif
    static constexpr char kHex[] = "0123456789abcdef";
    std::string out;
    out.reserve(bytes.size() * 2u);
    for (std::uint8_t b : bytes) {
        out.push_back(kHex[b >> 4u]);
        out.push_back(kHex[b & 0x0Fu]);
    }
    return out;
}

IntentsEngine::IntentsEngine(Callbacks callbacks, ClockFn clock, IdFn id_fn, EngineConfig config)
    : callbacks_(std::move(callbacks)),
      clock_(clock ? std::move(clock) : ClockFn(&default_steady_ms)),
      id_fn_(id_fn ? std::move(id_fn) : IdFn(&generate_secure_hex_id)),
      cfg_(config) {}

void IntentsEngine::emit_events(const std::optional<RequestedEvent>& req_ev,
                                const std::vector<ResolvedEvent>& res_evs) const {
    if (req_ev.has_value() && callbacks_.on_requested) {
        callbacks_.on_requested(*req_ev);
    }
    if (callbacks_.on_resolved) {
        for (const auto& ev : res_evs) {
            callbacks_.on_resolved(ev);
        }
    }
}

bool IntentsEngine::is_presenter_locked(const std::string& caller_id,
                                        const std::optional<std::string>& secret) const noexcept {
    if (!presenter_claimed_ || caller_id.empty() || !secret.has_value()) return false;
    return caller_id == presenter_caller_id_ && constant_time_eq(*secret, presenter_secret_);
}

bool IntentsEngine::is_reserved_namespace_locked(const std::string& intent) const noexcept {
    if (intents::isPlatformName(intent)) return true;
    if (!reserved_prefix_.empty() && intent.rfind(reserved_prefix_, 0) == 0) return true;
    return false;
}

bool IntentsEngine::requester_allowed_locked(const std::string& intent,
                                             const std::string& requester) const noexcept {
    // [G985] The three confirmations are asked only by the instances the configuration
    // names; with no configuration, by none. Another intent the configuration names, only by
    // its requesters. The rest are limited by the Capability Authority's grants alone.
    if (intent == kIntentConfirmInstall || intent == kIntentConfirmUpgrade ||
        intent == kIntentConfirmUninstall) {
        return cfg_.binding.has_value() && cfg_.binding->confirm_requesters.count(requester) > 0u;
    }
    if (cfg_.binding.has_value()) {
        if (const auto it = cfg_.binding->restricted.find(intent); it != cfg_.binding->restricted.end()) {
            return it->second.count(requester) > 0u;
        }
    }
    return true;
}

bool IntentsEngine::requester_declares_use_locked(const std::string& requester,
                                                  const std::string& intent) const noexcept {
    if (presenter_claimed_ && requester == presenter_caller_id_) {
        return presenter_uses_.count(intent) > 0u;
    }
    const auto it = handlers_.find(requester);
    if (it == handlers_.end()) return false;
    return it->second.uses.count(intent) > 0u;
}

std::vector<std::string> IntentsEngine::resolve_providers_locked(const std::string& intent) const {
    std::vector<std::string> out;
    if (presenter_claimed_ && presenter_provides_.count(intent) > 0u) {
        out.push_back(presenter_caller_id_);
    }
    for (const auto& [name, rec] : handlers_) {
        if (rec.provides.count(intent) > 0u) {
            out.push_back(name);
        }
    }
    std::sort(out.begin(), out.end());
    out.erase(std::unique(out.begin(), out.end()), out.end());
    return out;
}

bool IntentsEngine::admit_rate_locked(const std::string& requester, std::uint64_t now_ms) {
    Bucket& b = rate_buckets_[requester];
    if (b.last_ms == 0u) {
        b.tokens = cfg_.rate_burst;
        b.last_ms = now_ms;
    } else if (now_ms > b.last_ms) {
        const double elapsed_sec = static_cast<double>(now_ms - b.last_ms) / 1000.0;
        b.tokens = std::min(cfg_.rate_burst, b.tokens + elapsed_sec * cfg_.rate_per_second);
        b.last_ms = now_ms;
    }
    if (b.tokens < 1.0) return false;
    b.tokens -= 1.0;
    return true;
}

void IntentsEngine::settle_open_locked(const std::string& handle,
                                       IntentOutcome outcome,
                                       std::uint64_t now_ms,
                                       std::vector<ResolvedEvent>& resolved_out) {
    auto it = open_requests_.find(handle);
    if (it == open_requests_.end()) return;

    OpenRequest req = std::move(it->second);
    open_requests_.erase(it);

    // Bound settled results per requester (evict oldest for this requester if at cap)
    std::size_t per_req = 0;
    std::string oldest_handle;
    std::uint64_t oldest_ms = UINT64_MAX;
    for (const auto& [h, sr] : settled_results_) {
        if (sr.requester == req.requester) {
            ++per_req;
            if (sr.settled_ms < oldest_ms) {
                oldest_ms = sr.settled_ms;
                oldest_handle = h;
            }
        }
    }
    if (per_req >= cfg_.max_results_per_requester && !oldest_handle.empty()) {
        settled_results_.erase(oldest_handle);
    }

    ResolvedEvent ev;
    ev.handle = req.handle;
    ev.intent = req.intent;
    ev.resolution = outcome.resolution;
    ev.settled_ms = now_ms;
    resolved_out.push_back(std::move(ev));

    SettledRecord sr;
    sr.requester = std::move(req.requester);
    sr.receipt = std::move(req.receipt);
    sr.intent = std::move(req.intent);
    sr.outcome = std::move(outcome);
    sr.settled_ms = now_ms;
    settled_results_.emplace(handle, std::move(sr));
}

void IntentsEngine::sweep_expired_locked(std::uint64_t now_ms,
                                         std::vector<ResolvedEvent>& resolved_out) {
    std::vector<std::string> expired_open;
    for (const auto& [h, r] : open_requests_) {
        if (now_ms >= r.created_ms && (now_ms - r.created_ms) >= cfg_.pending_ttl_ms) {
            expired_open.push_back(h);
        }
    }
    for (const auto& h : expired_open) {
        IntentOutcome out;
        out.approved = false;
        out.resolution = ResolutionKind::Expired;
        out.error_code = ErrorCode::Timeout;
        out.error_message = "intent expired before resolution";
        settle_open_locked(h, std::move(out), now_ms, resolved_out);
    }

    for (auto it = settled_results_.begin(); it != settled_results_.end();) {
        if (now_ms >= it->second.settled_ms && (now_ms - it->second.settled_ms) >= cfg_.result_ttl_ms) {
            it = settled_results_.erase(it);
        } else {
            ++it;
        }
    }
}

void IntentsEngine::reconcile_open_after_registry_change_locked(
    std::uint64_t now_ms, std::vector<ResolvedEvent>& resolved_out) {
    std::vector<std::pair<std::string, ErrorCode>> to_end;
    for (auto& [h, r] : open_requests_) {
        if (!requester_allowed_locked(r.intent, r.requester)) {
            to_end.emplace_back(h, ErrorCode::Unavailable);
            continue;
        }
        if (r.kind == RequestKind::General && !requester_declares_use_locked(r.requester, r.intent)) {
            to_end.emplace_back(h, ErrorCode::NotDeclared);
            continue;
        }
        r.candidate_providers = resolve_providers_locked(r.intent);
        if (r.target_provider.has_value()) {
            const bool still_there = std::find(r.candidate_providers.begin(), r.candidate_providers.end(),
                                               *r.target_provider) != r.candidate_providers.end();
            if (!still_there) {
                to_end.emplace_back(h, ErrorCode::Unavailable);
            }
        }
    }

    for (const auto& [h, code] : to_end) {
        IntentOutcome out;
        out.approved = false;
        out.resolution = ResolutionKind::Failed;
        out.error_code = code;
        out.error_message = (code == ErrorCode::NotDeclared)
                                ? "requester no longer declares intent"
                                : "intent is no longer allowed or provider removed";
        settle_open_locked(h, std::move(out), now_ms, resolved_out);
    }
}

RegisterPresenterResult IntentsEngine::register_presenter(const std::string& caller_id,
                                                          const RegisterPresenterArgs& args) {
    RegisterPresenterResult res;
    if (caller_id.empty()) {
        res.failure = {ErrorCode::Unauthorised, "missing caller identity"};
        return res;
    }
    // [G985] Only the instance the configuration names presents, whoever asks first.
    if (!cfg_.binding.has_value() || caller_id != cfg_.binding->presenter) {
        res.failure = {ErrorCode::Unauthorised, "only the configured presenter may register"};
        return res;
    }
    // [G985] Who may ask a confirmation is the configuration's, not the presenter's.
    if (!args.restricted_intents.empty()) {
        res.failure = {ErrorCode::BadRequest,
                       "restricted_intents is not accepted: the module's configuration binds them"};
        return res;
    }

    std::vector<ResolvedEvent> resolved_evs;
    {
        std::lock_guard<std::mutex> lock(mu_);
        const std::uint64_t now_ms = clock_();
        sweep_expired_locked(now_ms, resolved_evs);

        // Validate reserved prefix (e.g. "basecamp."); never "logos."
        std::string prefix;
        if (args.reserved_prefix.has_value() && !args.reserved_prefix->empty()) {
            prefix = *args.reserved_prefix;
            if (prefix.size() < 2u || prefix.back() != '.' || intents::isPlatformName(prefix)) {
                res.failure = {ErrorCode::BadRequest, "invalid reserved_prefix"};
                return res;
            }
        }

        std::set<std::string> provides;
        for (const auto& p : args.provides) {
            if (!intents::isValidName(p)) {
                res.failure = {ErrorCode::BadRequest, "invalid intent name in provides"};
                return res;
            }
            provides.insert(p);
        }
        // The presenter always handles Basecamp's built-in confirmation intents by default.
        provides.insert(kIntentConfirmInstall);
        provides.insert(kIntentConfirmUpgrade);
        provides.insert(kIntentConfirmUninstall);

        std::set<std::string> uses;
        for (const auto& u : args.uses) {
            if (!intents::isValidName(u)) {
                res.failure = {ErrorCode::BadRequest, "invalid intent name in uses"};
                return res;
            }
            uses.insert(u);
        }

        if (!presenter_claimed_ || !is_presenter_locked(caller_id, args.secret)) {
            // [G985; Fable's intents settings, condition 2] The configured presenter registers
            // again without its secret (a Basecamp restarted on a running node has none): it
            // gets a new secret, the old one stops working, and every pending request is
            // cancelled, never approved.
            if (presenter_claimed_) {
                std::vector<std::string> pending;
                for (const auto& [h, r] : open_requests_) pending.push_back(h);
                for (const auto& h : pending) {
                    IntentOutcome out;
                    out.approved = false;
                    out.resolution = ResolutionKind::Cancelled;
                    out.error_code = ErrorCode::Unavailable;
                    out.error_message = "the presenter registered again; the request was cancelled";
                    settle_open_locked(h, std::move(out), now_ms, resolved_evs);
                }
            }
            presenter_claimed_ = true;
            presenter_caller_id_ = caller_id;
            presenter_secret_ = id_fn_() + id_fn_();
        }
        presenter_display_name_ = clip(intents::displaySafe(args.display_name), 128u);
        reserved_prefix_ = std::move(prefix);
        presenter_provides_ = std::move(provides);
        presenter_uses_ = std::move(uses);

        // Strip any package-provided intents that now collide with the reserved prefix.
        if (!reserved_prefix_.empty()) {
            for (auto& [mod, rec] : handlers_) {
                for (auto it = rec.provides.begin(); it != rec.provides.end();) {
                    if (is_reserved_namespace_locked(*it)) {
                        it = rec.provides.erase(it);
                    } else {
                        ++it;
                    }
                }
            }
        }

        reconcile_open_after_registry_change_locked(now_ms, resolved_evs);

        res.ok = true;
        res.presenter_id = presenter_caller_id_;
        res.secret = presenter_secret_;
    }

    emit_events(std::nullopt, resolved_evs);
    return res;
}

RegisterHandlerResult IntentsEngine::register_handler(const std::string& caller_id,
                                                      const RegisterHandlerArgs& args) {
    RegisterHandlerResult res;
    if (caller_id.empty() || !intents::isValidPackageName(args.module_name)) {
        res.failure = {ErrorCode::BadRequest, "invalid module_name"};
        return res;
    }

    std::vector<ResolvedEvent> resolved_evs;
    {
        std::lock_guard<std::mutex> lock(mu_);
        const std::uint64_t now_ms = clock_();
        sweep_expired_locked(now_ms, resolved_evs);

        const bool by_presenter = is_presenter_locked(caller_id, args.secret);
        const bool by_self = (caller_id == args.module_name);
        if (!by_presenter && !by_self) {
            res.failure = {ErrorCode::Unauthorised,
                           "only the presenter or the module itself may register its handler"};
            return res;
        }
        if (presenter_claimed_ && args.module_name == presenter_caller_id_ && !by_presenter) {
            res.failure = {ErrorCode::Unauthorised, "cannot overwrite presenter identity"};
            return res;
        }

        if (args.provides.size() > cfg_.max_entries_per_handler ||
            args.uses.size() > cfg_.max_entries_per_handler) {
            res.failure = {ErrorCode::BadRequest, "handler exceeds maximum 64 provides/uses entries"};
            return res;
        }

        HandlerRecord rec;
        rec.module_name = args.module_name;
        rec.display_name = clip(intents::displaySafe(args.display_name), 128u);
        rec.icon_source = args.icon_source.has_value() ? clip(intents::displaySafe(*args.icon_source), 512u) : "";

        for (const auto& decl : args.provides) {
            if (!intents::isValidName(decl.intent)) {
                res.failure = {ErrorCode::BadRequest, "invalid intent name in provides"};
                return res;
            }
            if (is_reserved_namespace_locked(decl.intent)) {
                res.failure = {ErrorCode::Unauthorised, "intent belongs to a reserved namespace"};
                return res;
            }
            rec.provides.insert(decl.intent);
        }
        for (const auto& u : args.uses) {
            if (!intents::isValidName(u)) {
                res.failure = {ErrorCode::BadRequest, "invalid intent name in uses"};
                return res;
            }
            rec.uses.insert(u);
        }

        rec.revision = ++next_revision_;
        handlers_[args.module_name] = std::move(rec);
        reconcile_open_after_registry_change_locked(now_ms, resolved_evs);

        res.ok = true;
        res.registered = true;
        res.revision = next_revision_;
    }

    emit_events(std::nullopt, resolved_evs);
    return res;
}

UnregisterHandlerResult IntentsEngine::unregister_handler(const std::string& caller_id,
                                                          const std::string& module_name,
                                                          const std::optional<std::string>& secret) {
    UnregisterHandlerResult res;
    if (caller_id.empty() || !intents::isValidPackageName(module_name)) {
        res.failure = {ErrorCode::BadRequest, "invalid module_name"};
        return res;
    }

    std::vector<ResolvedEvent> resolved_evs;
    {
        std::lock_guard<std::mutex> lock(mu_);
        const std::uint64_t now_ms = clock_();
        sweep_expired_locked(now_ms, resolved_evs);

        const bool by_presenter = is_presenter_locked(caller_id, secret);
        const bool by_self = (caller_id == module_name);
        if (!by_presenter && !by_self) {
            res.failure = {ErrorCode::Unauthorised,
                           "only the presenter or the module itself may unregister its handler"};
            return res;
        }

        const auto it = handlers_.find(module_name);
        if (it == handlers_.end()) {
            res.ok = true;
            res.removed = false;
            return res;
        }
        handlers_.erase(it);
        reconcile_open_after_registry_change_locked(now_ms, resolved_evs);

        res.ok = true;
        res.removed = true;
    }

    emit_events(std::nullopt, resolved_evs);
    return res;
}

InvokeResult IntentsEngine::invoke_intent(const std::string& caller_id,
                                          const InvokeIntentArgs& args) {
    InvokeResult res;
    if (caller_id.empty()) {
        res.failure = {ErrorCode::Unauthorised, "missing caller identity"};
        return res;
    }
    if (!intents::isValidName(args.intent)) {
        res.failure = {ErrorCode::BadRequest, "invalid intent name"};
        return res;
    }
    if (args.params_cbor.has_value() && args.params_cbor->size() > cfg_.max_payload_bytes) {
        res.failure = {ErrorCode::BadRequest, "params_cbor exceeds 1 MiB limit"};
        return res;
    }

    std::optional<RequestedEvent> req_ev;
    std::vector<ResolvedEvent> resolved_evs;
    {
        std::lock_guard<std::mutex> lock(mu_);
        const std::uint64_t now_ms = clock_();
        sweep_expired_locked(now_ms, resolved_evs);

        if (!presenter_claimed_) {
            res.failure = {ErrorCode::Unavailable, "no presenter has claimed intents_module"};
            return res;
        }
        if (!requester_declares_use_locked(caller_id, args.intent)) {
            res.failure = {ErrorCode::NotDeclared, "caller has not declared use of this intent"};
            return res;
        }
        if (!requester_allowed_locked(args.intent, caller_id)) {
            res.failure = {ErrorCode::Unauthorised, "caller is not permitted to invoke this restricted intent"};
            return res;
        }
        if (!admit_rate_locked(caller_id, now_ms)) {
            res.failure = {ErrorCode::RateLimited, "caller exceeded intent request rate limit"};
            return res;
        }

        std::size_t open_for_caller = 0;
        for (const auto& [h, r] : open_requests_) {
            if (r.requester == caller_id) ++open_for_caller;
        }
        if (open_for_caller >= cfg_.max_open_per_requester ||
            open_requests_.size() >= cfg_.max_open_total) {
            res.failure = {ErrorCode::RateLimited, "open intent request limit reached"};
            return res;
        }

        auto candidates = resolve_providers_locked(args.intent);
        if (args.target_provider.has_value()) {
            if (std::find(candidates.begin(), candidates.end(), *args.target_provider) == candidates.end()) {
                res.failure = {ErrorCode::Unavailable, "requested target_provider does not provide this intent"};
                return res;
            }
            candidates = {*args.target_provider};
        }

        OpenRequest req;
        req.handle = id_fn_();
        req.receipt = id_fn_();
        req.intent = args.intent;
        req.requester = caller_id;
        req.kind = RequestKind::General;
        req.candidate_providers = std::move(candidates);
        req.target_provider = args.target_provider;
        req.created_ms = now_ms;
        req.params_cbor = args.params_cbor;

        RequestedEvent ev;
        ev.handle = req.handle;
        ev.intent = req.intent;
        ev.requester = req.requester;
        ev.kind = req.kind;
        ev.created_ms = now_ms;
        req_ev = std::move(ev);

        res.ok = true;
        res.handle = req.handle;
        res.receipt = req.receipt;
        res.state = RequestState::Pending;

        open_requests_.emplace(req.handle, std::move(req));
    }

    emit_events(req_ev, resolved_evs);
    return res;
}

InvokeResult IntentsEngine::submit_confirmation(const std::string& caller_id,
                                                const std::string& intent_name,
                                                RequestKind kind,
                                                OpenRequest req) {
    InvokeResult res;
    if (caller_id.empty()) {
        res.failure = {ErrorCode::Unauthorised, "missing caller identity"};
        return res;
    }

    std::optional<RequestedEvent> req_ev;
    std::vector<ResolvedEvent> resolved_evs;
    {
        std::lock_guard<std::mutex> lock(mu_);
        const std::uint64_t now_ms = clock_();
        sweep_expired_locked(now_ms, resolved_evs);

        if (!presenter_claimed_) {
            res.failure = {ErrorCode::Unavailable, "no presenter has claimed intents_module"};
            return res;
        }
        if (!requester_allowed_locked(intent_name, caller_id)) {
            res.failure = {ErrorCode::Unauthorised,
                           "caller is not permitted to request this confirmation intent"};
            return res;
        }
        if (!admit_rate_locked(caller_id, now_ms)) {
            res.failure = {ErrorCode::RateLimited, "caller exceeded intent request rate limit"};
            return res;
        }

        std::size_t open_for_caller = 0;
        for (const auto& [h, r] : open_requests_) {
            if (r.requester == caller_id) ++open_for_caller;
        }
        if (open_for_caller >= cfg_.max_open_per_requester ||
            open_requests_.size() >= cfg_.max_open_total) {
            res.failure = {ErrorCode::RateLimited, "open intent request limit reached"};
            return res;
        }

        req.handle = id_fn_();
        req.receipt = id_fn_();
        req.intent = intent_name;
        req.requester = caller_id;
        req.kind = kind;
        req.candidate_providers = {presenter_caller_id_};
        req.target_provider = presenter_caller_id_;
        req.created_ms = now_ms;
        if (req.summary.has_value()) {
            req.summary = clip(intents::displaySafe(*req.summary), 512u);
        }

        RequestedEvent ev;
        ev.handle = req.handle;
        ev.intent = req.intent;
        ev.requester = req.requester;
        ev.kind = req.kind;
        ev.created_ms = now_ms;
        req_ev = std::move(ev);

        res.ok = true;
        res.handle = req.handle;
        res.receipt = req.receipt;
        res.state = RequestState::Pending;

        open_requests_.emplace(req.handle, std::move(req));
    }

    emit_events(req_ev, resolved_evs);
    return res;
}

InvokeResult IntentsEngine::confirm_install(const std::string& caller_id,
                                            const ConfirmInstallArgs& args) {
    OpenRequest req;
    req.package_name = args.package_name;
    req.version = args.version;
    req.signer_kid = args.signer_kid;
    req.permissions = args.requested_permissions;
    req.summary = args.summary;
    req.source = args.source;
    return submit_confirmation(caller_id, kIntentConfirmInstall, RequestKind::ConfirmInstall, std::move(req));
}

InvokeResult IntentsEngine::confirm_upgrade(const std::string& caller_id,
                                            const ConfirmUpgradeArgs& args) {
    OpenRequest req;
    req.package_name = args.package_name;
    req.from_version = args.from_version;
    req.version = args.to_version;
    req.signer_kid = args.signer_kid;
    req.permissions = args.added_permissions;
    req.summary = args.summary;
    req.source = args.source;
    return submit_confirmation(caller_id, kIntentConfirmUpgrade, RequestKind::ConfirmUpgrade, std::move(req));
}

InvokeResult IntentsEngine::confirm_uninstall(const std::string& caller_id,
                                              const ConfirmUninstallArgs& args) {
    OpenRequest req;
    req.package_name = args.package_name;
    req.version = args.version;
    req.summary = args.summary;
    return submit_confirmation(caller_id, kIntentConfirmUninstall, RequestKind::ConfirmUninstall, std::move(req));
}

RespondIntentResult IntentsEngine::respond_intent(const std::string& caller_id,
                                                  const RespondIntentArgs& args) {
    RespondIntentResult res;
    if (caller_id.empty() || args.handle.empty()) {
        res.failure = {ErrorCode::BadRequest, "invalid caller or handle"};
        return res;
    }
    if (args.result_cbor.has_value() && args.result_cbor->size() > cfg_.max_payload_bytes) {
        res.failure = {ErrorCode::BadRequest, "result_cbor exceeds 1 MiB limit"};
        return res;
    }

    std::vector<ResolvedEvent> resolved_evs;
    {
        std::lock_guard<std::mutex> lock(mu_);
        const std::uint64_t now_ms = clock_();
        sweep_expired_locked(now_ms, resolved_evs);

        const auto it = open_requests_.find(args.handle);
        if (it == open_requests_.end()) {
            res.failure = {ErrorCode::UnknownHandle, "no open intent with this handle"};
            return res;
        }

        const OpenRequest& req = it->second;
        const bool by_presenter = is_presenter_locked(caller_id, args.secret);
        const bool is_candidate_provider =
            std::find(req.candidate_providers.begin(), req.candidate_providers.end(), caller_id) !=
            req.candidate_providers.end();

        // Confirmation intents may ONLY be answered by the attested presenter with its secret.
        if (is_confirmation_intent(req.intent)) {
            if (!by_presenter) {
                res.failure = {ErrorCode::Unauthorised,
                               "only the attested presenter may respond to confirmation intents"};
                return res;
            }
        } else {
            if (!by_presenter && !is_candidate_provider) {
                res.failure = {ErrorCode::Unauthorised,
                               "caller is neither the presenter nor an eligible provider for this intent"};
                return res;
            }
        }

        IntentOutcome outcome;
        outcome.approved = args.approved;
        outcome.responder = caller_id;
        if (args.approved) {
            outcome.resolution = ResolutionKind::Approved;
            outcome.result_cbor = args.result_cbor;
        } else {
            const ErrorCode norm = normalize_provider_error(false, args.error_code);
            outcome.resolution = (norm == ErrorCode::Cancelled) ? ResolutionKind::Denied
                                                                : ResolutionKind::Failed;
            outcome.error_code = norm;
            if (args.error_message.has_value() && !args.error_message->empty()) {
                outcome.error_message = clip(intents::displaySafe(*args.error_message), 256u);
            }
        }

        settle_open_locked(args.handle, std::move(outcome), now_ms, resolved_evs);
        res.ok = true;
        res.accepted = true;
    }

    emit_events(std::nullopt, resolved_evs);
    return res;
}

ListPendingResult IntentsEngine::list_pending_intents(const std::string& caller_id,
                                                      const std::optional<std::string>& secret,
                                                      const std::optional<std::string>& intent_filter) {
    ListPendingResult res;
    if (caller_id.empty()) {
        res.failure = {ErrorCode::Unauthorised, "missing caller identity"};
        return res;
    }

    std::vector<ResolvedEvent> resolved_evs;
    {
        std::lock_guard<std::mutex> lock(mu_);
        const std::uint64_t now_ms = clock_();
        sweep_expired_locked(now_ms, resolved_evs);

        const bool by_presenter = is_presenter_locked(caller_id, secret);
        if (secret.has_value() && !by_presenter) {
            res.failure = {ErrorCode::Unauthorised, "invalid presenter secret"};
            return res;
        }

        for (const auto& [h, r] : open_requests_) {
            if (intent_filter.has_value() && !intent_filter->empty() && r.intent != *intent_filter) {
                continue;
            }
            const bool is_candidate =
                std::find(r.candidate_providers.begin(), r.candidate_providers.end(), caller_id) !=
                r.candidate_providers.end();
            // Principal isolation: presenter sees all pending intents; requesters see their own;
            // non-confirmation providers see pending requests targeting them.
            if (!by_presenter && r.requester != caller_id &&
                !(is_candidate && !is_confirmation_intent(r.intent))) {
                continue;
            }

            PendingIntentItem item;
            item.handle = r.handle;
            item.intent = r.intent;
            item.requester = r.requester;
            item.kind = r.kind;
            item.candidate_providers = r.candidate_providers;
            item.created_ms = r.created_ms;
            item.params_cbor = r.params_cbor;
            item.package_name = r.package_name;
            item.version = r.version;
            item.from_version = r.from_version;
            item.signer_kid = r.signer_kid;
            item.permissions = r.permissions;
            item.summary = r.summary;
            item.source = r.source;
            res.items.push_back(std::move(item));
        }

        std::sort(res.items.begin(), res.items.end(), [](const PendingIntentItem& a, const PendingIntentItem& b) {
            if (a.created_ms != b.created_ms) return a.created_ms < b.created_ms;
            return a.handle < b.handle;
        });

        res.ok = true;
    }

    emit_events(std::nullopt, resolved_evs);
    return res;
}

GetResultOutput IntentsEngine::get_intent_result(const std::string& caller_id,
                                                 const std::string& handle,
                                                 const std::string& receipt) {
    GetResultOutput res;
    if (caller_id.empty() || handle.empty() || receipt.empty()) {
        res.failure = {ErrorCode::UnknownHandle, "unknown handle"};
        return res;
    }

    std::vector<ResolvedEvent> resolved_evs;
    {
        std::lock_guard<std::mutex> lock(mu_);
        const std::uint64_t now_ms = clock_();
        sweep_expired_locked(now_ms, resolved_evs);

        if (const auto it = open_requests_.find(handle); it != open_requests_.end()) {
            if (it->second.requester != caller_id || !constant_time_eq(it->second.receipt, receipt)) {
                res.failure = {ErrorCode::UnknownHandle, "unknown handle"};
                return res;
            }
            res.ok = true;
            res.state = RequestState::Pending;
        } else if (const auto sit = settled_results_.find(handle); sit != settled_results_.end()) {
            if (sit->second.requester != caller_id || !constant_time_eq(sit->second.receipt, receipt)) {
                res.failure = {ErrorCode::UnknownHandle, "unknown handle"};
                return res;
            }
            res.ok = true;
            res.state = RequestState::Resolved;
            res.outcome = sit->second.outcome;
        } else {
            res.failure = {ErrorCode::UnknownHandle, "unknown handle"};
        }
    }

    emit_events(std::nullopt, resolved_evs);
    return res;
}

CancelIntentResult IntentsEngine::cancel_intent(const std::string& caller_id,
                                                const std::string& handle,
                                                const std::string& receipt) {
    CancelIntentResult res;
    if (caller_id.empty() || handle.empty() || receipt.empty()) {
        res.ok = true;
        res.cancelled = false;
        return res;
    }

    std::vector<ResolvedEvent> resolved_evs;
    {
        std::lock_guard<std::mutex> lock(mu_);
        const std::uint64_t now_ms = clock_();
        sweep_expired_locked(now_ms, resolved_evs);

        if (const auto it = open_requests_.find(handle); it != open_requests_.end()) {
            if (it->second.requester != caller_id || !constant_time_eq(it->second.receipt, receipt)) {
                res.ok = true;
                res.cancelled = false;
            } else {
                ResolvedEvent ev;
                ev.handle = it->second.handle;
                ev.intent = it->second.intent;
                ev.resolution = ResolutionKind::Cancelled;
                ev.settled_ms = now_ms;
                resolved_evs.push_back(std::move(ev));
                open_requests_.erase(it);
                res.ok = true;
                res.cancelled = true;
            }
        } else if (const auto sit = settled_results_.find(handle); sit != settled_results_.end()) {
            if (sit->second.requester != caller_id || !constant_time_eq(sit->second.receipt, receipt)) {
                res.ok = true;
                res.cancelled = false;
            } else {
                settled_results_.erase(sit);
                res.ok = true;
                res.cancelled = true;
            }
        } else {
            res.ok = true;
            res.cancelled = false;
        }
    }

    emit_events(std::nullopt, resolved_evs);
    return res;
}

void IntentsEngine::sweep_expired() {
    std::vector<ResolvedEvent> resolved_evs;
    {
        std::lock_guard<std::mutex> lock(mu_);
        sweep_expired_locked(clock_(), resolved_evs);
    }
    emit_events(std::nullopt, resolved_evs);
}

}  // namespace logos_intents
