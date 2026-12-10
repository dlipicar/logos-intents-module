// lcn_intents_module.cpp: Logos Core C++20 module provider for `intents_module`.
//
// Runs under `placement: "sandbox"` with `permissions: []` (zero OS network,
// zero filesystem I/O, zero process spawn). Exposes typed CBOR methods and
// map-valued events (`intents.intent_requested_event`,
// `intents.intent_resolved_event`; [SPEC INTERFACE §1.5]) that carry no
// secret ([G986]).

#include "intents_module.hpp"

#include "intent_rules.h"
#include "lcn_intents_engine.hpp"

#include <logos/sdk/cbor.hpp>

#include <algorithm>
#include <cstdint>
#include <memory>
#include <optional>
#include <string>
#include <utility>
#include <vector>

namespace {

using namespace logos::sdk;
using logos::module::IntentsModuleBase;

::intents::Error_code to_cddl_error(logos_intents::ErrorCode code) noexcept {
    switch (code) {
        case logos_intents::ErrorCode::NotDeclared:
            return ::intents::Error_code::Not_declared;
        case logos_intents::ErrorCode::Unavailable:
            return ::intents::Error_code::Unavailable;
        case logos_intents::ErrorCode::BadRequest:
            return ::intents::Error_code::Bad_request;
        case logos_intents::ErrorCode::Cancelled:
            return ::intents::Error_code::Cancelled;
        case logos_intents::ErrorCode::Timeout:
            return ::intents::Error_code::Timeout;
        case logos_intents::ErrorCode::Failed:
            return ::intents::Error_code::Failed;
        case logos_intents::ErrorCode::Unauthorised:
            return ::intents::Error_code::Unauthorised;
        case logos_intents::ErrorCode::AlreadyClaimed:
            return ::intents::Error_code::Already_claimed;
        case logos_intents::ErrorCode::UnknownHandle:
            return ::intents::Error_code::Unknown_handle;
        case logos_intents::ErrorCode::RateLimited:
            return ::intents::Error_code::Rate_limited;
        case logos_intents::ErrorCode::None:
            return ::intents::Error_code::Failed;
    }
    return ::intents::Error_code::Failed;
}

logos_intents::ErrorCode from_cddl_error(::intents::Error_code code) noexcept {
    switch (code) {
        case ::intents::Error_code::Not_declared:
            return logos_intents::ErrorCode::NotDeclared;
        case ::intents::Error_code::Unavailable:
            return logos_intents::ErrorCode::Unavailable;
        case ::intents::Error_code::Bad_request:
            return logos_intents::ErrorCode::BadRequest;
        case ::intents::Error_code::Cancelled:
            return logos_intents::ErrorCode::Cancelled;
        case ::intents::Error_code::Timeout:
            return logos_intents::ErrorCode::Timeout;
        case ::intents::Error_code::Failed:
            return logos_intents::ErrorCode::Failed;
        case ::intents::Error_code::Unauthorised:
            return logos_intents::ErrorCode::Unauthorised;
        case ::intents::Error_code::Already_claimed:
            return logos_intents::ErrorCode::AlreadyClaimed;
        case ::intents::Error_code::Unknown_handle:
            return logos_intents::ErrorCode::UnknownHandle;
        case ::intents::Error_code::Rate_limited:
            return logos_intents::ErrorCode::RateLimited;
    }
    return logos_intents::ErrorCode::Failed;
}

::intents::Request_state to_cddl_state(logos_intents::RequestState s) noexcept {
    return (s == logos_intents::RequestState::Pending) ? ::intents::Request_state::Pending
                                                       : ::intents::Request_state::Resolved;
}

// [BC-C3] The request's `source` and the pending item's, field for field (the
// `kind: "lgx"` literal has no member).
std::optional<logos_intents::PackageSource> from_cddl_source(
    const std::optional<::intents::Package_source>& s) {
    if (!s.has_value()) return std::nullopt;
    return logos_intents::PackageSource{s->storage, s->object, s->provenance_object};
}

std::optional<::intents::Package_source> to_cddl_source(
    const std::optional<logos_intents::PackageSource>& s) {
    if (!s.has_value()) return std::nullopt;
    ::intents::Package_source out;
    out.storage = s->storage;
    out.object = s->object;
    out.provenance_object = s->provenance_object;
    return out;
}

::intents::Request_kind to_cddl_kind(logos_intents::RequestKind k) noexcept {
    switch (k) {
        case logos_intents::RequestKind::ConfirmInstall:
            return ::intents::Request_kind::Confirm_install;
        case logos_intents::RequestKind::ConfirmUpgrade:
            return ::intents::Request_kind::Confirm_upgrade;
        case logos_intents::RequestKind::ConfirmUninstall:
            return ::intents::Request_kind::Confirm_uninstall;
        case logos_intents::RequestKind::General:
            return ::intents::Request_kind::General;
    }
    return ::intents::Request_kind::General;
}

::intents::Resolution_kind to_cddl_resolution(logos_intents::ResolutionKind r) noexcept {
    switch (r) {
        case logos_intents::ResolutionKind::Approved:
            return ::intents::Resolution_kind::Approved;
        case logos_intents::ResolutionKind::Denied:
            return ::intents::Resolution_kind::Denied;
        case logos_intents::ResolutionKind::Cancelled:
            return ::intents::Resolution_kind::Cancelled;
        case logos_intents::ResolutionKind::Expired:
            return ::intents::Resolution_kind::Expired;
        case logos_intents::ResolutionKind::Failed:
            return ::intents::Resolution_kind::Failed;
    }
    return ::intents::Resolution_kind::Failed;
}

::intents::Failure to_cddl_failure(const logos_intents::Failure& f) {
    ::intents::Failure out;
    out.code = to_cddl_error(f.code);
    if (!f.detail.empty()) {
        out.detail = f.detail.size() > 256u ? f.detail.substr(0, 256u) : f.detail;
    }
    return out;
}

// Extracts the Runtime-attested caller identity from Invocation.
std::string attested_caller_id(const Invocation& inv) {
    auto caller = inv.caller();
    if (!caller) return {};
    if (caller->kind == CallerKind::Module && caller->module_instance.has_value()) {
        return *caller->module_instance;
    }
    if (caller->kind == CallerKind::SystemService) {
        return "system:" + caller->runtime_instance;
    }
    return {};
}

bool validate_optional_cbor(const std::optional<std::vector<std::uint8_t>>& bytes) {
    if (!bytes.has_value() || bytes->empty()) return true;
    auto decoded = cbor::decode(*bytes);
    return decoded.has_value();
}

template <class Resp, class OkArm, class FailArm>
Resp pack_invoke_result(const logos_intents::InvokeResult& r) {
    Resp resp;
    if (!r.ok) {
        FailArm fail;
        fail.failure = to_cddl_failure(r.failure);
        resp.arm = std::move(fail);
        return resp;
    }
    OkArm ok;
    ok.handle = r.handle;
    ok.receipt = r.receipt;
    ok.state = to_cddl_state(r.state);
    resp.arm = std::move(ok);
    return resp;
}

// [G985] The module's configuration (`contracts/intents_config.cddl`, root `intents_config.config`):
// protected input, which the SDK checked against that schema before `create` runs. The
// module cannot start without one.
//
// [G985; Fable's Stage 2 review, intents smaller points, and the shell's own intents, condition (D)]
// Refused at init as well: a name of the `system:` form, which is this module's identity of a system
// service (`identity_of`) and never an instance a configuration names; and a presenter that is also a
// confirmation requester, since the instance that answers a confirmation never asks one.
::logos::sdk::Result<logos_intents::EngineConfig> engine_config_of(const ::intents_config::Config& config) {
    const auto refused = [](const std::string& why) {
        return ::logos::sdk::unexpected(
            ::logos::sdk::Failure(::logos::sdk::ErrorCode::InvalidParams, why));
    };
    const auto system_form = [](const std::string& name) { return name.rfind("system:", 0) == 0; };
    if (system_form(config.presenter)) {
        return refused("presenter: " + config.presenter + " is a system service's identity, not an instance");
    }
    logos_intents::PresenterBinding binding;
    binding.presenter = config.presenter;
    for (const auto& r : config.confirm_requesters) {
        if (system_form(r)) {
            return refused("confirm_requesters: " + r + " is a system service's identity, not an instance");
        }
        if (r == config.presenter) {
            return refused("confirm_requesters names the presenter " + r +
                           ": the instance that answers a confirmation never asks one");
        }
    }
    binding.confirm_requesters.insert(config.confirm_requesters.begin(), config.confirm_requesters.end());
    if (config.restricted_intents.has_value()) {
        for (const auto& r : *config.restricted_intents) {
            // The three confirmations have their own list; an intent is named once.
            const bool system_requester =
                std::any_of(r.requesters.begin(), r.requesters.end(), system_form);
            if (!intents::isValidName(r.intent) || logos_intents::is_confirmation_intent(r.intent) ||
                binding.restricted.count(r.intent) > 0u || r.requesters.empty() || system_requester) {
                return ::logos::sdk::unexpected(::logos::sdk::Failure(
                    ::logos::sdk::ErrorCode::InvalidParams,
                    "restricted_intents: " + r.intent +
                        " is not a valid, other, once-named intent with at least one requester, "
                        "none of the system: form"));
            }
            binding.restricted[r.intent].insert(r.requesters.begin(), r.requesters.end());
        }
    }
    logos_intents::EngineConfig cfg;
    cfg.binding = std::move(binding);
    return cfg;
}

class IntentsModule final : public IntentsModuleBase {
public:
    IntentsModule(Services services, logos_intents::EngineConfig config)
        : services_(services),
          engine_(make_callbacks(services_), {}, {}, std::move(config)) {}

    void destroy() noexcept override {}

    Result<::intents::Register_presenter_response> register_presenter(
        Invocation& inv, const ::intents::Register_presenter_request& req) override {
        logos_intents::RegisterPresenterArgs args;
        args.display_name = req.display_name;
        args.reserved_prefix = req.reserved_prefix;
        if (req.provides.has_value()) args.provides = *req.provides;
        if (req.uses.has_value()) args.uses = *req.uses;
        if (req.restricted_intents.has_value()) {
            for (const auto& r : *req.restricted_intents) {
                args.restricted_intents.push_back(logos_intents::IntentRestriction{
                    .intent = r.intent,
                    .allowed_requesters = r.allowed_requesters,
                });
            }
        }
        args.secret = req.secret;

        const auto r = engine_.register_presenter(attested_caller_id(inv), args);
        ::intents::Register_presenter_response resp;
        if (!r.ok) {
            ::intents::Register_presenter_response_AR_Map_failure fail;
            fail.failure = to_cddl_failure(r.failure);
            resp.arm = std::move(fail);
            return resp;
        }
        ::intents::Register_presenter_response_AR_Map_presenter_id_secret ok;
        ok.presenter_id = r.presenter_id;
        ok.secret = r.secret;
        resp.arm = std::move(ok);
        return resp;
    }

    Result<::intents::Register_handler_response> register_handler(
        Invocation& inv, const ::intents::Register_handler_request& req) override {
        logos_intents::RegisterHandlerArgs args;
        args.module_name = req.module_name;
        args.display_name = req.display_name;
        args.icon_source = req.icon_source;
        for (const auto& d : req.provides) {
            args.provides.push_back(logos_intents::IntentDeclaration{
                .intent = d.intent,
                .handoff = d.handoff.value_or(false),
                .web = d.web.value_or(false),
            });
        }
        args.uses = req.uses;
        args.secret = req.secret;

        const auto r = engine_.register_handler(attested_caller_id(inv), args);
        ::intents::Register_handler_response resp;
        if (!r.ok) {
            ::intents::Register_handler_response_AR_Map_failure fail;
            fail.failure = to_cddl_failure(r.failure);
            resp.arm = std::move(fail);
            return resp;
        }
        ::intents::Register_handler_response_AR_Map_registered_revision ok;
        ok.registered = r.registered;
        ok.revision = r.revision;
        resp.arm = std::move(ok);
        return resp;
    }

    Result<::intents::Unregister_handler_response> unregister_handler(
        Invocation& inv, const ::intents::Unregister_handler_request& req) override {
        const auto r = engine_.unregister_handler(attested_caller_id(inv), req.module_name, req.secret);
        ::intents::Unregister_handler_response resp;
        if (!r.ok) {
            ::intents::Unregister_handler_response_AR_Map_failure fail;
            fail.failure = to_cddl_failure(r.failure);
            resp.arm = std::move(fail);
            return resp;
        }
        ::intents::Unregister_handler_response_AR_Map_removed ok;
        ok.removed = r.removed;
        resp.arm = std::move(ok);
        return resp;
    }

    Result<::intents::Invoke_intent_response> invoke_intent(
        Invocation& inv, const ::intents::Invoke_intent_request& req) override {
        if (!validate_optional_cbor(req.params_cbor)) {
            ::intents::Invoke_intent_response resp;
            ::intents::Invoke_intent_response_AR_Map_failure fail;
            fail.failure.code = ::intents::Error_code::Bad_request;
            fail.failure.detail = "params_cbor is not deterministic CBOR";
            resp.arm = std::move(fail);
            return resp;
        }
        logos_intents::InvokeIntentArgs args;
        args.intent = req.intent;
        args.params_cbor = req.params_cbor;
        args.target_provider = req.target_provider;
        const auto r = engine_.invoke_intent(attested_caller_id(inv), args);
        return pack_invoke_result<::intents::Invoke_intent_response,
                                  ::intents::Invoke_intent_response_AR_Map_handle_receipt_state,
                                  ::intents::Invoke_intent_response_AR_Map_failure>(r);
    }

    Result<::intents::Confirm_install_response> confirm_install(
        Invocation& inv, const ::intents::Confirm_install_request& req) override {
        logos_intents::ConfirmInstallArgs args;
        args.package_name = req.package_name;
        args.version = req.version;
        args.signer_kid = req.signer_kid;
        if (req.requested_permissions.has_value()) args.requested_permissions = *req.requested_permissions;
        args.summary = req.summary;
        args.source = from_cddl_source(req.source);
        const auto r = engine_.confirm_install(attested_caller_id(inv), args);
        return pack_invoke_result<::intents::Confirm_install_response,
                                  ::intents::Confirm_install_response_AR_Map_handle_receipt_state,
                                  ::intents::Confirm_install_response_AR_Map_failure>(r);
    }

    Result<::intents::Confirm_upgrade_response> confirm_upgrade(
        Invocation& inv, const ::intents::Confirm_upgrade_request& req) override {
        logos_intents::ConfirmUpgradeArgs args;
        args.package_name = req.package_name;
        args.from_version = req.from_version;
        args.to_version = req.to_version;
        args.signer_kid = req.signer_kid;
        if (req.added_permissions.has_value()) args.added_permissions = *req.added_permissions;
        args.summary = req.summary;
        args.source = from_cddl_source(req.source);
        const auto r = engine_.confirm_upgrade(attested_caller_id(inv), args);
        return pack_invoke_result<::intents::Confirm_upgrade_response,
                                  ::intents::Confirm_upgrade_response_AR_Map_handle_receipt_state,
                                  ::intents::Confirm_upgrade_response_AR_Map_failure>(r);
    }

    Result<::intents::Confirm_uninstall_response> confirm_uninstall(
        Invocation& inv, const ::intents::Confirm_uninstall_request& req) override {
        logos_intents::ConfirmUninstallArgs args;
        args.package_name = req.package_name;
        args.version = req.version;
        args.summary = req.summary;
        const auto r = engine_.confirm_uninstall(attested_caller_id(inv), args);
        return pack_invoke_result<::intents::Confirm_uninstall_response,
                                  ::intents::Confirm_uninstall_response_AR_Map_handle_receipt_state,
                                  ::intents::Confirm_uninstall_response_AR_Map_failure>(r);
    }

    Result<::intents::Respond_intent_response> respond_intent(
        Invocation& inv, const ::intents::Respond_intent_request& req) override {
        if (!validate_optional_cbor(req.result_cbor)) {
            ::intents::Respond_intent_response resp;
            ::intents::Respond_intent_response_AR_Map_failure fail;
            fail.failure.code = ::intents::Error_code::Bad_request;
            fail.failure.detail = "result_cbor is not deterministic CBOR";
            resp.arm = std::move(fail);
            return resp;
        }
        logos_intents::RespondIntentArgs args;
        args.handle = req.handle;
        args.approved = req.approved;
        args.result_cbor = req.result_cbor;
        if (req.error_code.has_value()) args.error_code = from_cddl_error(*req.error_code);
        args.error_message = req.error_message;
        args.secret = req.secret;

        const auto r = engine_.respond_intent(attested_caller_id(inv), args);
        ::intents::Respond_intent_response resp;
        if (!r.ok) {
            ::intents::Respond_intent_response_AR_Map_failure fail;
            fail.failure = to_cddl_failure(r.failure);
            resp.arm = std::move(fail);
            return resp;
        }
        ::intents::Respond_intent_response_AR_Map_accepted ok;
        ok.accepted = r.accepted;
        resp.arm = std::move(ok);
        return resp;
    }

    Result<::intents::List_pending_intents_response> list_pending_intents(
        Invocation& inv, const ::intents::List_pending_intents_request& req) override {
        const auto r = engine_.list_pending_intents(attested_caller_id(inv), req.secret, req.intent_filter);
        ::intents::List_pending_intents_response resp;
        if (!r.ok) {
            ::intents::List_pending_intents_response_AR_Map_failure fail;
            fail.failure = to_cddl_failure(r.failure);
            resp.arm = std::move(fail);
            return resp;
        }
        ::intents::List_pending_intents_response_AR_Map_items ok;
        ok.items.reserve(r.items.size());
        for (const auto& item : r.items) {
            ::intents::Pending_intent pi;
            pi.handle = item.handle;
            pi.intent = item.intent;
            pi.requester = item.requester;
            pi.kind = to_cddl_kind(item.kind);
            pi.candidate_providers = item.candidate_providers;
            pi.created_ms = item.created_ms;
            pi.params_cbor = item.params_cbor;
            pi.package_name = item.package_name;
            pi.version = item.version;
            pi.from_version = item.from_version;
            pi.signer_kid = item.signer_kid;
            if (!item.permissions.empty()) pi.permissions = item.permissions;
            pi.summary = item.summary;
            pi.source = to_cddl_source(item.source);
            ok.items.push_back(std::move(pi));
        }
        resp.arm = std::move(ok);
        return resp;
    }

    Result<::intents::Get_intent_result_response> get_intent_result(
        Invocation& inv, const ::intents::Get_intent_result_request& req) override {
        const auto r = engine_.get_intent_result(attested_caller_id(inv), req.handle, req.receipt);
        ::intents::Get_intent_result_response resp;
        if (!r.ok) {
            ::intents::Get_intent_result_response_AR_Map_failure fail;
            fail.failure = to_cddl_failure(r.failure);
            resp.arm = std::move(fail);
            return resp;
        }
        ::intents::Get_intent_result_response_AR_Map_state ok;
        ok.state = to_cddl_state(r.state);
        if (r.outcome.has_value()) {
            ::intents::Intent_outcome io;
            io.approved = r.outcome->approved;
            io.resolution = to_cddl_resolution(r.outcome->resolution);
            io.responder = r.outcome->responder;
            io.result_cbor = r.outcome->result_cbor;
            if (r.outcome->error_code.has_value()) io.error_code = to_cddl_error(*r.outcome->error_code);
            io.error_message = r.outcome->error_message;
            ok.outcome = std::move(io);
        }
        resp.arm = std::move(ok);
        return resp;
    }

    Result<::intents::Cancel_intent_response> cancel_intent(
        Invocation& inv, const ::intents::Cancel_intent_request& req) override {
        const auto r = engine_.cancel_intent(attested_caller_id(inv), req.handle, req.receipt);
        ::intents::Cancel_intent_response resp;
        if (!r.ok) {
            ::intents::Cancel_intent_response_AR_Map_failure fail;
            fail.failure = to_cddl_failure(r.failure);
            resp.arm = std::move(fail);
            return resp;
        }
        ::intents::Cancel_intent_response_AR_Map_cancelled ok;
        ok.cancelled = r.cancelled;
        resp.arm = std::move(ok);
        return resp;
    }

private:
    static logos_intents::IntentsEngine::Callbacks make_callbacks(Services services) {
        logos_intents::IntentsEngine::Callbacks cb;
        cb.on_requested = [services](const logos_intents::RequestedEvent& ev) {
            ::intents::Intent_requested_event wire;
            wire.handle = ev.handle;
            wire.intent = ev.intent;
            wire.requester = ev.requester;
            wire.kind = to_cddl_kind(ev.kind);
            wire.created_ms = ev.created_ms;
            (void)services.publish("intents.intent_requested_event", wire);
        };
        cb.on_resolved = [services](const logos_intents::ResolvedEvent& ev) {
            ::intents::Intent_resolved_event wire;
            wire.handle = ev.handle;
            wire.intent = ev.intent;
            wire.resolution = to_cddl_resolution(ev.resolution);
            wire.settled_ms = ev.settled_ms;
            (void)services.publish("intents.intent_resolved_event", wire);
        };
        return cb;
    }

    Services services_;
    logos_intents::IntentsEngine engine_;
};

}  // namespace

namespace logos {
namespace module LOGOS_SDK_HIDDEN {

::logos::sdk::Result<std::unique_ptr<IntentsModuleBase>> create_intents_module(
    const ::logos::sdk::ModuleInit& init, const ::intents_config::Config& config) {
    auto cfg = engine_config_of(config);
    if (!cfg) return ::logos::sdk::unexpected(std::move(cfg.error()));
    return std::unique_ptr<IntentsModuleBase>(std::make_unique<IntentsModule>(init.services, std::move(*cfg)));
}

}  // namespace module
}  // namespace logos
