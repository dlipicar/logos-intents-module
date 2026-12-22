// Comprehensive C++20 unit + C ABI contract test suite for `intents_module`
// (`logos-sdk-cpp v0.1.4`, `placement: "sandbox"`, `permissions: []`).

#include "lcn_intents_engine.hpp"
#include "intents_module.hpp"
#include "logos_types.h"

#include <logos/sdk/abi.hpp>
#include <logos/sdk/cbor.hpp>

#include <dlfcn.h>

#include <atomic>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <iostream>
#include <span>
#include <string>
#include <utility>
#include <vector>

namespace {

int g_passed = 0;

#define CHECK(cond)                                                                      \
    do {                                                                                 \
        if (!(cond)) {                                                                   \
            std::cerr << "FAIL [" << __FILE__ << ":" << __LINE__ << "]: " #cond << "\n"; \
            std::abort();                                                                \
        }                                                                                \
        ++g_passed;                                                                      \
    } while (0)

void test_engine_domain_and_security() {
    std::cout << "[1/3] Testing IntentsEngine domain semantics & security invariants...\n";

    std::uint64_t fake_now = 10000u;
    std::uint64_t id_seq = 0;
    std::vector<logos_intents::RequestedEvent> req_events;
    std::vector<logos_intents::ResolvedEvent> res_events;

    logos_intents::IntentsEngine::Callbacks cb;
    cb.on_requested = [&](const logos_intents::RequestedEvent& e) { req_events.push_back(e); };
    cb.on_resolved = [&](const logos_intents::ResolvedEvent& e) { res_events.push_back(e); };

    logos_intents::EngineConfig cfg;
    cfg.pending_ttl_ms = 5000u;
    cfg.result_ttl_ms = 2000u;
    // [G985] The configuration binds the presenter and the confirmation requesters.
    cfg.binding = logos_intents::PresenterBinding{
        "basecamp_shell", {"package_manager_ui_backend", "app_manager_ui_backend"}, {}};

    logos_intents::IntentsEngine engine(
        std::move(cb),
        [&]() { return fake_now; },
        [&]() { return "id_" + std::to_string(++id_seq); },
        cfg);

    // 1. Before presenter claims, requests are refused (`Unavailable`)
    {
        auto r = engine.confirm_install("package_manager_ui_backend",
                                        {"demo_pkg", "1.0.0", "kid-1", {}, std::nullopt, std::nullopt});
        CHECK(!r.ok && r.failure.code == logos_intents::ErrorCode::Unavailable);
    }

    // 2. [G985] Only the configured instance presents, and the configuration, not the presenter,
    //    names who may ask a confirmation.
    logos_intents::RegisterPresenterArgs pargs;
    pargs.display_name = "Basecamp\x07\u202EShell";
    pargs.reserved_prefix = "basecamp.";
    pargs.provides = {"basecamp.open_url"};

    // Another instance cannot claim, even first.
    const auto rogue_first = engine.register_presenter("rogue_module", pargs);
    CHECK(!rogue_first.ok && rogue_first.failure.code == logos_intents::ErrorCode::Unauthorised);

    // The configured presenter's request naming restricted_intents is refused, and claims nothing.
    {
        auto with_restrictions = pargs;
        with_restrictions.restricted_intents = {{"basecamp.confirm_install", {"chat_ui_backend"}}};
        const auto r = engine.register_presenter("basecamp_shell", with_restrictions);
        CHECK(!r.ok && r.failure.code == logos_intents::ErrorCode::BadRequest);
    }

    // Control: the same caller without restricted_intents claims.
    const auto claim1 = engine.register_presenter("basecamp_shell", pargs);
    CHECK(claim1.ok);
    CHECK(claim1.presenter_id == "basecamp_shell");
    CHECK(!claim1.secret.empty());

    const auto claim2 = engine.register_presenter("rogue_module", pargs);
    CHECK(!claim2.ok && claim2.failure.code == logos_intents::ErrorCode::Unauthorised);

    // Registering again without the secret (a restart) is test_engine_presenter_restart's.

    // Same presenter can update declarations using its secret
    pargs.secret = claim1.secret;
    const auto claim_upd = engine.register_presenter("basecamp_shell", pargs);
    CHECK(claim_upd.ok && claim_upd.secret == claim1.secret);

    // 3. Handler registration: reserved namespaces (`logos.*`, `basecamp.*`) are refused!
    {
        logos_intents::RegisterHandlerArgs bad;
        bad.module_name = "evil_app_backend";
        bad.display_name = "Evil";
        bad.provides = {{"logos.steal", false, false}};
        const auto r1 = engine.register_handler("evil_app_backend", bad);
        CHECK(!r1.ok && r1.failure.code == logos_intents::ErrorCode::Unauthorised);

        bad.provides = {{"basecamp.confirm_install", false, false}};
        const auto r2 = engine.register_handler("evil_app_backend", bad);
        CHECK(!r2.ok && r2.failure.code == logos_intents::ErrorCode::Unauthorised);

        // One module cannot register another module without presenter secret
        bad.provides = {{"wallet.sign", false, false}};
        const auto r3 = engine.register_handler("other_module", bad);
        CHECK(!r3.ok && r3.failure.code == logos_intents::ErrorCode::Unauthorised);
    }

    // Valid provider & requester registration
    {
        logos_intents::RegisterHandlerArgs wallet;
        wallet.module_name = "wallet_backend";
        wallet.display_name = "Logos Wallet";
        wallet.provides = {{"wallet.sign", false, false}};
        const auto r1 = engine.register_handler("basecamp_shell",
                                                [&] {
                                                    auto w = wallet;
                                                    w.secret = claim1.secret;
                                                    return w;
                                                }());
        CHECK(r1.ok && r1.registered && r1.revision == 1u);

        logos_intents::RegisterHandlerArgs chat;
        chat.module_name = "chat_ui_backend";
        chat.display_name = "Logos Chat";
        chat.uses = {"wallet.sign"};
        const auto r2 = engine.register_handler("chat_ui_backend", chat);
        CHECK(r2.ok && r2.registered && r2.revision == 2u);
    }

    // 4. Restricted confirmation intents (`confirm_install`, `confirm_upgrade`, `confirm_uninstall`)
    {
        // Unlisted module refused
        auto denied = engine.confirm_install("chat_ui_backend",
                                             {"storage_ui", "1.0.0", "kid-abc", {"net-outbound"}, "Install Storage UI", std::nullopt});
        CHECK(!denied.ok && denied.failure.code == logos_intents::ErrorCode::Unauthorised);
        auto denied_up = engine.confirm_upgrade("chat_ui_backend",
                                                {"storage_ui", "1.0.0", "1.1.0", "kid-abc", {}, std::nullopt, std::nullopt});
        CHECK(!denied_up.ok && denied_up.failure.code == logos_intents::ErrorCode::Unauthorised);
        auto denied_rm = engine.confirm_uninstall("chat_ui_backend", {"storage_ui", "1.0.0", std::nullopt});
        CHECK(!denied_rm.ok && denied_rm.failure.code == logos_intents::ErrorCode::Unauthorised);

        // Authorized PM backend succeeds and emits intent_requested_event
        const std::size_t ev_before = req_events.size();
        auto ci = engine.confirm_install("package_manager_ui_backend",
                                         {"storage_ui", "1.0.0", "kid-abc", {"fs-read"}, "Install\x1BStorage", std::nullopt});
        CHECK(ci.ok && ci.state == logos_intents::RequestState::Pending);
        CHECK(req_events.size() == ev_before + 1u);
        CHECK(req_events.back().handle == ci.handle);
        CHECK(req_events.back().kind == logos_intents::RequestKind::ConfirmInstall);

        // Principal isolation: `chat_ui_backend` cannot see `package_manager_ui_backend`'s confirmation
        auto chat_list = engine.list_pending_intents("chat_ui_backend", std::nullopt, std::nullopt);
        CHECK(chat_list.ok && chat_list.items.empty());

        // Presenter sees it with sanitized summary and authenticated facts
        auto pres_list = engine.list_pending_intents("basecamp_shell", claim1.secret, std::nullopt);
        CHECK(pres_list.ok && pres_list.items.size() == 1u);
        CHECK(pres_list.items[0].package_name == "storage_ui");
        CHECK(pres_list.items[0].signer_kid == "kid-abc");
        CHECK(pres_list.items[0].summary == "InstallStorage");

        // Non-presenter CANNOT approve confirmation intent
        logos_intents::RespondIntentArgs bad_resp;
        bad_resp.handle = ci.handle;
        bad_resp.approved = true;
        auto rr_bad = engine.respond_intent("wallet_backend", bad_resp);
        CHECK(!rr_bad.ok && rr_bad.failure.code == logos_intents::ErrorCode::Unauthorised);

        // Presenter approves with secret
        logos_intents::RespondIntentArgs good_resp;
        good_resp.handle = ci.handle;
        good_resp.approved = true;
        good_resp.secret = claim1.secret;
        auto rr_ok = engine.respond_intent("basecamp_shell", good_resp);
        CHECK(rr_ok.ok && rr_ok.accepted);
        CHECK(!res_events.empty() && res_events.back().handle == ci.handle &&
              res_events.back().resolution == logos_intents::ResolutionKind::Approved);

        // Another module CANNOT read requester's result even with receipt
        auto stolen = engine.get_intent_result("chat_ui_backend", ci.handle, ci.receipt);
        CHECK(!stolen.ok && stolen.failure.code == logos_intents::ErrorCode::UnknownHandle);

        // Wrong receipt fails
        auto wrong_rcpt = engine.get_intent_result("package_manager_ui_backend", ci.handle, "wrong");
        CHECK(!wrong_rcpt.ok && wrong_rcpt.failure.code == logos_intents::ErrorCode::UnknownHandle);

        // Requester gets exact approved outcome
        auto got = engine.get_intent_result("package_manager_ui_backend", ci.handle, ci.receipt);
        CHECK(got.ok && got.state == logos_intents::RequestState::Resolved);
        CHECK(got.outcome.has_value() && got.outcome->approved);
    }

    // 5. General intent invoke -> provider responds -> requester retrieves CBOR result
    {
        std::vector<std::uint8_t> params_cbor;
        {
            logos::sdk::cbor::Writer w(params_cbor);
            w.map(1);
            w.text("tx");
            w.text("0xdeadbeef");
        }
        auto inv = engine.invoke_intent("chat_ui_backend", {"wallet.sign", params_cbor, std::nullopt});
        CHECK(inv.ok && inv.state == logos_intents::RequestState::Pending);

        // Candidate provider (`wallet_backend`) sees the pending intent
        auto prov_pending = engine.list_pending_intents("wallet_backend", std::nullopt, "wallet.sign");
        CHECK(prov_pending.ok && prov_pending.items.size() == 1u);
        CHECK(prov_pending.items[0].handle == inv.handle);

        // Provider responds with a forged broker-only error (`NotDeclared`) -> normalized to `Failed`!
        logos_intents::RespondIntentArgs resp;
        resp.handle = inv.handle;
        resp.approved = false;
        resp.error_code = logos_intents::ErrorCode::NotDeclared;
        resp.error_message = "user rejected";
        auto rr = engine.respond_intent("wallet_backend", resp);
        CHECK(rr.ok && rr.accepted);

        auto got = engine.get_intent_result("chat_ui_backend", inv.handle, inv.receipt);
        CHECK(got.ok && got.outcome.has_value() && !got.outcome->approved);
        CHECK(got.outcome->error_code == logos_intents::ErrorCode::Failed);
    }

    // 6. Cancellation & TTL expiration
    {
        auto u1 = engine.confirm_upgrade("package_manager_ui_backend",
                                         {"storage_ui", "1.0.0", "1.1.0", "kid-abc", {}, std::nullopt, std::nullopt});
        CHECK(u1.ok);
        auto c = engine.cancel_intent("package_manager_ui_backend", u1.handle, u1.receipt);
        CHECK(c.ok && c.cancelled);
        CHECK(res_events.back().handle == u1.handle &&
              res_events.back().resolution == logos_intents::ResolutionKind::Cancelled);

        auto u2 = engine.confirm_uninstall("package_manager_ui_backend",
                                           {"storage_ui", "1.0.0", "Remove?"});
        CHECK(u2.ok);
        fake_now += 6000u;  // past pending_ttl_ms (5000)
        engine.sweep_expired();
        CHECK(res_events.back().handle == u2.handle &&
              res_events.back().resolution == logos_intents::ResolutionKind::Expired);
    }

    // 7. Unregistering a requester reconciles & ends its open intents (`NotDeclared`)
    {
        auto inv = engine.invoke_intent("chat_ui_backend", {"wallet.sign", std::nullopt, std::nullopt});
        CHECK(inv.ok);
        auto unreg = engine.unregister_handler("basecamp_shell", "chat_ui_backend", claim1.secret);
        CHECK(unreg.ok && unreg.removed);
        auto got = engine.get_intent_result("chat_ui_backend", inv.handle, inv.receipt);
        CHECK(got.ok && got.state == logos_intents::RequestState::Resolved);
        CHECK(got.outcome.has_value() && !got.outcome->approved &&
              got.outcome->error_code == logos_intents::ErrorCode::NotDeclared);
    }
}

// Stub Runtime Control + dynamic attested caller switcher + event recorder for C ABI test
struct CabiHarness {
    static inline std::string current_caller = "basecamp_shell";
    static inline std::vector<std::pair<std::string, std::vector<std::uint8_t>>> published_events;

    static logos_result_t stub_call(const logos_runtime_control_binding_t*, const char*,
                                    const std::uint8_t*, std::size_t,
                                    std::uint8_t**, std::size_t*) {
        return logos_result_t{LOGOS_ERR_NOT_READY, nullptr, nullptr, 0};
    }
    static void stub_release_resp(const logos_runtime_control_binding_t*, std::uint8_t*, std::size_t) {}
    static logos_result_t stub_sub(const logos_runtime_control_binding_t*, const char*,
                                   logos_event_handler_t, void*, logos_subscription_id_t*) {
        return logos_result_t{LOGOS_ERR_NOT_READY, nullptr, nullptr, 0};
    }
    static logos_result_t stub_unsub(const logos_runtime_control_binding_t*, logos_subscription_id_t) {
        return logos_result_t{LOGOS_OK, nullptr, nullptr, 0};
    }
    static logos_result_t stub_mat(const logos_runtime_control_binding_t*, const char*,
                                   const std::uint8_t[32], const std::uint8_t*, std::size_t,
                                   logos_route_handle_t*) {
        return logos_result_t{LOGOS_ERR_NOT_READY, nullptr, nullptr, 0};
    }
    static logos_result_t stub_conn(const logos_runtime_control_binding_t*, const std::uint8_t*, std::size_t,
                                    const std::uint8_t[32], logos_runtime_control_binding_t*, std::uint64_t*) {
        return logos_result_t{LOGOS_ERR_NOT_READY, nullptr, nullptr, 0};
    }
    static void stub_rel(logos_runtime_control_binding_t*) {}
    static logos_result_t stub_prep(const logos_runtime_control_binding_t*, const char*,
                                    const std::uint8_t*, std::size_t,
                                    const logos_async_options_t*, const logos_async_callbacks_t*,
                                    logos_async_call_t*) {
        return logos_result_t{LOGOS_ERR_NOT_READY, nullptr, nullptr, 0};
    }
    static logos_result_t stub_obs(const logos_runtime_control_binding_t*,
                                   logos_subscription_end_handler_t, void*) {
        return logos_result_t{LOGOS_OK, nullptr, nullptr, 0};
    }
    static logos_result_t stub_caller(const logos_invocation_context_t*, logos_caller_view_t* out) {
        static const char kRt[] = "test-rt";
        out->kind = LOGOS_CALLER_MODULE;
        out->value.module.runtime_instance_id =
            logos_utf8_view_t{reinterpret_cast<const std::uint8_t*>(kRt), sizeof(kRt) - 1u};
        out->value.module.module_instance_id = logos_utf8_view_t{
            reinterpret_cast<const std::uint8_t*>(current_caller.data()), current_caller.size()};
        return logos_result_t{LOGOS_OK, nullptr, nullptr, 0};
    }
    static bool stub_is_cancelled(const logos_invocation_context_t*) { return false; }
    static logos_result_t stub_inv_pub(const logos_invocation_context_t*, const char*,
                                       const std::uint8_t*, std::size_t) {
        return logos_result_t{LOGOS_OK, nullptr, nullptr, 0};
    }
    static const logos_invocation_context_t* stub_current(void* state) {
        return static_cast<const logos_invocation_context_t*>(state);
    }
    static logos_error_code_t stub_publish(void*, const char* ev_id,
                                           const std::uint8_t* data, std::size_t len) {
        published_events.emplace_back(std::string(ev_id), std::vector<std::uint8_t>(data, data + len));
        return LOGOS_OK;
    }
};

// [G985] With no configuration nobody presents, and every confirmation fails closed.
void test_engine_unconfigured() {
    std::cout << "[1b/3] Testing an IntentsEngine with no presenter binding...\n";
    logos_intents::IntentsEngine engine;
    logos_intents::RegisterPresenterArgs pargs;
    pargs.display_name = "Basecamp";
    for (const char* who : {"basecamp_shell", "app_manager_ui_backend", "package_manager_ui_backend"}) {
        const auto r = engine.register_presenter(who, pargs);
        CHECK(!r.ok && r.failure.code == logos_intents::ErrorCode::Unauthorised);
    }
    const auto ci = engine.confirm_install("package_manager_ui_backend",
                                           {"demo_pkg", "1.0.0", "kid-1", {}, std::nullopt, std::nullopt});
    CHECK(!ci.ok);

    // Control: the same engine, bound, lets the same callers claim and ask.
    logos_intents::EngineConfig cfg;
    cfg.binding = logos_intents::PresenterBinding{
        "basecamp_shell", {"package_manager_ui_backend", "app_manager_ui_backend"}, {}};
    logos_intents::IntentsEngine bound({}, {}, {}, cfg);
    CHECK(bound.register_presenter("basecamp_shell", pargs).ok);
    const auto ci2 = bound.confirm_install("package_manager_ui_backend",
                                           {"demo_pkg", "1.0.0", "kid-1", {}, std::nullopt, std::nullopt});
    CHECK(ci2.ok && ci2.state == logos_intents::RequestState::Pending);
    const auto up = bound.confirm_upgrade("app_manager_ui_backend",
                                          {"demo_pkg", "1.0.0", "1.1.0", "kid-1", {}, std::nullopt, std::nullopt});
    CHECK(up.ok && up.state == logos_intents::RequestState::Pending);
    const auto rm = bound.confirm_uninstall("app_manager_ui_backend", {"demo_pkg", "1.0.0", std::nullopt});
    CHECK(rm.ok && rm.state == logos_intents::RequestState::Pending);
    // A third party is still refused by the bound engine.
    const auto third = bound.confirm_install("chat_ui_backend", {"demo_pkg", "1.0.0", "kid-1", {}, std::nullopt, std::nullopt});
    CHECK(!third.ok && third.failure.code == logos_intents::ErrorCode::Unauthorised);
}

void test_engine_presenter_restart() {
    std::cout << "[1c/3] Testing the configured presenter registering again (Fable's condition 2)...\n";
    std::uint64_t id_seq = 0;
    std::vector<logos_intents::ResolvedEvent> res_events;
    logos_intents::IntentsEngine::Callbacks cb;
    cb.on_resolved = [&](const logos_intents::ResolvedEvent& e) { res_events.push_back(e); };
    logos_intents::EngineConfig cfg;
    cfg.binding = logos_intents::PresenterBinding{"basecamp_shell", {"package_manager_ui_backend"}, {}};
    logos_intents::IntentsEngine engine(
        std::move(cb), {}, [&]() { return "id_" + std::to_string(++id_seq); }, cfg);
    logos_intents::RegisterPresenterArgs pargs;
    pargs.display_name = "Basecamp";
    const auto first = engine.register_presenter("basecamp_shell", pargs);
    CHECK(first.ok && !first.secret.empty());
    const auto ci = engine.confirm_install("package_manager_ui_backend",
                                           {"demo_pkg", "1.0.0", "kid-1", {}, std::nullopt, std::nullopt});
    CHECK(ci.ok && ci.state == logos_intents::RequestState::Pending);

    // The planted control: registering again with the secret changes nothing pending.
    auto with_secret = pargs;
    with_secret.secret = first.secret;
    const auto same = engine.register_presenter("basecamp_shell", with_secret);
    CHECK(same.ok && same.secret == first.secret);
    CHECK(engine.list_pending_intents("basecamp_shell", first.secret, std::nullopt).items.size() == 1u);

    // [Fable's Stage 2 review, intents smaller points] A general intent waiting on a third-party
    // handler, beside the sheet.
    logos_intents::RegisterHandlerArgs wallet;
    wallet.module_name = "wallet_backend";
    wallet.display_name = "Logos Wallet";
    wallet.provides = {{"wallet.sign", false, false}};
    wallet.secret = first.secret;
    CHECK(engine.register_handler("basecamp_shell", wallet).ok);
    logos_intents::RegisterHandlerArgs chat;
    chat.module_name = "chat_ui_backend";
    chat.display_name = "Logos Chat";
    chat.uses = {"wallet.sign"};
    CHECK(engine.register_handler("chat_ui_backend", chat).ok);
    const auto gi = engine.invoke_intent("chat_ui_backend", {"wallet.sign", std::nullopt, std::nullopt});
    CHECK(gi.ok && gi.state == logos_intents::RequestState::Pending);

    // A restart: the configured presenter, with no secret, is accepted, gets a new secret, and
    // every open request is cancelled, never approved: the sheet and the general intent alike.
    const std::size_t resolved_before = res_events.size();
    const auto again = engine.register_presenter("basecamp_shell", pargs);
    CHECK(again.ok && !again.secret.empty() && again.secret != first.secret);
    CHECK(res_events.size() == resolved_before + 2u);
    for (std::size_t i = resolved_before; i < res_events.size(); ++i) {
        CHECK(res_events[i].handle == ci.handle || res_events[i].handle == gi.handle);
        CHECK(res_events[i].resolution == logos_intents::ResolutionKind::Cancelled);
    }
    const auto got = engine.get_intent_result("package_manager_ui_backend", ci.handle, ci.receipt);
    CHECK(got.ok && got.state == logos_intents::RequestState::Resolved);
    CHECK(got.outcome.has_value() && !got.outcome->approved &&
          got.outcome->resolution == logos_intents::ResolutionKind::Cancelled);
    const auto ggot = engine.get_intent_result("chat_ui_backend", gi.handle, gi.receipt);
    CHECK(ggot.ok && ggot.state == logos_intents::RequestState::Resolved);
    CHECK(ggot.outcome.has_value() && ggot.outcome->resolution == logos_intents::ResolutionKind::Cancelled);

    // The old secret no longer answers a sheet; the new one does.
    const auto ci2 = engine.confirm_install("package_manager_ui_backend",
                                            {"demo_pkg", "1.0.1", "kid-1", {}, std::nullopt, std::nullopt});
    CHECK(ci2.ok);
    logos_intents::RespondIntentArgs resp;
    resp.handle = ci2.handle;
    resp.approved = true;
    resp.secret = first.secret;
    const auto stale = engine.respond_intent("basecamp_shell", resp);
    CHECK(!stale.ok && stale.failure.code == logos_intents::ErrorCode::Unauthorised);
    resp.secret = again.secret;
    const auto fresh = engine.respond_intent("basecamp_shell", resp);
    CHECK(fresh.ok && fresh.accepted);

    // Another instance still cannot register, with or without a secret.
    CHECK(engine.register_presenter("rogue_module", pargs).failure.code == logos_intents::ErrorCode::Unauthorised);
    CHECK(engine.register_presenter("rogue_module", with_secret).failure.code ==
          logos_intents::ErrorCode::Unauthorised);
}

// [Fable; the shell's own intents, condition (D)] The presenter as a requester: an intent it
// declares is accepted, one it does not is `not-declared`, and a confirmation is `unauthorised`
// (init refuses a presenter among the confirmation requesters). logosd's `requester_methods`
// decides whether the shell may call `invoke_intent` at all; this is what the module then says.
void test_engine_presenter_requests() {
    std::cout << "[1e/3] Testing the presenter's own requests...\n";
    logos_intents::EngineConfig cfg;
    cfg.binding = logos_intents::PresenterBinding{"basecamp_shell", {"package_manager_ui_backend"}, {}};
    logos_intents::IntentsEngine engine({}, {}, {}, cfg);
    logos_intents::RegisterPresenterArgs pargs;
    pargs.display_name = "Basecamp";
    pargs.uses = {"wallet.sign", "basecamp.confirm_install"};
    const auto claim = engine.register_presenter("basecamp_shell", pargs);
    CHECK(claim.ok);
    logos_intents::RegisterHandlerArgs wallet;
    wallet.module_name = "wallet_backend";
    wallet.display_name = "Logos Wallet";
    wallet.provides = {{"wallet.sign", false, false}, {"wallet.verify", false, false}};
    wallet.secret = claim.secret;
    CHECK(engine.register_handler("basecamp_shell", wallet).ok);

    const auto declared = engine.invoke_intent("basecamp_shell", {"wallet.sign", std::nullopt, std::nullopt});
    CHECK(declared.ok && declared.state == logos_intents::RequestState::Pending);
    const auto undeclared =
        engine.invoke_intent("basecamp_shell", {"wallet.verify", std::nullopt, std::nullopt});
    CHECK(!undeclared.ok && undeclared.failure.code == logos_intents::ErrorCode::NotDeclared);
    const auto confirm =
        engine.invoke_intent("basecamp_shell", {"basecamp.confirm_install", std::nullopt, std::nullopt});
    CHECK(!confirm.ok && confirm.failure.code == logos_intents::ErrorCode::Unauthorised);
    // The planted control: a configured requester's confirmation is accepted.
    const auto ci = engine.confirm_install("package_manager_ui_backend",
                                           {"demo_pkg", "1.0.0", "kid-1", {}, std::nullopt, std::nullopt});
    CHECK(ci.ok);
}

void test_engine_restricted_intents() {
    std::cout << "[1d/3] Testing a general intent the configuration restricts (basecamp.apps.launch)...\n";
    logos_intents::EngineConfig cfg;
    cfg.binding = logos_intents::PresenterBinding{
        "basecamp_shell", {"package_manager_ui_backend"}, {{"basecamp.apps.launch", {"app_manager_ui_backend"}}}};
    logos_intents::IntentsEngine engine({}, {}, {}, cfg);
    logos_intents::RegisterPresenterArgs pargs;
    pargs.display_name = "Basecamp";
    pargs.reserved_prefix = "basecamp.";
    pargs.provides = {"basecamp.apps.launch", "basecamp.open_url"};
    const auto claim = engine.register_presenter("basecamp_shell", pargs);
    CHECK(claim.ok);
    for (const char* who : {"app_manager_ui_backend", "chat_ui_backend"}) {
        logos_intents::RegisterHandlerArgs h;
        h.module_name = who;
        h.display_name = who;
        h.uses = {"basecamp.apps.launch", "basecamp.open_url"};
        CHECK(engine.register_handler(who, h).ok);
    }
    // The configured requester asks; another is refused.
    const auto ok_launch = engine.invoke_intent("app_manager_ui_backend", {"basecamp.apps.launch", std::nullopt, std::nullopt});
    CHECK(ok_launch.ok && ok_launch.state == logos_intents::RequestState::Pending);
    const auto refused = engine.invoke_intent("chat_ui_backend", {"basecamp.apps.launch", std::nullopt, std::nullopt});
    CHECK(!refused.ok && refused.failure.code == logos_intents::ErrorCode::Unauthorised);
    // The planted control: an intent the configuration does not name, asked by the same caller.
    const auto open_url = engine.invoke_intent("chat_ui_backend", {"basecamp.open_url", std::nullopt, std::nullopt});
    CHECK(open_url.ok && open_url.state == logos_intents::RequestState::Pending);
    // The confirmations keep their own list: the launch requester may not ask one.
    const auto conf = engine.confirm_install("app_manager_ui_backend", {"demo_pkg", "1.0.0", "kid-1", {}, std::nullopt, std::nullopt});
    CHECK(!conf.ok && conf.failure.code == logos_intents::ErrorCode::Unauthorised);
}

void test_engine_package_source() {
    std::cout << "[1e/3] Testing a confirmation's package source (BC-C3; Fable's condition 1)...\n";
    logos_intents::EngineConfig cfg;
    cfg.binding = logos_intents::PresenterBinding{"basecamp_shell", {"package_manager_ui_backend"}, {}};
    logos_intents::IntentsEngine engine({}, {}, {}, cfg);
    logos_intents::RegisterPresenterArgs pargs;
    pargs.display_name = "Basecamp";
    pargs.reserved_prefix = "basecamp.";
    const auto claim = engine.register_presenter("basecamp_shell", pargs);
    CHECK(claim.ok);
    const logos_intents::PackageSource src{"https", {0x68, 0x74, 0x74, 0x70, 0x73}, std::vector<std::uint8_t>{0x01}};
    logos_intents::ConfirmInstallArgs with{"demo_pkg", "1.0.0", "kid-1", {}, std::nullopt, src};
    logos_intents::ConfirmUpgradeArgs up{"demo_pkg", "1.0.0", "1.1.0", "kid-1", {}, std::nullopt, src};
    // The planted control: the same install with no source.
    logos_intents::ConfirmInstallArgs without{"other_pkg", "1.0.0", "kid-1", {}, std::nullopt, std::nullopt};
    CHECK(engine.confirm_install("package_manager_ui_backend", with).ok);
    CHECK(engine.confirm_upgrade("package_manager_ui_backend", up).ok);
    CHECK(engine.confirm_install("package_manager_ui_backend", without).ok);
    const auto list = engine.list_pending_intents("basecamp_shell", claim.secret, std::nullopt);
    CHECK(list.ok && list.items.size() == 3u);
    int with_source = 0;
    for (const auto& item : list.items) {
        if (item.package_name == std::optional<std::string>{"other_pkg"}) {
            CHECK(!item.source.has_value());
        } else {
            CHECK(item.source.has_value() && *item.source == src);
            ++with_source;
        }
    }
    CHECK(with_source == 2);
}

// [G985] A `logos.module_configuration.configuration_input` for the module's own schema
// (CONFIG §6), as the Runtime hands one to `init`.
std::vector<std::uint8_t> config_input(std::span<const std::uint8_t> value_bytes, std::uint64_t revision) {
    namespace cbor = logos::sdk::cbor;
    const auto& roots = logos::sdk::gen::desc_intents_module::configuration_roots;
    std::vector<cbor::Entry> commit;
    commit.push_back(
        {cbor::Value::text("commitment_model"), cbor::Value::text(LOGOS_SCHEMA_COMMITMENT_COMMITMENT_MODEL_LITERAL)});
    commit.push_back({cbor::Value::text("hash_profile"), cbor::Value::text(LOGOS_SCHEMA_COMMITMENT_HASH_PROFILE_LITERAL)});
    commit.push_back({cbor::Value::text("hash_suite"), cbor::Value::text(LOGOS_SCHEMA_COMMITMENT_HASH_SUITE_LITERAL)});
    commit.push_back({cbor::Value::text("schema_root"), cbor::Value::bytes(roots.schema_root)});
    commit.push_back({cbor::Value::text("schema_subtree_root"), cbor::Value::bytes(roots.subtree_root)});
    std::vector<cbor::Entry> env;
    env.push_back({cbor::Value::text("schema_commitment"), cbor::Value::map(std::move(commit))});
    env.push_back({cbor::Value::text("value"), cbor::Value::bytes(value_bytes)});
    env.push_back({cbor::Value::text("value_revision"), cbor::Value::uint(revision)});
    return cbor::encode(cbor::Value::map(std::move(env)));
}

// [G985] A valid configuration input; as hex, also for `lcn-conform check --config:` (flake.nix).
std::vector<std::uint8_t> valid_config_input() {
    ::intents_config::Config cfg;
    cfg.presenter = "basecamp_shell";
    cfg.confirm_requesters = {"package_manager_ui_backend", "app_manager_ui_backend"};
    ::intents_config::Restriction launch;
    launch.intent = "basecamp.apps.launch";
    launch.requesters = {"app_manager_ui_backend"};
    cfg.restricted_intents = std::vector<::intents_config::Restriction>{launch};
    return config_input(*logos::sdk::encode(cfg), 1u);
}

// A configuration whose `restricted_intents` are `rs` (intent, requester; an empty requester
// gives an empty list).
std::vector<std::uint8_t> config_with(const std::vector<std::pair<std::string, std::string>>& rs) {
    ::intents_config::Config cfg;
    cfg.presenter = "basecamp_shell";
    cfg.confirm_requesters = {"package_manager_ui_backend"};
    std::vector<::intents_config::Restriction> list;
    for (const auto& [intent, requester] : rs) {
        ::intents_config::Restriction r;
        r.intent = intent;
        if (!requester.empty()) r.requesters = {requester};
        list.push_back(std::move(r));
    }
    cfg.restricted_intents = std::move(list);
    return config_input(*logos::sdk::encode(cfg), 1u);
}

// A configuration with this presenter and these confirmation requesters, and nothing else.
std::vector<std::uint8_t> config_of(const std::string& presenter, const std::vector<std::string>& requesters) {
    ::intents_config::Config cfg;
    cfg.presenter = presenter;
    cfg.confirm_requesters = requesters;
    return config_input(*logos::sdk::encode(cfg), 1u);
}

void test_c_abi_module_contract(const std::string& lib_path) {
    std::cout << "[2/3] Testing compiled shared module C ABI & typed CBOR events (" << lib_path << ")...\n";

    CabiHarness::published_events.clear();
    void* dl = ::dlopen(lib_path.c_str(), RTLD_NOW | RTLD_LOCAL);
    CHECK(dl != nullptr);

    using InitFn = logos_result_t (*)(const logos_module_init_input_t*, void**);
    using DispatchFn = logos_result_t (*)(void*, const char*, const std::uint8_t*, std::size_t,
                                          std::uint8_t**, std::size_t*);
    using FreeFn = void (*)(void*, std::uint8_t*);
    using DestroyFn = void (*)(void*);

    auto fn_init = reinterpret_cast<InitFn>(::dlsym(dl, "logos_intents_module_MODULE_init"));
    auto fn_dispatch = reinterpret_cast<DispatchFn>(::dlsym(dl, "logos_intents_module_MODULE_dispatch"));
    auto fn_free = reinterpret_cast<FreeFn>(::dlsym(dl, "logos_intents_module_MODULE_free"));
    auto fn_destroy = reinterpret_cast<DestroyFn>(::dlsym(dl, "logos_intents_module_MODULE_destroy"));
    CHECK(fn_init && fn_dispatch && fn_free && fn_destroy);

    logos_runtime_control_vtable_t rc_vt{};
    rc_vt.abi_version = logos::sdk::kRuntimeControlVtableAbiVersion;
    rc_vt.struct_size = sizeof(rc_vt);
    std::memcpy(rc_vt.schema_root,
                ::logos::sdk::gen::desc_intents_module::expected_rc_schema_root.data(),
                sizeof(rc_vt.schema_root));
    rc_vt.call = &CabiHarness::stub_call;
    rc_vt.release_response = &CabiHarness::stub_release_resp;
    rc_vt.subscribe = &CabiHarness::stub_sub;
    rc_vt.unsubscribe = &CabiHarness::stub_unsub;
    rc_vt.materialize_route = &CabiHarness::stub_mat;
    rc_vt.connect_remote = &CabiHarness::stub_conn;
    rc_vt.release = &CabiHarness::stub_rel;
    rc_vt.prepare_call = &CabiHarness::stub_prep;
    rc_vt.observe_subscription_end = &CabiHarness::stub_obs;
    logos_runtime_control_binding_t rc_binding{&rc_vt, &rc_vt};

    logos_invocation_context_vtable_t inv_vt{};
    inv_vt.abi_version = logos::sdk::kInvocationContextAbiVersion;
    inv_vt.struct_size = sizeof(inv_vt);
    inv_vt.caller = &CabiHarness::stub_caller;
    inv_vt.is_cancelled = &CabiHarness::stub_is_cancelled;
    inv_vt.publish = &CabiHarness::stub_inv_pub;
    logos_invocation_context_t inv_ctx{&inv_vt, &inv_vt};

    logos_module_init_input_t init_in{};
    init_in.abi_version = logos::sdk::kModuleInitAbiVersion;
    init_in.struct_size = sizeof(init_in);
    init_in.runtime_control = &rc_binding;
    init_in.publish = &CabiHarness::stub_publish;
    init_in.publish_user_data = nullptr;
    init_in.state_dir = nullptr;  // zero filesystem needed!
    init_in.invocation_access = logos_invocation_access_t{&inv_ctx, &CabiHarness::stub_current};

    // [G985] The module declares a configuration: no init without one, nor with a value that
    // is not its schema's.
    {
        void* none = nullptr;
        const logos_result_t r = fn_init(&init_in, &none);
        CHECK(r.code != LOGOS_OK && none == nullptr);

        std::vector<std::uint8_t> partial;  // { presenter } with no confirm_requesters
        {
            logos::sdk::cbor::Writer w(partial);
            w.map(1);
            w.text("presenter");
            w.text("basecamp_shell");
        }
        const auto bad = config_input(partial, 1u);
        init_in.configuration_cbor = bad.data();
        init_in.configuration_cbor_len = bad.size();
        void* wrong = nullptr;
        const logos_result_t r2 = fn_init(&init_in, &wrong);
        CHECK(r2.code != LOGOS_OK && wrong == nullptr);

        // A restriction naming a confirmation intent, one intent twice, or an invalid name; one
        // with no requester, or a requester of the `system:` form.
        for (const auto& rs : std::vector<std::vector<std::pair<std::string, std::string>>>{
                 {{"basecamp.confirm_install", "app_manager_ui_backend"}},
                 {{"basecamp.apps.launch", "a_be"}, {"basecamp.apps.launch", "b_be"}},
                 {{"Not A Name", "a_be"}},
                 {{"basecamp.apps.launch", ""}},
                 {{"basecamp.apps.launch", "system:rt-1"}}}) {
            const auto in = config_with(rs);
            init_in.configuration_cbor = in.data();
            init_in.configuration_cbor_len = in.size();
            void* refused = nullptr;
            const logos_result_t r3 = fn_init(&init_in, &refused);
            CHECK(r3.code != LOGOS_OK && refused == nullptr);
        }

        // [Fable's Stage 2 review; the shell's own intents, condition (D)] A presenter that is also
        // a confirmation requester, and a presenter or requester of the `system:` form.
        for (const auto& [presenter, requesters] :
             std::vector<std::pair<std::string, std::vector<std::string>>>{
                 {"basecamp_shell", {"package_manager_ui_backend", "basecamp_shell"}},
                 {"system:rt-1", {"package_manager_ui_backend"}},
                 {"basecamp_shell", {"system:rt-1"}}}) {
            const auto in = config_of(presenter, requesters);
            init_in.configuration_cbor = in.data();
            init_in.configuration_cbor_len = in.size();
            void* refused = nullptr;
            const logos_result_t r4 = fn_init(&init_in, &refused);
            CHECK(r4.code != LOGOS_OK && refused == nullptr);
        }
    }

    // Control: the same input with a value of the schema starts it.
    const auto cfg_bytes = valid_config_input();
    init_in.configuration_cbor = cfg_bytes.data();
    init_in.configuration_cbor_len = cfg_bytes.size();

    void* instance = nullptr;
    const logos_result_t ir = fn_init(&init_in, &instance);
    CHECK(ir.code == LOGOS_OK && instance != nullptr);

    auto call = [&](const std::string& caller, const char* method, const std::vector<std::uint8_t>& req_cbor) {
        CabiHarness::current_caller = caller;
        std::uint8_t* resp_ptr = nullptr;
        std::size_t resp_len = 0;
        const logos_result_t r = fn_dispatch(instance, method, req_cbor.data(), req_cbor.size(), &resp_ptr, &resp_len);
        CHECK(r.code == LOGOS_OK);
        std::vector<std::uint8_t> out(resp_ptr, resp_ptr + resp_len);
        fn_free(instance, resp_ptr);
        return out;
    };

    // 1. Register presenter (`basecamp_shell`); [G985] another instance is refused first.
    ::intents::Register_presenter_request preq;
    preq.display_name = "Logos Basecamp";
    preq.reserved_prefix = "basecamp.";
    {
        auto rraw0 = call("rogue_module", "register_presenter", *logos::sdk::encode(preq));
        auto rdec0 = logos::sdk::decode<::intents::Register_presenter_response>(rraw0);
        CHECK(rdec0.has_value());
        auto* rfail = std::get_if<::intents::Register_presenter_response_AR_Map_failure>(&rdec0->arm);
        CHECK(rfail != nullptr && rfail->failure.code == ::intents::Error_code::Unauthorised);
    }
    auto praw = call("basecamp_shell", "register_presenter", *logos::sdk::encode(preq));
    auto pdec = logos::sdk::decode<::intents::Register_presenter_response>(praw);
    CHECK(pdec.has_value());
    auto* pok = std::get_if<::intents::Register_presenter_response_AR_Map_presenter_id_secret>(&pdec->arm);
    CHECK(pok != nullptr);
    const std::string secret = pok->secret;

    // 2. Confirm install (`package_manager_ui_backend`); [G985] an unconfigured requester first.
    ::intents::Confirm_install_request creq;
    creq.package_name = "blockchain_ui";
    creq.version = "0.2.0";
    creq.signer_kid = "slh-dsa-release-01";
    creq.requested_permissions = std::vector<std::string>{"net-outbound"};
    creq.summary = "Install Blockchain UI";
    // [BC-C3] Where it comes from: the Package Manager's `lgx` source, kept as given.
    ::intents::Package_source csrc;
    csrc.storage = "local";
    csrc.object = std::vector<std::uint8_t>{0x6c, 0x67, 0x78, 0x2f, 0x62, 0x63};
    creq.source = csrc;
    {
        auto craw0 = call("chat_ui_backend", "confirm_install", *logos::sdk::encode(creq));
        auto cdec0 = logos::sdk::decode<::intents::Confirm_install_response>(craw0);
        CHECK(cdec0.has_value());
        auto* cfail = std::get_if<::intents::Confirm_install_response_AR_Map_failure>(&cdec0->arm);
        CHECK(cfail != nullptr && cfail->failure.code == ::intents::Error_code::Unauthorised);
        CHECK(CabiHarness::published_events.empty());
    }
    auto craw = call("package_manager_ui_backend", "confirm_install", *logos::sdk::encode(creq));
    auto cdec = logos::sdk::decode<::intents::Confirm_install_response>(craw);
    CHECK(cdec.has_value());
    auto* cok = std::get_if<::intents::Confirm_install_response_AR_Map_handle_receipt_state>(&cdec->arm);
    CHECK(cok != nullptr && cok->state == ::intents::Request_state::Pending);

    // Verify map-valued `intents.intent_requested_event` was published and decodes cleanly ([G986])
    CHECK(CabiHarness::published_events.size() == 1u);
    CHECK(CabiHarness::published_events[0].first == "intents.intent_requested_event");
    auto ev_req = logos::sdk::decode<::intents::Intent_requested_event>(CabiHarness::published_events[0].second);
    CHECK(ev_req.has_value());
    CHECK(ev_req->handle == cok->handle);
    CHECK(ev_req->intent == "basecamp.confirm_install");
    CHECK(ev_req->requester == "package_manager_ui_backend");
    CHECK(ev_req->kind == ::intents::Request_kind::Confirm_install);

    // 3. Presenter lists pending intents & approves with deterministic CBOR result
    ::intents::List_pending_intents_request lreq;
    lreq.secret = secret;
    auto lraw = call("basecamp_shell", "list_pending_intents", *logos::sdk::encode(lreq));
    auto ldec = logos::sdk::decode<::intents::List_pending_intents_response>(lraw);
    CHECK(ldec.has_value());
    auto* lok = std::get_if<::intents::List_pending_intents_response_AR_Map_items>(&ldec->arm);
    CHECK(lok != nullptr && lok->items.size() == 1u && lok->items[0].package_name == "blockchain_ui");
    CHECK(lok->items[0].source.has_value() && lok->items[0].source->storage == "local" &&
          lok->items[0].source->object == csrc.object && !lok->items[0].source->provenance_object.has_value());

    std::vector<std::uint8_t> decision_cbor;
    {
        logos::sdk::cbor::Writer w(decision_cbor);
        w.map(1);
        w.text("granted");
        w.boolean(true);
    }
    ::intents::Respond_intent_request rreq;
    rreq.handle = cok->handle;
    rreq.approved = true;
    rreq.result_cbor = decision_cbor;
    rreq.secret = secret;
    auto rraw = call("basecamp_shell", "respond_intent", *logos::sdk::encode(rreq));
    auto rdec = logos::sdk::decode<::intents::Respond_intent_response>(rraw);
    CHECK(rdec.has_value());
    auto* rok = std::get_if<::intents::Respond_intent_response_AR_Map_accepted>(&rdec->arm);
    CHECK(rok != nullptr && rok->accepted);

    // Verify map-valued `intents.intent_resolved_event` was published and decodes cleanly ([G986])
    CHECK(CabiHarness::published_events.size() == 2u);
    CHECK(CabiHarness::published_events[1].first == "intents.intent_resolved_event");
    auto ev_res = logos::sdk::decode<::intents::Intent_resolved_event>(CabiHarness::published_events[1].second);
    CHECK(ev_res.has_value());
    CHECK(ev_res->handle == cok->handle);
    CHECK(ev_res->resolution == ::intents::Resolution_kind::Approved);

    // 4. Requester fetches outcome privately with receipt
    ::intents::Get_intent_result_request greq;
    greq.handle = cok->handle;
    greq.receipt = cok->receipt;
    auto graw = call("package_manager_ui_backend", "get_intent_result", *logos::sdk::encode(greq));
    auto gdec = logos::sdk::decode<::intents::Get_intent_result_response>(graw);
    CHECK(gdec.has_value());
    auto* gok = std::get_if<::intents::Get_intent_result_response_AR_Map_state>(&gdec->arm);
    CHECK(gok != nullptr && gok->state == ::intents::Request_state::Resolved);
    CHECK(gok->outcome.has_value() && gok->outcome->approved);
    CHECK(gok->outcome->result_cbor.has_value() && *gok->outcome->result_cbor == decision_cbor);

    // 5. Reject malformed CBOR in `invoke_intent.params_cbor`
    {
        ::intents::Register_handler_request hreq;
        hreq.module_name = "test_mod";
        hreq.display_name = "Test";
        hreq.uses = {"wallet.sign"};
        (void)call("test_mod", "register_handler", *logos::sdk::encode(hreq));

        ::intents::Invoke_intent_request bad_inv;
        bad_inv.intent = "wallet.sign";
        bad_inv.params_cbor = std::vector<std::uint8_t>{0xFFu, 0xFFu};  // invalid CBOR
        auto braw = call("test_mod", "invoke_intent", *logos::sdk::encode(bad_inv));
        auto bdec = logos::sdk::decode<::intents::Invoke_intent_response>(braw);
        CHECK(bdec.has_value());
        auto* bfail = std::get_if<::intents::Invoke_intent_response_AR_Map_failure>(&bdec->arm);
        CHECK(bfail != nullptr && bfail->failure.code == ::intents::Error_code::Bad_request);
    }

    fn_destroy(instance);
    ::dlclose(dl);
}

}  // namespace

int main(int argc, char** argv) {
    if (argc == 2 && std::string(argv[1]) == "--print-config") {
        static constexpr char kHex[] = "0123456789abcdef";
        for (const std::uint8_t b : valid_config_input()) std::cout << kHex[b >> 4] << kHex[b & 0x0f];
        std::cout << "\n";
        return 0;
    }
    test_engine_domain_and_security();
    test_engine_unconfigured();
    test_engine_presenter_restart();
    test_engine_restricted_intents();
    test_engine_presenter_requests();
    test_engine_package_source();
    if (argc >= 2 && argv[1][0] != '\0') {
        test_c_abi_module_contract(argv[1]);
    } else {
        std::cout << "[2/3] Skipping C ABI dlopen test (no module path argument).\n";
    }
    std::cout << "[3/3] INTENTS_MODULE_TESTS_OK (" << g_passed << " assertions passed)\n";
    return 0;
}
