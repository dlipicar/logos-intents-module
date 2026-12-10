// [G985] Writes intents_module's `logos.module_configuration.configuration_declaration`
// (CONFIG §2): the configuration schema's document, its root, and the schema commitment
// `lcn-common describe` computed for that same document. A deployment puts these bytes in
// the module's `configuration` field and its protected value in `provisioned_configuration`
// (core `host_config.cddl`, `lcn.app_module`). The roots come from the generated header,
// never typed by hand.
//
// Usage: config_declaration CONFIG.cddl ROOT OUT.cbor

#include "intents_module.hpp"
#include "logos_types.h"

#include <logos/sdk/cbor.hpp>

#include <fstream>
#include <iostream>
#include <iterator>
#include <string>
#include <vector>

int main(int argc, char** argv) {
    if (argc != 4) {
        std::cerr << "usage: config_declaration CONFIG.cddl ROOT OUT.cbor\n";
        return 2;
    }
    std::ifstream in(argv[1], std::ios::binary);
    if (!in) {
        std::cerr << "cannot read " << argv[1] << "\n";
        return 1;
    }
    const std::string document((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());

    namespace cbor = logos::sdk::cbor;
    const auto& roots = logos::sdk::gen::desc_intents_module::configuration_roots;
    std::vector<cbor::Entry> commitment;
    commitment.push_back({cbor::Value::text("commitment_model"),
                          cbor::Value::text(LOGOS_SCHEMA_COMMITMENT_COMMITMENT_MODEL_LITERAL)});
    commitment.push_back({cbor::Value::text("hash_profile"),
                          cbor::Value::text(LOGOS_SCHEMA_COMMITMENT_HASH_PROFILE_LITERAL)});
    commitment.push_back({cbor::Value::text("hash_suite"),
                          cbor::Value::text(LOGOS_SCHEMA_COMMITMENT_HASH_SUITE_LITERAL)});
    commitment.push_back({cbor::Value::text("schema_root"), cbor::Value::bytes(roots.schema_root)});
    commitment.push_back({cbor::Value::text("schema_subtree_root"), cbor::Value::bytes(roots.subtree_root)});

    std::vector<cbor::Entry> binding;
    binding.push_back({cbor::Value::text("document"), cbor::Value::text(document)});
    binding.push_back({cbor::Value::text("root"), cbor::Value::text(argv[2])});
    binding.push_back({cbor::Value::text("schema_commitment"), cbor::Value::map(std::move(commitment))});

    std::vector<cbor::Entry> declaration;
    declaration.push_back({cbor::Value::text("schema"), cbor::Value::map(std::move(binding))});
    const std::vector<std::uint8_t> bytes = cbor::encode(cbor::Value::map(std::move(declaration)));

    std::ofstream out(argv[3], std::ios::binary);
    out.write(reinterpret_cast<const char*>(bytes.data()), static_cast<std::streamsize>(bytes.size()));
    return out ? 0 : 1;
}
