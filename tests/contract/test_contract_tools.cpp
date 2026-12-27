// AI Flow Classifier 1.0.0
// Copyright 2026 Summon Software Labs.
// SPDX-License-Identifier: Apache-2.0
//
// What the ai-flow-classifier program promises: the documented exit codes, input that is read as it was
// written or refused, and success only for an answer that has been delivered.

#include <cstdint>
#include <cstdlib>
#include <filesystem>
#include <string>

#if !defined(_WIN32)
#include <sys/wait.h>
#endif

#include "ai_flow_classifier/ai_flow_classifier.hpp"
#include "synthetic.hpp"
#include "test_framework.hpp"

#if defined(AIFC_TOOL)

namespace {

struct Run {
  int code = -1;
  std::string output;
};

[[nodiscard]] std::string quoted(const std::string& text) { return "\"" + text + "\""; }

void write_text(const std::string& path, const std::string& text) {
  AIFC_CHECK_OK(aifc::atomic_replace(path, reinterpret_cast<const std::uint8_t*>(text.data()),
                                     text.size()));
}

[[nodiscard]] int shell(const std::string& command) {
#if defined(_WIN32)
  // The outer pair of quotes is the one that cmd removes.  The names are UTF-8 here as everywhere.
  const std::u8string line(command.begin(), command.end());
  return ::_wsystem((L"\"" + std::filesystem::path(line).wstring() + L"\"").c_str());
#else
  const int status = std::system(command.c_str());
  return WIFEXITED(status) ? WEXITSTATUS(status) : -1;
#endif
}

[[nodiscard]] Run run_tool(const aifc_test::ScratchDirectory& scratch, const std::string& arguments) {
  const std::string out = scratch.file("out.txt");
  Run result;
  result.code = shell(quoted(AIFC_TOOL) + " " + arguments + " > " + quoted(out) + " 2>&1");
  const auto bytes = aifc::read_all(out, 1U << 20);
  AIFC_CHECK_OK(bytes);
  result.output.assign(bytes.value().begin(), bytes.value().end());
  return result;
}

[[nodiscard]] Run check_policy(const aifc_test::ScratchDirectory& scratch, const std::string& text) {
  const std::string path = scratch.file("policy.json");
  write_text(path, text);
  return run_tool(scratch, "policy-check " + quoted(path));
}

AIFC_TEST("contract_tools/a_missing_or_an_extra_argument_is_a_usage_error") {
  const aifc_test::ScratchDirectory scratch("contract_tools_usage");
  const std::string policy = scratch.file("policy.json");
  write_text(policy, "{}");
  AIFC_CHECK_EQ(run_tool(scratch, "policy-check " + quoted(policy)).code, 0);
  AIFC_CHECK_EQ(run_tool(scratch, "scenario").code, 64);
  AIFC_CHECK_EQ(run_tool(scratch, "version now").code, 64);
  AIFC_CHECK_EQ(run_tool(scratch, "policy-check " + quoted(policy) + " missing.json").code, 64);
}

AIFC_TEST("contract_tools/a_key_that_is_written_twice_is_a_format_failure") {
  const aifc_test::ScratchDirectory scratch("contract_tools_twice");
  const Run result = check_policy(scratch, R"({"generation": 1, "generation": 2})");
  AIFC_CHECK_MSG(result.code == 65, "exit code " << result.code << ": " << result.output);
}

AIFC_TEST("contract_tools/a_number_that_does_not_fit_its_field_is_refused") {
  const aifc_test::ScratchDirectory scratch("contract_tools_numbers");
  const std::string hint_before =
      R"({"allow_heuristic_evidence": true, "heuristic_adapters": [{"name": "a", "enabled": true}],)"
      R"( "port_hints": [{"transport": "TCP", "semantic_class": "SHUFFLE", "adapter": "a", "port": )";
  AIFC_CHECK_EQ(check_policy(scratch, hint_before + "29500}]}").code, 0);
  AIFC_CHECK_EQ(check_policy(scratch, R"({"default_freshness_window": 6e4})").code, 0);
  for (const std::string& text :
       {hint_before + "95036}]}", std::string(R"({"contradiction_penalty": 4294967296})"),
        std::string(R"({"contradiction_penalty": -5})"),
        std::string(R"({"minimum_publishable_confidence": 0.5})"),
        std::string(R"({"generation": "7"})"),
        std::string(R"({"allow_heuristic_evidence": "true"})")}) {
    const Run result = check_policy(scratch, text);
    AIFC_CHECK_MSG(result.code == 65, "exit code " << result.code << " for " << text);
  }
}

AIFC_TEST("contract_tools/a_large_generation_is_read_exactly") {
  const aifc_test::ScratchDirectory scratch("contract_tools_exact");
  const Run result = check_policy(scratch, R"({"generation": 9007199254740993})");
  AIFC_CHECK_EQ(result.code, 0);
  AIFC_CHECK_MSG(result.output.find("policy_generation 9007199254740993") != std::string::npos,
                 result.output);
}

AIFC_TEST("contract_tools/an_answer_that_cannot_be_written_is_not_a_success") {
  const aifc_test::ScratchDirectory scratch("contract_tools_output");
  const std::string readable = scratch.file("readable.txt");
  write_text(readable, "text");
  // The program's output is a file that is open for reading only.
  AIFC_CHECK_EQ(shell(quoted(AIFC_TOOL) + " classes 1<" + quoted(readable)), 70);
}

AIFC_TEST("contract_tools/a_state_path_with_foreign_letters_holds_the_state") {
  const aifc_test::ScratchDirectory scratch("contract_tools_path");
  const std::string scenario = scratch.file("scenario.json");
  write_text(scenario, R"({"steps": [{"action": "persist"}]})");
  const std::string state = scratch.file("\xE6\x97\xA5\xE6\x9C\xAC") + "/state.aifs";
  const Run result = run_tool(scratch, "scenario " + quoted(scenario) + " --state " + quoted(state));
  AIFC_CHECK_MSG(result.code == 0, "exit code " << result.code << ": " << result.output);
  AIFC_CHECK(aifc::path_exists(state));
}

}  // namespace

#endif  // AIFC_TOOL
