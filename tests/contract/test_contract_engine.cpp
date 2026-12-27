// AI Flow Classifier 1.0.0
// Copyright 2026 Summon Software Labs.
// SPDX-License-Identifier: Apache-2.0
//
// Contract cases of the decision engine and of the digests it rests on.

#include <cstdint>
#include <limits>
#include <string>

#include "ai_flow_classifier/ai_flow_classifier.hpp"
#include "synthetic.hpp"
#include "test_framework.hpp"

using aifc::ClassificationState;
using aifc::EvidenceDisposition;
using aifc::EvidenceSource;
using aifc::SemanticClass;

namespace {

constexpr aifc::Tick kNow = 5000;

// One flow, asked about at one tick, with every publisher that speaks live.
struct Question {
  Question() {
    input.flow.key = aifc_test::synthetic_flow_key(1U);
    input.flow.id = aifc::derive_flow_id(input.flow.key);
    input.flow.generation = aifc::FlowGeneration{1};
    input.authority.epoch = aifc::CoordinatorEpoch{1};
    input.authority.coordinator_boot = aifc::CoordinatorBootId{1};
    input.authority.tick = kNow;
    input.policy = aifc::ClassifierPolicy::initial();
  }
  aifc::EvidenceRecord& say(const std::string& id, SemanticClass semantic, aifc::Seq seq) {
    aifc::EvidenceRecord record;
    record.id = aifc::make_evidence_id(id);
    record.publisher = aifc::make_publisher_id("speaker-" + id);
    record.publisher_boot = aifc::PublisherBootId{1};
    record.accepted_epoch = input.authority.epoch;
    record.accepted_boot = input.authority.coordinator_boot;
    record.flow_id = input.flow.id;
    record.flow_generation = input.flow.generation;
    record.generation = aifc::EvidenceGeneration{1};
    record.accepted_seq = seq;
    record.accepted_tick = kNow - 1;
    record.fresh_until = kNow + 1000;
    record.semantic = semantic;
    record.source = EvidenceSource::DECLARED_AUTHENTICATED;
    record.state = aifc::EvidenceState::EVIDENCE_CURRENT;
    record.confidence = aifc::source_confidence(record.source);
    record.content_digest = aifc::compute_evidence_digest(record);
    input.authority.known_publishers.insert(record.publisher.value());
    input.authority.live_publisher_boots.insert(
        aifc::AuthorityContext::boot_key(record.publisher, record.publisher_boot));
    input.evidence.push_back(record);
    return input.evidence.back();
  }
  [[nodiscard]] aifc::Classification answer() const { return aifc::DecisionEngine().decide(input); }
  aifc::DecisionInput input;
};

[[nodiscard]] aifc::ClassifierPolicy policy_with_hints(std::uint16_t count) {
  aifc::ClassifierPolicy policy = aifc::ClassifierPolicy::initial();
  policy.allow_heuristic_evidence = true;
  aifc::HeuristicAdapterPolicy adapter;
  adapter.name = "an-adapter-with-quite-a-long-name";
  adapter.enabled = true;
  policy.heuristic_adapters.push_back(adapter);
  for (std::uint16_t port = 1; port <= count; ++port) {
    aifc::PortHint hint;
    hint.transport = aifc::TransportProtocol::TCP;
    hint.port = port;
    hint.semantic = SemanticClass::COLLECTIVE;
    hint.adapter = adapter.name;
    policy.port_hints.push_back(hint);
  }
  return policy;
}

}  // namespace

AIFC_TEST("contract_engine/an_equal_rank_does_not_outrank") {
  Question question;
  question.say("ev-first", SemanticClass::COLLECTIVE, 10);
  question.say("ev-later", SemanticClass::CHECKPOINT, 20);
  const aifc::Classification answer = question.answer();
  AIFC_CHECK_EQ(answer.semantic, SemanticClass::CHECKPOINT);
  AIFC_CHECK_EQ(answer.contradictions.size(), std::size_t{1});
  if (answer.contradictions.size() == 1) {
    AIFC_CHECK_MSG(answer.contradictions[0].resolved_by.find("outranks") == std::string::npos,
                   "the explanation names a rule that did not decide: " + answer.contradictions[0].resolved_by);
  }
}

AIFC_TEST("contract_engine/the_candidate_that_fell_short_stays_cited") {
  Question question;
  question.input.policy.max_evidence_considered = 1;
  question.input.policy.contradiction_penalty = 9000;
  question.say("ev-first", SemanticClass::COLLECTIVE, 10);
  question.say("ev-later", SemanticClass::CHECKPOINT, 20);
  const aifc::Classification answer = question.answer();
  AIFC_CHECK_EQ(answer.state, ClassificationState::INSUFFICIENT);
  bool cited = false;
  for (const aifc::EvidenceCitation& citation : answer.citations) {
    if (citation.id.value() == "ev-later") cited = citation.disposition == EvidenceDisposition::BELOW_THRESHOLD;
  }
  AIFC_CHECK_MSG(cited, "the winner below the threshold is not cited as such");
}

AIFC_TEST("contract_engine/a_duplicate_identity_corroborates_nothing") {
  Question question;
  question.say("ev-same", SemanticClass::COLLECTIVE, 10);
  question.say("ev-same", SemanticClass::COLLECTIVE, 11);
  const aifc::Classification answer = question.answer();
  AIFC_CHECK_EQ(answer.corroboration_count, 0U);
  AIFC_CHECK_EQ(answer.state, ClassificationState::CURRENT);
}

AIFC_TEST("contract_engine/an_endless_window_keeps_a_contract_current") {
  Question question;
  question.input.policy.default_freshness_window = (std::numeric_limits<std::uint64_t>::max)();
  aifc::WorkloadRecord workload;
  workload.id = aifc_test::synthetic_workload(1U);
  workload.owner = aifc_test::synthetic_publisher(1U);
  workload.generation = aifc::WorkloadGeneration{1};
  workload.state = aifc::WorkloadState::ACTIVE;
  question.input.workloads.push_back(workload);
  aifc::WorkloadContract contract;
  contract.id = aifc_test::synthetic_contract(1U);
  contract.workload = workload.id;
  contract.workload_generation = workload.generation;
  contract.owner = workload.owner;
  contract.state = aifc::ContractState::ACTIVE;
  contract.declared_class = SemanticClass::CHECKPOINT;
  contract.match_any_remote_address = true;
  contract.definition_digest = aifc::compute_contract_digest(contract);
  question.input.active_contracts.push_back(contract);
  AIFC_CHECK_EQ(question.answer().semantic, SemanticClass::CHECKPOINT);
}

AIFC_TEST("contract_engine/a_long_policy_has_a_digest_of_its_own") {
  const aifc::ClassifierPolicy one = policy_with_hints(3000);
  aifc::ClassifierPolicy other = one;
  other.contradiction_penalty += 1;
  AIFC_CHECK(aifc::compute_policy_digest(one).to_hex() != aifc::compute_policy_digest(other).to_hex());
}

AIFC_TEST("contract_engine/a_long_contract_has_a_digest_of_its_own") {
  aifc::WorkloadContract one;
  one.id = aifc_test::synthetic_contract(1U);
  for (std::uint32_t address = 0; address < 4000; ++address) {
    one.remote_scope.push_back(aifc::IpAddress::from_v4(0x0A000000U + address));
  }
  aifc::WorkloadContract other = one;
  other.remote_scope.back() = aifc::IpAddress::from_v4(0x0B000000U);
  AIFC_CHECK(aifc::compute_contract_digest(one).to_hex() != aifc::compute_contract_digest(other).to_hex());
}

AIFC_TEST("contract_engine/a_long_policy_can_be_changed") {
  aifc::ClassifierOptions options;
  options.policy = policy_with_hints(3000);
  aifc::Classifier classifier(options);
  const std::uint64_t before = classifier.policy().generation.value;
  aifc::ClassifierPolicy changed = classifier.policy();
  changed.minimum_publishable_confidence += 1;
  AIFC_CHECK_OK(classifier.set_policy(changed));
  AIFC_CHECK_EQ(classifier.policy().generation.value, before + 1U);
  AIFC_CHECK_EQ(classifier.policy().minimum_publishable_confidence, changed.minimum_publishable_confidence);
}
