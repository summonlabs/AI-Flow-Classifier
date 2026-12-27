// AI Flow Classifier 1.0.0
// Copyright 2026 Summon Software Labs.
// SPDX-License-Identifier: Apache-2.0
//
// Contract cases of the registries, the evidence store and the decision history.

#include <cstdint>
#include <string>
#include <vector>

#include "ai_flow_classifier/ai_flow_classifier.hpp"
#include "synthetic.hpp"
#include "test_framework.hpp"

using aifc::EvidenceSource;
using aifc_test::synthetic_publisher;
using aifc_test::synthetic_session;

namespace {

constexpr aifc::PublisherBootId kBoot{1};

[[nodiscard]] aifc::Result<aifc::PublisherRegistration> bind(aifc::PublisherRegistry& registry,
                                                             const aifc::PublisherId& id, std::uint32_t session,
                                                             EvidenceSource ceiling, std::uint64_t epoch = 1) {
  return registry.bind_session(id, kBoot, aifc::CoordinatorEpoch{epoch}, aifc::CoordinatorBootId{1}, ceiling,
                               synthetic_session(session), 100, "case");
}

[[nodiscard]] aifc::WorkloadContract proposal(std::uint32_t index, std::uint32_t workload,
                                              std::uint64_t generation) {
  aifc::WorkloadContract contract;
  contract.id = aifc_test::synthetic_contract(index);
  contract.workload = aifc_test::synthetic_workload(workload);
  contract.workload_generation = aifc::WorkloadGeneration{generation};
  contract.owner = synthetic_publisher(1U);
  contract.declared_class = aifc::SemanticClass::CHECKPOINT;
  contract.remote_port = 443;
  return contract;
}

[[nodiscard]] aifc::Status declare(aifc::WorkloadRegistry& registry, std::uint32_t workload,
                                   std::uint64_t generation, const std::string& description = "case") {
  return registry
      .declare_workload(aifc_test::synthetic_workload(workload), synthetic_publisher(1U),
                        aifc::WorkloadGeneration{generation}, 100, description, nullptr)
      .status();
}

[[nodiscard]] aifc::RevocationRecord revocation(const std::string& evidence) {
  aifc::RevocationRecord record;
  record.flow_id = aifc::derive_flow_id(aifc_test::synthetic_flow_key(1U));
  record.flow_generation = aifc::FlowGeneration{1};
  if (!evidence.empty()) record.evidence_id = aifc::make_evidence_id(evidence);
  return record;
}

}  // namespace

AIFC_TEST("contract_stores/an_empty_publisher_identity_is_refused") {
  aifc::PublisherRegistry registry(8, 1000);
  AIFC_CHECK(!bind(registry, aifc::PublisherId{}, 1U, EvidenceSource::DECLARED_AUTHENTICATED));
}

AIFC_TEST("contract_stores/a_session_has_the_ceiling_it_was_admitted_at") {
  aifc::PublisherRegistry registry(8, 1000);
  const aifc::PublisherId strong = synthetic_publisher(1U);
  AIFC_CHECK_OK(bind(registry, strong, 1U, EvidenceSource::DECLARED_AUTHENTICATED));
  const auto weaker = bind(registry, strong, 2U, EvidenceSource::HEURISTIC);
  AIFC_CHECK_OK(weaker);
  if (weaker) AIFC_CHECK_EQ(weaker.value().max_source, EvidenceSource::HEURISTIC);
}

AIFC_TEST("contract_stores/a_higher_ceiling_takes_effect") {
  aifc::PublisherRegistry registry(8, 1000);
  const aifc::PublisherId id = synthetic_publisher(1U);
  AIFC_CHECK_OK(bind(registry, id, 1U, EvidenceSource::HEURISTIC));
  AIFC_CHECK_OK(bind(registry, id, 2U, EvidenceSource::DECLARED_AUTHENTICATED));
  const auto found = registry.find(id);
  AIFC_CHECK_OK(found);
  if (found) AIFC_CHECK_EQ(found.value().max_source, EvidenceSource::DECLARED_AUTHENTICATED);
}

AIFC_TEST("contract_stores/an_incarnation_ends_with_its_last_session_in_a_new_epoch") {
  aifc::PublisherRegistry registry(8, 1000);
  const aifc::PublisherId id = synthetic_publisher(1U);
  AIFC_CHECK_OK(bind(registry, id, 1U, EvidenceSource::DECLARED_AUTHENTICATED));
  registry.clear_sessions();
  AIFC_CHECK_OK(bind(registry, id, 2U, EvidenceSource::DECLARED_AUTHENTICATED, 2));
  AIFC_CHECK_OK(registry.end_specific_session(id, kBoot, synthetic_session(2U), 200));
  AIFC_CHECK(!registry.is_live(id, kBoot));
}

AIFC_TEST("contract_stores/contact_without_a_session_revives_nothing") {
  aifc::PublisherRegistry registry(8, 1000);
  const aifc::PublisherId id = synthetic_publisher(1U);
  AIFC_CHECK_OK(bind(registry, id, 1U, EvidenceSource::DECLARED_AUTHENTICATED));
  registry.clear_sessions();
  (void)registry.touch(id, kBoot, 200);
  AIFC_CHECK(!registry.is_live(id, kBoot));
}

AIFC_TEST("contract_stores/a_new_generation_frees_the_slots_of_old_proposals") {
  aifc::WorkloadRegistry registry(8, 8, 1);
  AIFC_CHECK_OK(declare(registry, 1U, 1));
  AIFC_CHECK_OK(registry.propose_contract(proposal(1U, 1U, 1), 100));
  AIFC_CHECK_OK(declare(registry, 1U, 2));
  AIFC_CHECK_OK(registry.propose_contract(proposal(2U, 1U, 2), 100));
}

AIFC_TEST("contract_stores/a_retired_workload_frees_the_slots_of_its_proposals") {
  aifc::WorkloadRegistry registry(8, 8, 1);
  AIFC_CHECK_OK(declare(registry, 1U, 1));
  AIFC_CHECK_OK(declare(registry, 2U, 1));
  AIFC_CHECK_OK(registry.propose_contract(proposal(1U, 1U, 1), 100));
  AIFC_CHECK_OK(registry.retire_workload(aifc_test::synthetic_workload(1U), aifc::WorkloadGeneration{1}, 200));
  AIFC_CHECK_OK(registry.propose_contract(proposal(2U, 2U, 1), 100));
}

AIFC_TEST("contract_stores/a_refused_declaration_changes_nothing") {
  aifc::WorkloadRegistry registry(8, 8, 8);
  AIFC_CHECK_OK(declare(registry, 1U, 1, "before"));
  AIFC_CHECK_OK(registry.retire_workload(aifc_test::synthetic_workload(1U), aifc::WorkloadGeneration{1}, 200));
  AIFC_CHECK(!declare(registry, 1U, 1, "after").ok());
  const auto found = registry.find_workload(aifc_test::synthetic_workload(1U));
  AIFC_CHECK_OK(found);
  if (found) AIFC_CHECK_EQ(found.value().description, std::string("before"));
}

AIFC_TEST("contract_stores/withdrawals_do_not_push_a_revocation_out") {
  aifc::ClassificationIndex index(8, 16, 16, 16, 4);
  AIFC_CHECK_OK(index.record_revocation(revocation("")));
  for (int withdrawal = 0; withdrawal < 10; ++withdrawal) {
    AIFC_CHECK_OK(index.record_revocation(revocation("ev-" + std::to_string(withdrawal))));
  }
  AIFC_CHECK_EQ(index.revocations().size(), std::size_t{4});
  AIFC_CHECK(index.is_revoked(aifc::derive_flow_id(aifc_test::synthetic_flow_key(1U)), aifc::FlowGeneration{1}));
}

AIFC_TEST("contract_stores/a_bound_of_zero_keeps_no_records") {
  aifc::ClassificationIndex index(8, 16, 16, 0, 0);
  AIFC_CHECK_OK(index.record_revocation(revocation("ev-1")));
  AIFC_CHECK_OK(index.record_supersession(aifc::SupersessionRecord{}));
  AIFC_CHECK_EQ(index.revocations().size(), std::size_t{0});
  AIFC_CHECK_EQ(index.supersessions().size(), std::size_t{0});
}

AIFC_TEST("contract_stores/the_latest_decision_stays_the_latest_in_an_image") {
  aifc::ClassificationIndex index(64, 16, 16, 16, 16);
  aifc::Classification decision;
  decision.flow_id = aifc::derive_flow_id(aifc_test::synthetic_flow_key(1U));
  for (aifc::Tick tick = 1; tick <= 64; ++tick) {
    decision.decided_tick = tick;
    decision.flow_generation = aifc::FlowGeneration{1U + tick % 3U};
    AIFC_CHECK_OK(index.record(decision));
  }
  const std::vector<aifc::Classification> image = index.snapshot_classifications();
  AIFC_CHECK_EQ(image.size(), std::size_t{64});
  for (std::size_t position = 1; position < image.size(); ++position) {
    if (image[position].flow_generation != image[position - 1U].flow_generation) continue;
    AIFC_CHECK(image[position].decided_tick > image[position - 1U].decided_tick);
  }
}

AIFC_TEST("contract_stores/a_flow_bound_of_zero_indexes_nothing") {
  aifc::EvidenceStore store(8, 0, 8);
  aifc::EvidenceRecord record;
  record.id = aifc::make_evidence_id("ev-1");
  record.flow_id = aifc::derive_flow_id(aifc_test::synthetic_flow_key(1U));
  AIFC_CHECK_OK(store.insert(record));
  AIFC_CHECK_OK(store.find(record.id));
  const auto indexed = store.evidence_for_flow(record.flow_id);
  AIFC_CHECK_OK(indexed);
  if (indexed) AIFC_CHECK_EQ(indexed.value().size(), std::size_t{0});
}

AIFC_TEST("contract_stores/the_next_generation_is_an_acceptable_one") {
  aifc::FlowRegistry registry(8);
  const aifc::FlowKey key = aifc_test::synthetic_flow_key(1U);
  AIFC_CHECK_OK(registry.register_flow(key, aifc::FlowGeneration{aifc::FlowRegistry::kMaxAcceptableGeneration},
                                       synthetic_session(1U), 100));
  AIFC_CHECK(!registry.register_flow(key, aifc::FlowGeneration{0}, synthetic_session(1U), 101));
}
