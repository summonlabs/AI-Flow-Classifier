// AI Flow Classifier 1.0.0
// Copyright 2026 Summon Software Labs.
// SPDX-License-Identifier: Apache-2.0
//
// What the durable state promises: a file that was written can be loaded, a state that could not be
// loaded never replaces one that can, and clearing up touches nobody else's files.

#include <string>

#include "ai_flow_classifier/ai_flow_classifier.hpp"
#include "synthetic.hpp"
#include "test_framework.hpp"

namespace {

[[nodiscard]] aifc::StateSnapshot state_with_description(const std::string& description) {
  aifc::StateSnapshot state;
  state.epoch = aifc::CoordinatorEpoch{3};
  state.boot = aifc::CoordinatorBootId{1};
  state.policy = aifc::ClassifierPolicy::initial();
  aifc::PublisherRecord publisher;
  publisher.id = aifc::make_publisher_id("publisher-1");
  publisher.highest_boot = aifc::PublisherBootId{1};
  publisher.description = description;
  state.publishers.push_back(publisher);
  return state;
}

AIFC_TEST("contract_snapshot/a_state_that_cannot_be_read_back_does_not_replace_the_file") {
  const aifc_test::ScratchDirectory scratch("contract_snapshot_replace");
  const std::string path = scratch.file("state.aifs");
  const aifc::SnapshotLimits limits;
  AIFC_CHECK_OK(aifc::write_snapshot_file(path, state_with_description("before"), limits));

  const aifc::Status written =
      aifc::write_snapshot_file(path, state_with_description(std::string(600, 'd')), limits);
  AIFC_CHECK_MSG(!written.ok(), "a state that no build can load was reported as written");

  const auto loaded = aifc::read_snapshot_file(path, limits);
  AIFC_CHECK_OK(loaded);
  AIFC_CHECK(loaded.ok() && loaded.value().publishers.size() == 1U &&
             loaded.value().publishers.front().description == "before");
}

AIFC_TEST("contract_snapshot/a_record_withdrawn_with_a_long_reason_is_loaded_again") {
  const aifc_test::ScratchDirectory scratch("contract_snapshot_reason");
  const std::string path = scratch.file("state.aifs");
  const aifc::SnapshotLimits limits;

  aifc::StateSnapshot state = state_with_description("publisher");
  aifc::EvidenceRecord record;
  record.id = aifc::make_evidence_id("ev-1");
  record.publisher = aifc::make_publisher_id("publisher-1");
  record.generation = aifc::EvidenceGeneration{1};
  record.state = aifc::EvidenceState::EVIDENCE_SUPERSEDED;
  record.state_reason = std::string(3000, 'w');
  record.content_digest = aifc::compute_evidence_digest(record);
  state.evidence.push_back(record);

  AIFC_CHECK_OK(aifc::write_snapshot_file(path, state, limits));
  const auto loaded = aifc::read_snapshot_file(path, limits);
  AIFC_CHECK_OK(loaded);
  AIFC_CHECK(loaded.ok() && loaded.value().evidence.size() == 1U &&
             loaded.value().evidence.front().state_reason == record.state_reason);
}

AIFC_TEST("contract_snapshot/only_the_temporaries_of_the_named_file_are_removed") {
  const aifc_test::ScratchDirectory scratch("contract_snapshot_orphans");
  const std::uint8_t byte_value = 1;
  const std::string own = scratch.file("coordinator.aifs.tmp-1-2");
  const std::string other = scratch.file("my-coordinator.aifs.tmp-1-2");
  const std::string longer = scratch.file("coordinator.aifs.second.tmp-1-2");
  const std::string state = scratch.file("coordinator.aifs");
  for (const std::string& name : {own, other, longer, state}) {
    AIFC_CHECK_OK(aifc::atomic_replace(name, &byte_value, 1));
  }
  const auto removed = aifc::recover_orphan_temporaries(scratch.path(), "coordinator.aifs");
  AIFC_CHECK_OK(removed);
  AIFC_CHECK_EQ(removed.value(), 1U);
  AIFC_CHECK(!aifc::path_exists(own));
  AIFC_CHECK_MSG(aifc::path_exists(other), "the temporary of my-coordinator.aifs was removed");
  AIFC_CHECK_MSG(aifc::path_exists(longer), "the temporary of coordinator.aifs.second was removed");
  AIFC_CHECK(aifc::path_exists(state));
}

}  // namespace
