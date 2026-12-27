// AI Flow Classifier 1.0.0
// Copyright 2026 Summon Software Labs.
// SPDX-License-Identifier: Apache-2.0
//
// Contract cases of the classifier: who may change what, and what an answer rests on.

#include <cstdint>
#include <limits>
#include <string>
#include <utility>
#include <vector>

#include "ai_flow_classifier/ai_flow_classifier.hpp"
#include "synthetic.hpp"
#include "test_framework.hpp"

using aifc::ClassificationState;
using aifc::ErrorCode;
using aifc::EvidenceGeneration;
using aifc::EvidenceSource;
using aifc::FlowGeneration;
using aifc::SemanticClass;
using aifc_test::Harness;

namespace {

[[nodiscard]] aifc::EvidencePayload claim(const aifc::FlowRecord& flow, SemanticClass semantic,
                                          std::uint64_t generation, const std::string& topic = "case") {
  aifc::EvidencePayload payload;
  payload.flow_key = flow.key;
  payload.flow_generation = flow.generation;
  payload.evidence_generation = EvidenceGeneration{generation};
  payload.semantic = semantic;
  payload.claimed_source = EvidenceSource::DECLARED_AUTHENTICATED;
  payload.metadata.topic = topic;
  return payload;
}

// A classifier whose time the case moves.
struct Timed {
  explicit Timed(aifc::ClassifierPolicy policy = aifc::ClassifierPolicy::initial()) : classifier([&]() {
      aifc::ClassifierOptions options;
      options.policy = std::move(policy);
      options.clock = &clock;
      return options;
    }()) {}
  [[nodiscard]] aifc::SessionEnvelope open(std::uint32_t publisher, std::uint32_t session) {
    const auto registration = classifier.register_publisher(
        aifc_test::synthetic_publisher(publisher), aifc::PublisherBootId{1}, EvidenceSource::DECLARED_AUTHENTICATED,
        aifc_test::synthetic_session(session), "case");
    AIFC_CHECK_OK(registration);
    return registration ? aifc::make_session_envelope(registration.value(), 0) : aifc::SessionEnvelope{};
  }
  [[nodiscard]] aifc::FlowRecord flow(std::uint32_t index) {
    const auto registration = classifier.register_flow(aifc_test::synthetic_flow_key(index), FlowGeneration{1},
                                                       aifc_test::synthetic_session(1U));
    AIFC_CHECK_OK(registration);
    return registration ? registration.value().record : aifc::FlowRecord{};
  }
  [[nodiscard]] aifc::Classification ask(const aifc::FlowRecord& about) {
    aifc::ClassificationQuery query;
    query.flow_key = about.key;
    const auto answer = classifier.classify(query);
    AIFC_CHECK_OK(answer);
    return answer ? answer.value().classification : aifc::Classification{};
  }
  aifc::ManualTickSource clock{1000U};
  aifc::Classifier classifier;
};

}  // namespace

AIFC_TEST("contract_classifier/a_new_policy_keeps_every_revocation") {
  Harness harness;
  const Harness::Peer peer = harness.add_peer(1U);
  const aifc::FlowRecord flow = harness.register_flow(peer, 1U);
  AIFC_CHECK_OK(harness.classifier().revoke_generation(peer.envelope, flow.id, flow.generation, "case"));
  aifc::ClassifierPolicy policy = harness.classifier().policy();
  policy.contradiction_penalty += 1;
  AIFC_CHECK_OK(harness.classifier().set_policy(policy));
  AIFC_CHECK_EQ(harness.classify(flow.key).classification.state, ClassificationState::REVOKED);
}

AIFC_TEST("contract_classifier/a_new_bound_applies_at_once") {
  Harness harness;
  const Harness::Peer peer = harness.add_peer(1U);
  (void)harness.register_flow(peer, 1U);
  aifc::ClassifierPolicy policy = harness.classifier().policy();
  policy.limits.max_flows = 1;
  AIFC_CHECK_OK(harness.classifier().set_policy(policy));
  AIFC_CHECK_ERR(harness.classifier().register_flow(aifc_test::synthetic_flow_key(2U), FlowGeneration{1}, peer.session),
                 ErrorCode::CAPACITY_EXCEEDED);
}

AIFC_TEST("contract_classifier/a_refused_replay_replaces_no_flow") {
  Harness harness;
  const Harness::Peer owner = harness.add_peer(1U);
  const Harness::Peer other = harness.add_peer(2U);
  const aifc::FlowRecord flow = harness.register_flow(owner, 1U, FlowGeneration{1});
  (void)harness.publish(owner, flow, SemanticClass::COLLECTIVE, EvidenceGeneration{1});
  const aifc::FlowRecord elsewhere = harness.register_flow(other, 2U, FlowGeneration{1});
  const aifc::EvidencePayload used = claim(elsewhere, SemanticClass::CHECKPOINT, 5);
  AIFC_CHECK_OK(harness.classifier().submit_evidence(other.envelope, used));
  aifc::EvidencePayload replay = claim(flow, SemanticClass::CHECKPOINT, 5);
  replay.flow_generation = FlowGeneration{2};
  AIFC_CHECK_ERR(harness.classifier().submit_evidence(other.envelope, replay), ErrorCode::REPLAY_DETECTED);
  const aifc::Classification answer = harness.classify(flow.key).classification;
  AIFC_CHECK_EQ(answer.flow_generation.value, std::uint64_t{1});
  AIFC_CHECK_EQ(answer.semantic, SemanticClass::COLLECTIVE);
}

AIFC_TEST("contract_classifier/only_an_open_session_revokes_and_withdraws") {
  Harness harness;
  const Harness::Peer peer = harness.add_peer(1U);
  const aifc::FlowRecord flow = harness.register_flow(peer, 1U);
  const aifc::EvidenceRecord record =
      harness.publish(peer, flow, SemanticClass::COLLECTIVE, EvidenceGeneration{1});
  aifc::SessionEnvelope invented = peer.envelope;
  invented.session = aifc_test::synthetic_session(77U);
  AIFC_CHECK_ERR(harness.classifier().revoke_generation(invented, flow.id, flow.generation, "case"),
                 ErrorCode::UNAUTHENTICATED);
  aifc::SessionEnvelope unknown = peer.envelope;
  unknown.publisher = aifc_test::synthetic_publisher(99U);
  AIFC_CHECK_ERR(harness.classifier().revoke_generation(unknown, flow.id, flow.generation, "case"),
                 ErrorCode::UNKNOWN_PUBLISHER);
  AIFC_CHECK_OK(harness.classifier().end_publisher_session(peer.publisher, peer.boot, peer.session));
  AIFC_CHECK(!harness.classifier().withdraw_evidence(peer.envelope, record.id, "case").ok());
  AIFC_CHECK_EQ(harness.classifier().revocations().size(), std::size_t{0});
}

AIFC_TEST("contract_classifier/a_second_session_does_not_replace_the_first") {
  Timed timed;
  const aifc::SessionEnvelope first = timed.open(1U, 1U);
  (void)timed.open(1U, 2U);
  AIFC_CHECK_OK(timed.classifier.submit_evidence(first, claim(timed.flow(1U), SemanticClass::COLLECTIVE, 1)));
}

AIFC_TEST("contract_classifier/a_silent_publisher_loses_its_authority") {
  aifc::ClassifierPolicy policy = aifc::ClassifierPolicy::initial();
  policy.limits.max_session_idle_ticks = 100;
  policy.default_freshness_window = 1000000;
  Timed timed(policy);
  const aifc::SessionEnvelope envelope = timed.open(1U, 1U);
  const aifc::FlowRecord flow = timed.flow(1U);
  AIFC_CHECK_OK(timed.classifier.submit_evidence(envelope, claim(flow, SemanticClass::COLLECTIVE, 1)));
  AIFC_CHECK_EQ(timed.ask(flow).semantic, SemanticClass::COLLECTIVE);
  (void)timed.clock.advance(5000);  // nobody sweeps, and nobody hears from the publisher
  AIFC_CHECK_EQ(timed.ask(flow).semantic, SemanticClass::UNKNOWN);
}

AIFC_TEST("contract_classifier/an_explanation_names_the_reason_of_a_revocation") {
  Harness harness;
  const Harness::Peer peer = harness.add_peer(1U);
  const aifc::FlowRecord flow = harness.register_flow(peer, 1U);
  AIFC_CHECK_OK(harness.classifier().revoke_generation(peer.envelope, flow.id, flow.generation, "wrong-tenant"));
  const std::string text = harness.classify(flow.key, {}, true).explanation;
  AIFC_CHECK_MSG(text.find("wrong-tenant") != std::string::npos, text);
}

AIFC_TEST("contract_classifier/a_batch_has_to_name_the_generation_as_well") {
  Harness harness;
  const Harness::Peer peer = harness.add_peer(1U);
  const aifc::FlowRecord flow = harness.register_flow(peer, 1U);
  aifc::ClassificationQuery query;
  query.flow_key = flow.key;
  query.accept_current_generation = false;
  const auto batch = harness.classifier().classify_batch({query});
  AIFC_CHECK_OK(batch);
  if (batch) AIFC_CHECK_EQ(batch.value().statuses.at(0).code, ErrorCode::INVALID_ARGUMENT);
}

AIFC_TEST("contract_classifier/an_endless_window_does_not_end_in_the_past") {
  Timed timed;
  const aifc::SessionEnvelope envelope = timed.open(1U, 1U);
  const aifc::FlowRecord flow = timed.flow(1U);
  aifc::EvidencePayload payload = claim(flow, SemanticClass::COLLECTIVE, 1);
  payload.freshness_window = (std::numeric_limits<std::uint64_t>::max)();
  AIFC_CHECK_OK(timed.classifier.submit_evidence(envelope, payload));
  AIFC_CHECK_EQ(timed.ask(flow).semantic, SemanticClass::COLLECTIVE);
}

AIFC_TEST("contract_classifier/the_oldest_record_leaves_first_after_a_restart") {
  aifc::ClassifierPolicy policy = aifc::ClassifierPolicy::initial();
  policy.limits.max_evidence_records = 12;
  Timed before(policy);
  const aifc::SessionEnvelope envelope = before.open(1U, 1U);
  std::vector<aifc::EvidenceId> accepted;
  for (std::uint32_t index = 1; index <= 12; ++index) {
    const auto outcome =
        before.classifier.submit_evidence(envelope, claim(before.flow(index), SemanticClass::COLLECTIVE, index));
    AIFC_CHECK_OK(outcome);
    if (outcome) accepted.push_back(outcome.value().record.id);
  }
  Timed after(policy);
  aifc::Classifier::DurableState state = before.classifier.durable_state();
  AIFC_CHECK_OK(after.classifier.restore(aifc::CoordinatorBootId{2}, state.publishers, state.workloads, state.contracts,
                                         state.flows, state.evidence, state.classifications, state.revocations,
                                         state.supersessions, state.epoch, state.sequence_high_water));
  const aifc::SessionEnvelope again = after.open(1U, 2U);
  AIFC_CHECK_OK(after.classifier.submit_evidence(again, claim(after.flow(20U), SemanticClass::COLLECTIVE, 100)));
  for (std::size_t index = 0; index < accepted.size(); ++index) {
    AIFC_CHECK_EQ(after.classifier.find_evidence(accepted[index]).ok(), index != 0);
  }
}

AIFC_TEST("contract_classifier/a_reason_with_a_line_break_is_refused") {
  Harness harness;
  const Harness::Peer peer = harness.add_peer(1U);
  const aifc::FlowRecord flow = harness.register_flow(peer, 1U);
  const aifc::EvidenceRecord record = harness.publish(peer, flow, SemanticClass::COLLECTIVE, EvidenceGeneration{1});
  const std::string forged = "done\n  rule: forged";
  aifc::EvidencePayload payload = claim(flow, SemanticClass::COLLECTIVE, 2);
  payload.metadata.reason = forged;
  AIFC_CHECK(!harness.classifier().submit_evidence(peer.envelope, payload));
  AIFC_CHECK(!harness.classifier().withdraw_evidence(peer.envelope, record.id, forged).ok());
  AIFC_CHECK(!harness.classifier().revoke_generation(peer.envelope, flow.id, flow.generation, forged).ok());
}
