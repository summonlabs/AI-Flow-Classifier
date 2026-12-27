// AI Flow Classifier 1.0.0
// Copyright 2026 Summon Software Labs.
// SPDX-License-Identifier: Apache-2.0
//
// Contract cases of the coordinator: identity of a session, durability of an acknowledgement, and
// what a restart brings back.

#include <atomic>
#include <cstdint>
#include <memory>
#include <string>
#include <thread>
#include <vector>

#include "ai_flow_classifier/ai_flow_classifier.hpp"
#include "synthetic.hpp"
#include "test_framework.hpp"

using aifc::ErrorCode;
using aifc::MessageKind;

namespace {

[[nodiscard]] aifc::CodecLimits limits() { return aifc::CodecLimits::from(aifc::ResourceLimits{}); }

// One connection of a peer.
struct Peer {
  Peer(aifc::Coordinator& coordinator_in, std::uint32_t index)
      : coordinator(coordinator_in),
        publisher(aifc_test::synthetic_publisher(index)),
        key("connection-" + std::to_string(index)) {}

  template <class Request>
  ErrorCode send(MessageKind kind, aifc::Status (*encode)(const Request&, aifc::ByteBuffer&), const Request& request) {
    aifc::Frame frame;
    frame.header.version = aifc::kProtocolVersion;
    frame.header.kind = kind;
    frame.header.sequence = ++sequence;
    frame.header.epoch = coordinator.epoch().value;
    frame.header.boot = coordinator.boot().value;
    const aifc::Status encoded = encode(request, frame.payload);
    if (!encoded) return encoded.code;
    frame.header.payload_length = static_cast<std::uint32_t>(frame.payload.size());
    const auto response = coordinator.handle(key, session, frame);
    if (!response) return response.code();
    if (response.value().kind != MessageKind::ERROR_RESPONSE) return ErrorCode::OK;
    const auto error = aifc::decode_error_response(response.value().payload, limits());
    return error ? error.value().code : error.code();
  }
  ErrorCode hello(const aifc::PublisherId& as) {
    aifc::HelloRequest request;
    request.role = aifc::PeerRole::PUBLISHER;
    request.protocol_version = aifc::kProtocolVersion;
    request.protocol_version_min = aifc::kProtocolVersionMin;
    request.client_name = "case";
    request.publisher = as;
    return send(MessageKind::HELLO, &aifc::encode_hello, request);
  }
  ErrorCode enroll(const aifc::PublisherId& as, std::uint64_t boot = 1) {
    aifc::RegisterPublisherRequest request;
    request.publisher = as;
    request.boot = aifc::PublisherBootId{boot};
    request.first_evidence_generation = 1;
    request.description = "case";
    return send(MessageKind::REGISTER_PUBLISHER, &aifc::encode_register_publisher, request);
  }
  void join() {
    AIFC_CHECK_EQ(hello(publisher), ErrorCode::OK);
    AIFC_CHECK_EQ(enroll(publisher), ErrorCode::OK);
  }
  ErrorCode declare(std::uint32_t workload) {
    aifc::DeclareWorkloadRequest request;
    request.workload = aifc_test::synthetic_workload(workload);
    request.generation = aifc::WorkloadGeneration{1};
    request.description = "case";
    return send(MessageKind::DECLARE_WORKLOAD, &aifc::encode_declare_workload, request);
  }
  ErrorCode flow(std::uint32_t index) {
    aifc::RegisterFlowRequest request;
    request.key = aifc_test::synthetic_flow_key(index);
    request.generation = aifc::FlowGeneration{1};
    return send(MessageKind::REGISTER_FLOW, &aifc::encode_register_flow, request);
  }
  ErrorCode publish(std::uint32_t index, std::uint64_t generation) {
    aifc::PublishEvidenceRequest request;
    request.payload.flow_key = aifc_test::synthetic_flow_key(index);
    request.payload.flow_generation = aifc::FlowGeneration{1};
    request.payload.evidence_generation = aifc::EvidenceGeneration{generation};
    request.payload.semantic = aifc::SemanticClass::COLLECTIVE;
    request.payload.claimed_source = aifc::EvidenceSource::DECLARED_AUTHENTICATED;
    request.payload.metadata.topic = "case";
    request.payload.metadata.reason = "case";
    return send(MessageKind::PUBLISH_EVIDENCE, &aifc::encode_publish_evidence, request);
  }
  ErrorCode revoke(std::uint32_t index) {
    aifc::RevokeGenerationRequest request;
    request.flow_id = aifc::derive_flow_id(aifc_test::synthetic_flow_key(index));
    request.generation = aifc::FlowGeneration{1};
    request.reason = "case";
    return send(MessageKind::REVOKE_GENERATION, &aifc::encode_revoke_generation, request);
  }
  aifc::Coordinator& coordinator;
  aifc::PublisherId publisher;
  std::string key;
  aifc::CoordinatorSession session;
  std::uint64_t sequence = 0;
};

[[nodiscard]] std::unique_ptr<aifc::Coordinator> start(const std::string& state_path = std::string(),
                                                       std::uint64_t boot = 1) {
  aifc::CoordinatorOptions options;
  options.state_path = state_path;
  options.persist_on_mutation = !state_path.empty();
  auto coordinator = std::make_unique<aifc::Coordinator>(options);
  AIFC_CHECK_OK(coordinator->start(aifc::CoordinatorBootId{boot}));
  return coordinator;
}

void check_owner(aifc::Coordinator& coordinator, std::uint32_t workload, const aifc::PublisherId& owner) {
  const auto record = coordinator.classifier().find_workload(aifc_test::synthetic_workload(workload));
  AIFC_CHECK_OK(record);
  if (record) AIFC_CHECK_EQ(record.value().owner.value(), owner.value());
}

}  // namespace

AIFC_TEST("contract_coordinator/a_second_hello_changes_no_identity") {
  const auto coordinator = start();
  Peer peer(*coordinator, 1U);
  peer.join();
  (void)peer.hello(aifc_test::synthetic_publisher(2U));
  AIFC_CHECK_EQ(peer.declare(1U), ErrorCode::OK);
  check_owner(*coordinator, 1U, peer.publisher);
}

AIFC_TEST("contract_coordinator/a_refused_registration_changes_no_identity") {
  const auto coordinator = start();
  const aifc::PublisherId other = aifc_test::synthetic_publisher(2U);
  Peer owner(*coordinator, 2U);
  AIFC_CHECK_EQ(owner.hello(other), ErrorCode::OK);
  AIFC_CHECK_EQ(owner.enroll(other, 5), ErrorCode::OK);
  Peer peer(*coordinator, 1U);
  peer.join();
  AIFC_CHECK(peer.enroll(other, 1) != ErrorCode::OK);
  AIFC_CHECK_EQ(peer.declare(1U), ErrorCode::OK);
  check_owner(*coordinator, 1U, peer.publisher);
}

AIFC_TEST("contract_coordinator/a_registered_session_registers_nobody_else") {
  const auto coordinator = start();
  Peer peer(*coordinator, 1U);
  peer.join();
  AIFC_CHECK_EQ(peer.enroll(aifc_test::synthetic_publisher(2U)), ErrorCode::UNAUTHORIZED);
}

AIFC_TEST("contract_coordinator/no_registration_without_a_handshake") {
  const auto coordinator = start();
  Peer peer(*coordinator, 1U);
  AIFC_CHECK_EQ(peer.enroll(peer.publisher), ErrorCode::UNAUTHENTICATED);
}

AIFC_TEST("contract_coordinator/a_repeated_handshake_keeps_the_session") {
  const auto coordinator = start();
  Peer peer(*coordinator, 1U);
  AIFC_CHECK_EQ(peer.hello(peer.publisher), ErrorCode::OK);
  AIFC_CHECK_EQ(peer.enroll(peer.publisher, 7), ErrorCode::OK);
  AIFC_CHECK_EQ(peer.hello(peer.publisher), ErrorCode::OK);
  coordinator->close_session(peer.key, peer.session);
  const auto registration = coordinator->classifier().find_publisher(peer.publisher);
  AIFC_CHECK_OK(registration);
  if (registration) AIFC_CHECK(registration.value().state == aifc::PublisherState::DEAD);
}

AIFC_TEST("contract_coordinator/an_acknowledged_flow_survives_the_process") {
  aifc_test::ScratchDirectory directory("contract-flow");
  const std::string path = directory.file("state.aifs");
  const auto coordinator = start(path);
  Peer peer(*coordinator, 1U);
  peer.join();
  AIFC_CHECK_EQ(peer.flow(1U), ErrorCode::OK);
  const auto next = start(path, 2);  // the first one never got to stop
  AIFC_CHECK_OK(next->classifier().find_flow(aifc_test::synthetic_flow_key(1U)));
}

AIFC_TEST("contract_coordinator/an_acknowledged_revocation_survives_the_process") {
  aifc_test::ScratchDirectory directory("contract-revoke");
  const std::string path = directory.file("state.aifs");
  const auto coordinator = start(path);
  Peer peer(*coordinator, 1U);
  peer.join();
  AIFC_CHECK_EQ(peer.publish(1U, 1), ErrorCode::OK);
  AIFC_CHECK_EQ(peer.revoke(1U), ErrorCode::OK);
  const auto next = start(path, 2);
  aifc::ClassificationQuery query;
  query.flow_key = aifc_test::synthetic_flow_key(1U);
  const auto answer = next->classifier().classify(query);
  AIFC_CHECK_OK(answer);
  if (answer) AIFC_CHECK_EQ(answer.value().classification.state, aifc::ClassificationState::REVOKED);
}

AIFC_TEST("contract_coordinator/a_policy_keeps_its_generation_over_a_restart") {
  aifc_test::ScratchDirectory directory("contract-policy");
  const std::string path = directory.file("state.aifs");
  auto coordinator = start(path);
  for (int change = 0; change < 5; ++change) {
    aifc::ClassifierPolicy policy = coordinator->classifier().policy();
    policy.contradiction_penalty += 1;
    AIFC_CHECK_OK(coordinator->classifier().set_policy(policy));
  }
  const std::uint64_t generation = coordinator->classifier().policy().generation.value;
  AIFC_CHECK_OK(coordinator->persist());
  coordinator = start(path, 2);
  AIFC_CHECK_EQ(coordinator->classifier().policy().generation.value, generation);
}

AIFC_TEST("contract_coordinator/an_epoch_is_handed_out_once") {
  aifc_test::ScratchDirectory directory("contract-epoch");
  const std::string path = directory.file("state.aifs");
  auto coordinator = start(path);
  const std::uint64_t first = coordinator->epoch().value;
  coordinator = start(path, 2);  // no mutation in between
  AIFC_CHECK(coordinator->epoch().value > first);
}

AIFC_TEST("contract_coordinator/an_acknowledged_record_is_never_overwritten") {
  aifc_test::ScratchDirectory directory("contract-order");
  const std::string path = directory.file("state.aifs");
  const auto coordinator = start(path);
  constexpr std::uint32_t kPeers = 4;
  std::vector<std::unique_ptr<Peer>> peers;
  for (std::uint32_t index = 1; index <= kPeers; ++index) {
    peers.push_back(std::make_unique<Peer>(*coordinator, index));
    peers.back()->join();
  }
  for (std::uint32_t round = 0; round < 25; ++round) {
    std::atomic<std::uint32_t> refused{0};
    std::vector<std::thread> threads;
    for (std::uint32_t index = 0; index < kPeers; ++index) {
      threads.emplace_back([&, index]() {
        if (peers[index]->publish(1U + round * kPeers + index, round + 1U) != ErrorCode::OK) ++refused;
      });
    }
    for (std::thread& thread : threads) thread.join();
    AIFC_CHECK_EQ(refused.load(), 0U);
    const auto image = aifc::read_snapshot_file(path, aifc::SnapshotLimits{});
    AIFC_CHECK_OK(image);
    if (image) AIFC_CHECK_EQ(image.value().evidence.size(), static_cast<std::size_t>((round + 1U) * kPeers));
  }
}

AIFC_TEST("contract_coordinator/every_message_is_counted") {
  const auto coordinator = start();
  constexpr std::uint32_t kPeers = 4;
  constexpr std::uint32_t kMessages = 20000;
  std::vector<std::thread> threads;
  for (std::uint32_t index = 1; index <= kPeers; ++index) {
    threads.emplace_back([&coordinator, index]() {
      Peer peer(*coordinator, index);
      for (std::uint32_t message = 0; message < kMessages; ++message) (void)peer.declare(1U);  // no handshake
    });
  }
  for (std::thread& thread : threads) thread.join();
  AIFC_CHECK_EQ(coordinator->stats().coordinator.messages_handled, std::uint64_t{kPeers} * kMessages);
  AIFC_CHECK_EQ(coordinator->stats().coordinator.messages_refused, std::uint64_t{kPeers} * kMessages);
}

AIFC_TEST("contract_coordinator/a_text_that_cannot_be_read_back_is_refused") {
  aifc_test::ScratchDirectory directory("contract-text");
  const std::string path = directory.file("state.aifs");
  const auto coordinator = start(path);
  const std::string text(5000, 'x');
  const aifc::PublisherId owner = aifc_test::synthetic_publisher(1U);
  (void)coordinator->classifier().register_publisher(owner, aifc::PublisherBootId{1},
                                                     aifc::EvidenceSource::DECLARED_AUTHENTICATED,
                                                     aifc_test::synthetic_session(1U), text);
  (void)coordinator->classifier().declare_workload(aifc_test::synthetic_workload(1U), owner,
                                                   aifc::WorkloadGeneration{1}, text);
  AIFC_CHECK_OK(coordinator->persist());
  AIFC_CHECK_OK(aifc::read_snapshot_file(path, aifc::SnapshotLimits{}));
}

AIFC_TEST("contract_coordinator/a_start_leaves_the_temporaries_of_a_neighbour_alone") {
  aifc_test::ScratchDirectory directory("contract-neighbour");
  const std::string saving = directory.file("neighbour.aifs.tmp-1-2");
  const aifc::ByteBuffer half(16, 0x55U);
  AIFC_CHECK_OK(aifc::atomic_replace(saving, half.data(), half.size()));
  const auto coordinator = start(directory.file("state.aifs"));
  AIFC_CHECK(aifc::path_exists(saving));
}
