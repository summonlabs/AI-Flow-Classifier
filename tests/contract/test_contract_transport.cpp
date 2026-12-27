// AI Flow Classifier 1.0.0
// Copyright 2026 Summon Software Labs.
// SPDX-License-Identifier: Apache-2.0
//
// What the transport promises over real loopback sockets: every complete frame is delivered, and one
// connection or listener never depends on what another one does.

#include <chrono>
#include <cstdint>
#include <string>
#include <utility>

#include "ai_flow_classifier/ai_flow_classifier.hpp"
#include "test_framework.hpp"

namespace {

using std::chrono::milliseconds;

// A connected pair: what a client sends arrives at the accepted side.
struct Pair {
  aifc::TcpListener listener;
  aifc::Socket client;
  aifc::Socket server;

  Pair() {
    AIFC_CHECK_OK(aifc::SocketSubsystem::acquire());
    auto listening = aifc::TcpListener::listen_loopback(0, 4);
    AIFC_CHECK_OK(listening);
    listener = std::move(listening).value();
    auto connected = aifc::connect_loopback(listener.port());
    AIFC_CHECK_OK(connected);
    client = std::move(connected).value();
    auto accepted = listener.accept(milliseconds(5000));
    AIFC_CHECK_OK(accepted);
    server = std::move(accepted).value();
  }
  ~Pair() {
    client.close();
    server.close();
    listener.close();
    aifc::SocketSubsystem::release();
  }
  Pair(const Pair&) = delete;
  Pair& operator=(const Pair&) = delete;
};

// Several frames as one piece of the stream, as a peer that does not wait for answers sends them.
[[nodiscard]] aifc::ByteBuffer frames(int count, std::size_t payload_bytes) {
  aifc::ByteBuffer stream;
  for (int i = 1; i <= count; ++i) {
    aifc::FrameHeader header;
    header.kind = aifc::MessageKind::STATS_REQUEST;
    header.sequence = static_cast<std::uint64_t>(i);
    const auto frame = aifc::encode_frame(header, aifc::ByteBuffer(payload_bytes, std::uint8_t{5}),
                                          aifc::kMaxFramePayload);
    AIFC_CHECK_OK(frame);
    stream.insert(stream.end(), frame.value().begin(), frame.value().end());
  }
  return stream;
}

AIFC_TEST("contract_transport/frames_that_arrive_together_are_all_delivered") {
  Pair pair;
  aifc::Channel channel(std::move(pair.server), 1024);
  const aifc::ByteBuffer stream = frames(5, 900);
  AIFC_CHECK_OK(pair.client.send(stream.data(), stream.size()));
  for (std::uint64_t expected = 1; expected <= 5U; ++expected) {
    const auto frame = channel.receive(milliseconds(5000));
    AIFC_CHECK_MSG(frame.ok() && frame.value().header.sequence == expected,
                   "frame " << expected << " of 5: " << aifc::render_status(frame.status()));
    if (!frame) break;
  }
}

AIFC_TEST("contract_transport/a_channel_that_is_moved_keeps_what_it_has_received") {
  Pair pair;
  aifc::Channel first(std::move(pair.server), 4096);
  const aifc::ByteBuffer stream = frames(3, 100);
  AIFC_CHECK_OK(pair.client.send(stream.data(), stream.size()));
  AIFC_CHECK_OK(first.receive(milliseconds(5000)));

  aifc::Channel second(std::move(first));
  const auto next = second.receive(milliseconds(1000));
  AIFC_CHECK_OK(next);
  AIFC_CHECK_EQ(next.value().header.sequence, std::uint64_t{2});

  aifc::Channel third;
  third = std::move(second);
  const auto last = third.receive(milliseconds(1000));
  AIFC_CHECK_OK(last);
  AIFC_CHECK_EQ(last.value().header.sequence, std::uint64_t{3});
}

AIFC_TEST("contract_transport/closing_one_listener_leaves_the_other_one_usable") {
  // Two components of one program, each with its own reference and its own listener.
  AIFC_CHECK_OK(aifc::SocketSubsystem::acquire());
  auto first = aifc::TcpListener::listen_loopback(0, 4);
  AIFC_CHECK_OK(first);
  AIFC_CHECK_OK(aifc::SocketSubsystem::acquire());
  auto second = aifc::TcpListener::listen_loopback(0, 4);
  AIFC_CHECK_OK(second);

  first.value().close();
  aifc::SocketSubsystem::release();

  const auto quiet = second.value().accept(milliseconds(0));
  AIFC_CHECK_MSG(quiet.ok(), "the second listener was shut down with the first: "
                                 << aifc::render_status(quiet.status()));
  AIFC_CHECK_EQ(aifc::SocketSubsystem::acquire_count(), 1U);
  second.value().close();
  aifc::SocketSubsystem::release();
}

AIFC_TEST("contract_transport/a_closed_connection_leaves_no_reference_behind") {
  AIFC_CHECK_OK(aifc::SocketSubsystem::acquire());
  auto listener = aifc::TcpListener::listen_loopback(0, 8);
  AIFC_CHECK_OK(listener);
  const std::uint32_t before = aifc::SocketSubsystem::acquire_count();
  for (int i = 0; i < 5; ++i) {
    auto client = aifc::connect_loopback(listener.value().port());
    AIFC_CHECK_OK(client);
    client.value().close();
  }
  AIFC_CHECK_EQ(aifc::SocketSubsystem::acquire_count(), before);
  listener.value().close();
  aifc::SocketSubsystem::release();
}

AIFC_TEST("contract_transport/a_port_that_nobody_serves_is_reported_after_a_brief_retry") {
  AIFC_CHECK_OK(aifc::SocketSubsystem::acquire());
  std::uint16_t port = 0;
  {
    auto listener = aifc::TcpListener::listen_loopback(0, 1);
    AIFC_CHECK_OK(listener);
    port = listener.value().port();
  }
  const auto start = std::chrono::steady_clock::now();
  const auto connected = aifc::connect_loopback(port);
  const auto elapsed =
      std::chrono::duration_cast<std::chrono::seconds>(std::chrono::steady_clock::now() - start);
  AIFC_CHECK(!connected.ok());
  // The documented retry is 40 times 25 ms.
  AIFC_CHECK_MSG(elapsed.count() < 30, "the refusal took " << elapsed.count() << " s");
  aifc::SocketSubsystem::release();
}

}  // namespace
