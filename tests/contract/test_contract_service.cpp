// AI Flow Classifier 1.0.0
// Copyright 2026 Summon Software Labs.
// SPDX-License-Identifier: Apache-2.0
//
// What the coordinator service promises over real loopback connections: a session lives as long as its
// peer keeps in contact, every refusal says why, and starting or stopping one service touches no other.

#include <chrono>
#include <cstdint>
#include <ctime>
#include <string>
#include <thread>
#include <utility>
#include <vector>

#if defined(_WIN32)
#include <windows.h>
#endif

#include "ai_flow_classifier/ai_flow_classifier.hpp"
#include "synthetic.hpp"
#include "test_framework.hpp"

namespace {

using std::chrono::milliseconds;

[[nodiscard]] aifc::CoordinatorServiceOptions service_options() {
  aifc::CoordinatorServiceOptions options;
  options.accept_slice = milliseconds(10);
  return options;
}

[[nodiscard]] aifc::CodecLimits default_limits() {
  return aifc::CodecLimits::from(aifc::ResourceLimits{});
}

class Client {
 public:
  explicit Client(std::uint16_t port) {
    auto connected = aifc::connect_loopback(port);
    AIFC_CHECK_OK(connected);
    if (connected) channel_ = aifc::Channel(std::move(connected).value(), aifc::kMaxFramePayload);
  }

  // Sends one request and returns the answer to it.
  [[nodiscard]] aifc::Result<aifc::Frame> ask(aifc::MessageKind kind,
                                              const aifc::ByteBuffer& payload) {
    const aifc::Status sent = channel_.send(kind, payload, epoch_, 1);
    if (!sent) return sent;
    return channel_.receive(milliseconds(10000));
  }

  [[nodiscard]] aifc::Result<aifc::Frame> greet() {
    aifc::HelloRequest hello;
    hello.client_name = "contract client";
    aifc::ByteBuffer payload;
    AIFC_CHECK_OK(aifc::encode_hello(hello, payload));
    aifc::Result<aifc::Frame> answer = ask(aifc::MessageKind::HELLO, payload);
    if (answer) epoch_ = answer.value().header.epoch;
    return answer;
  }

  [[nodiscard]] aifc::Result<aifc::Frame> register_as(const std::string& publisher) {
    aifc::RegisterPublisherRequest request;
    request.publisher = aifc::make_publisher_id(publisher);
    request.boot = aifc::PublisherBootId{1};
    aifc::ByteBuffer payload;
    AIFC_CHECK_OK(aifc::encode_register_publisher(request, payload));
    return ask(aifc::MessageKind::REGISTER_PUBLISHER, payload);
  }

  [[nodiscard]] aifc::Channel& channel() noexcept { return channel_; }

 private:
  aifc::Channel channel_;
  std::uint64_t epoch_ = 0;
};

[[nodiscard]] aifc::ErrorCode error_of(const aifc::Result<aifc::Frame>& answer) {
  if (!answer) return answer.code();
  if (answer.value().header.kind != aifc::MessageKind::ERROR_RESPONSE) return aifc::ErrorCode::OK;
  const auto error = aifc::decode_error_response(answer.value().payload, default_limits());
  AIFC_CHECK_OK(error);
  return error.value().code;
}

AIFC_TEST("contract_service/a_client_that_keeps_in_contact_keeps_its_session") {
  aifc::CoordinatorServiceOptions options = service_options();
  options.receive_timeout = milliseconds(2000);
  aifc::CoordinatorService service(options);
  AIFC_CHECK_OK(service.start(aifc::CoordinatorBootId{1}));
  {
    Client client(service.port());
    AIFC_CHECK_OK(client.greet());
    // Never silent for more than a tenth of the window, but longer than one window in total.
    for (int beat = 0; beat < 20; ++beat) {
      std::this_thread::sleep_for(milliseconds(200));
      const auto answer = client.ask(aifc::MessageKind::HEARTBEAT, {});
      AIFC_CHECK_MSG(answer.ok(), "heartbeat " << beat << " found the session closed: "
                                               << aifc::render_status(answer.status()));
      if (!answer) break;
    }
  }
  AIFC_CHECK_OK(service.stop());
}

// Processor time that this process has used, in milliseconds.
[[nodiscard]] std::uint64_t processor_millis() {
#if defined(_WIN32)
  FILETIME created{};
  FILETIME exited{};
  FILETIME kernel{};
  FILETIME user{};
  (void)::GetProcessTimes(::GetCurrentProcess(), &created, &exited, &kernel, &user);
  const auto ticks = [](const FILETIME& time) {
    return (static_cast<std::uint64_t>(time.dwHighDateTime) << 32) | time.dwLowDateTime;
  };
  return (ticks(kernel) + ticks(user)) / 10000U;
#else
  return static_cast<std::uint64_t>(std::clock()) * 1000U / static_cast<std::uint64_t>(CLOCKS_PER_SEC);
#endif
}

AIFC_TEST("contract_service/a_client_that_is_gone_makes_room_for_the_next_one") {
  aifc::CoordinatorServiceOptions options = service_options();
  options.receive_timeout = milliseconds(60000);
  options.worker_threads = 1;
  aifc::CoordinatorService service(options);
  AIFC_CHECK_OK(service.start(aifc::CoordinatorBootId{1}));
  for (int i = 0; i < 3; ++i) {
    Client client(service.port());
    AIFC_CHECK_MSG(error_of(client.greet()) == aifc::ErrorCode::OK,
                   "client " << i << " was not served although every other client has left");
  }
  AIFC_CHECK_OK(service.stop());
}

AIFC_TEST("contract_service/a_publisher_that_is_gone_costs_no_processor_time") {
  aifc::CoordinatorServiceOptions options = service_options();
  options.receive_timeout = milliseconds(20000);
  options.worker_threads = 4;
  aifc::CoordinatorService service(options);
  AIFC_CHECK_OK(service.start(aifc::CoordinatorBootId{1}));
  {
    std::vector<Client> clients;
    for (int i = 0; i < 4; ++i) {
      clients.emplace_back(service.port());
      AIFC_CHECK_OK(clients.back().greet());
      AIFC_CHECK_EQ(error_of(clients.back().register_as("gone-" + std::to_string(i))),
                    aifc::ErrorCode::OK);
    }
  }
  const std::uint64_t before = processor_millis();
  std::this_thread::sleep_for(milliseconds(3000));
  const std::uint64_t used = processor_millis() - before;
  AIFC_CHECK_MSG(used < 600U, "four closed connections used " << used << " ms in 3000 ms");
  AIFC_CHECK_OK(service.stop());
}

AIFC_TEST("contract_service/stopping_one_service_leaves_the_other_one_serving") {
  aifc::CoordinatorService first(service_options());
  aifc::CoordinatorService second(service_options());
  AIFC_CHECK_OK(first.start(aifc::CoordinatorBootId{1}));
  AIFC_CHECK_OK(second.start(aifc::CoordinatorBootId{1}));
  AIFC_CHECK_OK(first.stop());
  {
    Client client(second.port());
    AIFC_CHECK_EQ(error_of(client.greet()), aifc::ErrorCode::OK);
  }
  AIFC_CHECK_OK(second.stop());
}

AIFC_TEST("contract_service/a_start_on_an_occupied_port_leaves_the_state_untouched") {
  const aifc_test::ScratchDirectory scratch("contract_service_port");
  // What the owner of the port is writing at this moment.
  const std::string temporary = scratch.file("state.aifs.tmp-1-2");
  const std::uint8_t value = 1;
  AIFC_CHECK_OK(aifc::atomic_replace(temporary, &value, 1));

  aifc::CoordinatorService owner(service_options());
  AIFC_CHECK_OK(owner.start(aifc::CoordinatorBootId{1}));

  aifc::CoordinatorServiceOptions options = service_options();
  options.port = owner.port();
  options.coordinator.state_path = scratch.file("state.aifs");
  aifc::CoordinatorService late(options);
  const std::uint64_t epoch = late.coordinator().epoch().value;
  AIFC_CHECK_ERR(late.start(aifc::CoordinatorBootId{1}), aifc::ErrorCode::BIND_FAILED);
  AIFC_CHECK_MSG(aifc::path_exists(temporary), "the refused start removed a file of the owner");
  AIFC_CHECK_EQ(late.coordinator().epoch().value, epoch);

  AIFC_CHECK_OK(owner.stop());
  AIFC_CHECK_OK(late.start(aifc::CoordinatorBootId{1}));
  AIFC_CHECK_OK(late.stop());
}

AIFC_TEST("contract_service/several_threads_may_stop_it_at_once") {
  aifc::CoordinatorService service(service_options());
  for (std::uint64_t cycle = 1; cycle <= 25U; ++cycle) {
    AIFC_CHECK_OK(service.start(aifc::CoordinatorBootId{cycle}));
    std::vector<std::thread> threads;
    for (int i = 0; i < 8; ++i) {
      threads.emplace_back([&service]() { (void)service.stop(); });
    }
    for (std::thread& thread : threads) thread.join();
    AIFC_CHECK(!service.running());
    AIFC_CHECK_EQ(service.stats().cycles_stopped, cycle);
  }
}

AIFC_TEST("contract_service/an_answer_above_the_frame_bound_becomes_an_error_answer") {
  aifc::CoordinatorServiceOptions options = service_options();
  options.coordinator.policy.limits.max_frame_payload = 320;
  aifc::CoordinatorService service(options);
  AIFC_CHECK_OK(service.start(aifc::CoordinatorBootId{1}));
  {
    Client client(service.port());
    AIFC_CHECK_EQ(error_of(client.greet()), aifc::ErrorCode::OK);
    aifc::ClassifyRequest request;
    for (std::uint32_t i = 1; i <= 4U; ++i) {
      aifc::ClassifyQueryEntry entry;
      entry.key = aifc_test::synthetic_flow_key(i);
      request.entries.push_back(entry);
    }
    aifc::ByteBuffer payload;
    AIFC_CHECK_OK(aifc::encode_classify_request(request, payload));
    AIFC_CHECK_EQ(error_of(client.ask(aifc::MessageKind::CLASSIFY, payload)),
                  aifc::ErrorCode::CAPACITY_EXCEEDED);
    // The session is still there.
    AIFC_CHECK_EQ(error_of(client.ask(aifc::MessageKind::HEARTBEAT, {})), aifc::ErrorCode::OK);
  }
  AIFC_CHECK_OK(service.stop());
}

AIFC_TEST("contract_service/a_client_above_the_session_limit_hears_the_reason") {
  aifc::CoordinatorServiceOptions options = service_options();
  options.coordinator.policy.limits.max_sessions = 1;
  aifc::CoordinatorService service(options);
  AIFC_CHECK_OK(service.start(aifc::CoordinatorBootId{1}));
  {
    Client first(service.port());
    AIFC_CHECK_EQ(error_of(first.greet()), aifc::ErrorCode::OK);
    Client second(service.port());
    AIFC_CHECK_EQ(error_of(second.channel().receive(milliseconds(10000))),
                  aifc::ErrorCode::SESSION_LIMIT);
  }
  AIFC_CHECK_OK(service.stop());
  AIFC_CHECK_EQ(service.stats().rejected, std::uint64_t{1});
}

AIFC_TEST("contract_service/a_policy_cannot_raise_the_hard_frame_bound") {
  aifc::CoordinatorServiceOptions options = service_options();
  options.coordinator.policy.limits.max_frame_payload = 2U * aifc::kMaxFramePayload;
  aifc::CoordinatorService service(options);
  AIFC_CHECK_OK(service.start(aifc::CoordinatorBootId{1}));
  {
    Client client(service.port());
    aifc::FrameHeader header;
    auto frame = aifc::encode_frame(header, {}, aifc::kMaxFramePayload);
    AIFC_CHECK_OK(frame);
    // Only the header arrives, and it announces one byte more than any frame may have.
    aifc::store_u32_le(frame.value().data() + 36, aifc::kMaxFramePayload + 1U);
    AIFC_CHECK_OK(client.channel().socket().send(frame.value().data(), frame.value().size()));
    AIFC_CHECK_EQ(error_of(client.channel().receive(milliseconds(10000))),
                  aifc::ErrorCode::CAPACITY_EXCEEDED);
  }
  AIFC_CHECK_OK(service.stop());
}

}  // namespace
