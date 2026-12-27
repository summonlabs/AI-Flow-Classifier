// AI Flow Classifier 1.0.0
// Copyright 2026 Summon Software Labs.
// SPDX-License-Identifier: Apache-2.0
//
// What the file layer promises: a replacement is complete whoever else writes at the same moment, and
// a path is UTF-8 in every function.

#include <algorithm>
#include <atomic>
#include <cstdint>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

#include "ai_flow_classifier/ai_flow_classifier.hpp"
#include "synthetic.hpp"
#include "test_framework.hpp"

namespace {

// Two letters that no single-byte code page has.
constexpr const char* kForeignName = "\xE6\x97\xA5\xE6\x9C\xAC";

AIFC_TEST("contract_files/threads_that_save_the_same_bytes_at_once_all_succeed") {
  const aifc_test::ScratchDirectory scratch("contract_files_threads");
  const std::string path = scratch.file("state.aifs");
  const std::vector<std::uint8_t> bytes(20000, std::uint8_t{7});
  constexpr int kThreads = 8;
  constexpr int kRounds = 40;

  std::mutex mutex;
  std::string first_failure;
  int failures = 0;
  std::atomic<int> waiting{0};
  std::atomic<int> round_open{0};
  std::vector<std::thread> threads;
  for (int t = 0; t < kThreads; ++t) {
    threads.emplace_back([&]() {
      for (int round = 0; round < kRounds; ++round) {
        // Every thread starts the round at the same moment, so that their clocks agree.
        if (waiting.fetch_add(1) + 1 == kThreads) {
          waiting.store(0);
          round_open.fetch_add(1);
        } else {
          while (round_open.load() <= round) std::this_thread::yield();
        }
        const aifc::Status status = aifc::atomic_replace(path, bytes.data(), bytes.size());
        if (!status) {
          const std::lock_guard<std::mutex> guard(mutex);
          if (failures++ == 0) first_failure = aifc::render_status(status);
        }
      }
    });
  }
  for (std::thread& thread : threads) thread.join();
  AIFC_CHECK_MSG(failures == 0, failures << " saves failed, the first with " << first_failure);
  const auto stored = aifc::read_all(path, 1U << 20);
  AIFC_CHECK_OK(stored);
  AIFC_CHECK(stored.value() == bytes);
}

AIFC_TEST("contract_files/a_folder_with_foreign_letters_holds_the_file_that_is_saved_in_it") {
  const aifc_test::ScratchDirectory scratch("contract_files_folder");
  const std::string folder = scratch.file(kForeignName);
  AIFC_CHECK_OK(aifc::create_directories(folder));
  const std::uint8_t value = 42;
  AIFC_CHECK_OK(aifc::atomic_replace(folder + "/state.aifs", &value, 1));
  const auto names = aifc::list_directory(folder);
  AIFC_CHECK_OK(names);
  AIFC_CHECK(names.value().size() == 1U && names.value().front() == "state.aifs");
}

AIFC_TEST("contract_files/a_file_with_foreign_letters_beside_the_state_is_listed") {
  const aifc_test::ScratchDirectory scratch("contract_files_listing");
  const std::string name = std::string(kForeignName) + ".txt";
  const std::uint8_t value = 42;
  AIFC_CHECK_OK(aifc::atomic_replace(scratch.file(name), &value, 1));
  const auto names = aifc::list_directory(scratch.path());
  AIFC_CHECK_OK(names);
  AIFC_CHECK(std::find(names.value().begin(), names.value().end(), name) != names.value().end());
}

#if defined(_WIN32)
AIFC_TEST("contract_files/a_path_that_is_not_utf8_is_refused_and_names_no_other_file") {
  const aifc_test::ScratchDirectory scratch("contract_files_utf8");
  const std::uint8_t value = 42;
  AIFC_CHECK_ERR(aifc::atomic_replace(scratch.path() + "/caf\xE9.aifs", &value, 1),
                 aifc::ErrorCode::INVALID_ARGUMENT);
  const auto names = aifc::list_directory(scratch.path());
  AIFC_CHECK_OK(names);
  AIFC_CHECK_EQ(names.value().size(), std::size_t{0});
}
#endif

}  // namespace
