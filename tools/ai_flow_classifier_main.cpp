// AI Flow Classifier 1.0.0
// Copyright 2026 Summon Software Labs.
// SPDX-License-Identifier: Apache-2.0

#include <string>
#include <vector>

#if defined(_WIN32)
#include <windows.h>
#include <shellapi.h>
#endif

#include "cli.hpp"

int main(int argc, char** argv) {
  std::vector<std::string> arguments;
#if defined(_WIN32)
  // argv is in the system code page, which has no letters for many names.  The library takes UTF-8.
  int count = 0;
  wchar_t** const wide = ::CommandLineToArgvW(::GetCommandLineW(), &count);
  if (wide != nullptr) {
    for (int i = 1; i < count; ++i) {
      const int bytes =
          ::WideCharToMultiByte(CP_UTF8, 0, wide[i], -1, nullptr, 0, nullptr, nullptr);
      std::string text(bytes > 0 ? static_cast<std::size_t>(bytes) : 1U, '\0');
      (void)::WideCharToMultiByte(CP_UTF8, 0, wide[i], -1, text.data(), bytes, nullptr, nullptr);
      text.pop_back();  // the terminator
      arguments.push_back(text);
    }
    (void)::LocalFree(wide);
    return aifc::cli::run(arguments);
  }
#endif
  arguments.reserve(argc > 0 ? static_cast<std::size_t>(argc - 1) : 0U);
  for (int i = 1; i < argc; ++i) {
    arguments.emplace_back(argv[i]);
  }
  return aifc::cli::run(arguments);
}
