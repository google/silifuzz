// Copyright 2022 The SiliFuzz Authors.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//      https://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

#ifndef THIRD_PARTY_SILIFUZZ_ORCHESTRATOR_SILIFUZZ_ORCHESTRATOR_H_
#define THIRD_PARTY_SILIFUZZ_ORCHESTRATOR_SILIFUZZ_ORCHESTRATOR_H_

#include <random>
#include <string>
#include <vector>

#include "absl/time/time.h"
#include "./orchestrator/corpus_util.h"
#include "./orchestrator/execution_context.h"
#include "./runner/driver/runner_driver.h"
#include "./runner/driver/runner_options.h"

namespace silifuzz {

// Maximum fraction divisor of remaining run duration reserved for staggering
// worker thread start and shutdown deadlines (1 / 10 = 10%).
inline constexpr int kMaxStaggerDurationDivisor = 10;

// Arguments for RunnerThread.
struct RunnerThreadArgs {
  // Opaque thread identifier. Must be unique.
  int thread_idx = -1;

  // Path to a reading runner.
  std::string runner = "";

  // All available corpora.
  const InMemoryCorpora *corpora = nullptr;

  // CPUs to be scanned by this thread. When the vector is empty, the thread
  // will stop immediately without doing any work.
  std::vector<int> cpus;

  // Additional parameters passed to each runner binary.
  RunnerOptions runner_options = RunnerOptions::Default();

  // Optional per-thread shutdown deadline. Effective deadline for the thread is
  // `std::min(deadline, ctx->deadline())`. When set earlier than the execution
  // context's deadline, the thread stops at this deadline without stopping
  // other worker threads.
  absl::Time deadline = absl::InfiniteFuture();
};

// Helper class to generate the next corpus file name.
class NextCorpusGenerator {
 public:
  NextCorpusGenerator(int size, bool sequential_mode, int seed);
  NextCorpusGenerator(const NextCorpusGenerator &) = default;
  NextCorpusGenerator(NextCorpusGenerator &&) = default;
  NextCorpusGenerator &operator=(const NextCorpusGenerator &) = default;
  NextCorpusGenerator &operator=(NextCorpusGenerator &&) = default;
  // Returns the next index corpus file name or "" to stop.
  int operator()();

  static constexpr int kEndOfStream = -1;

 private:
  int size_;
  bool sequential_mode_;
  std::mt19937_64 random_;
  int next_index_;
};

using CpuExecutionContext = ExecutionContext<RunnerDriver::RunResult>;

// Computes the effective delay between starting (and stopping) consecutive
// worker threads so the total stagger window `(num_threads - 1) * step` stays
// within `desired_delay * (num_threads - 1)`, `max_stagger_window`, and
// `remaining_duration / kMaxStaggerDurationDivisor` (when `remaining_duration`
// is finite).
//
// Returns `absl::ZeroDuration()` if `num_threads <= 1` or any supplied cap is
// non-positive.
absl::Duration ComputeWorkerThreadStaggerStep(
    int num_threads, absl::Duration desired_delay,
    absl::Duration max_stagger_window, absl::Duration remaining_duration);

// Computes the inward-staggered shutdown deadline for worker thread
// `thread_idx` in `[0, num_threads)`. Threads shut down in startup order so no
// thread outlives `deadline`: thread 0 stops earliest at
// `deadline - (num_threads - 1) * stagger_step`, and thread `num_threads - 1`
// stops last at `deadline`. Callers should pass a finite `stagger_step`
// (passing `absl::InfiniteDuration()` with a finite `deadline` returns
// `absl::InfinitePast()` for `thread_idx < num_threads - 1`).
//
// Requires `0 <= thread_idx < num_threads` (CHECK-failed otherwise).
// Returns `deadline` unchanged if `num_threads == 1`, `stagger_step <= 0`, or
// `deadline` is infinite.
absl::Time WorkerThreadDeadline(absl::Time deadline, int num_threads,
                                int thread_idx, absl::Duration stagger_step);

// Worker thread main function. Except at sequential-mode end-of-stream, exiting
// does not call `ctx->Stop()`, so callers must align `ctx->deadline()` with the
// latest worker deadline (or stop `ctx` externally).
void RunnerThread(CpuExecutionContext* ctx, const RunnerThreadArgs& args);

}  // namespace silifuzz

#endif  // THIRD_PARTY_SILIFUZZ_ORCHESTRATOR_SILIFUZZ_ORCHESTRATOR_H_
